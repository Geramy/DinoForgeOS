use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use kernel_crypto_pki::{
    ArtifactClass, PkiError, PkiTier, PkiVerifier, X509Certificate, parse_pem_blocks,
};
use runtime_abi::elf_sig::{
    BOOT_VERIFY_HANDOFF_VADDR, DINO_SIG_FLAG_DIGEST_SHA384, DINO_SIG_FLAG_TIER0_CA_SIGNER,
    ElfVerifyPolicy, ParsedDinoSig, TrustTier, find_elf64_signature, visit_elf64_covered_payload,
};
use sha2::{Digest, Sha384};

use super::types::{
    DsoAttestation, DsoSigError, DsoVerifyConfig, add_crls_to_verifier, pinned_user_pki_verifier,
};

fn parse_cert_bundle(bytes: &[u8]) -> Result<Vec<X509Certificate>, DsoSigError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(text) = core::str::from_utf8(bytes)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let ders = parse_pem_blocks(text, "CERTIFICATE")?;
        let mut out = Vec::with_capacity(ders.len());
        for der in ders {
            out.push(X509Certificate::from_der(&der)?);
        }
        return Ok(out);
    }
    Ok(vec![X509Certificate::from_pem_or_der(bytes)?])
}

/// Verifies an in-memory ELF64 binary/DSO slice against `cfg`, enforcing `.dinoforge.sig`,
/// ECDSA P-384 + SHA-384 chain validation, CRL revocation, and `TrustTier` compatibility.
pub fn verify_elf64_dso_bytes(
    elf: &[u8],
    cfg: &DsoVerifyConfig,
) -> Result<DsoAttestation, DsoSigError> {
    if !cfg.enabled {
        return Ok(DsoAttestation::unsigned_dev());
    }

    let sig_opt = find_elf64_signature(elf)?;
    let Some((sig_loc, parsed)) = sig_opt else {
        return enforce_unsigned(cfg);
    };

    if (parsed.header.flags & DINO_SIG_FLAG_DIGEST_SHA384) != 0 {
        let mut hasher = Sha384::new();
        let covered_len =
            visit_elf64_covered_payload(elf, sig_loc, parsed.header.flags, |chunk| {
                hasher.update(chunk);
            })?;
        if covered_len != parsed.header.payload_len {
            return Err(DsoSigError::PayloadLengthMismatch {
                expected: parsed.header.payload_len,
                actual: covered_len,
            });
        }
        let digest: [u8; 48] = hasher.finalize().into();
        verify_parsed_sig_and_policy(cfg, &parsed, &digest)
    } else {
        let mut covered = Vec::new();
        let covered_len =
            visit_elf64_covered_payload(elf, sig_loc, parsed.header.flags, |chunk| {
                covered.extend_from_slice(chunk);
            })?;
        if covered_len != parsed.header.payload_len {
            return Err(DsoSigError::PayloadLengthMismatch {
                expected: parsed.header.payload_len,
                actual: covered_len,
            });
        }
        verify_parsed_sig_and_policy(cfg, &parsed, &covered)
    }
}

/// Extracts a verified DSO/executable's `TrustTier` and DER subject DN if signed & valid.
pub fn inspect_elf64_attestation(
    elf: &[u8],
    cfg: &DsoVerifyConfig,
) -> Result<DsoAttestation, DsoSigError> {
    verify_elf64_dso_bytes(elf, cfg)
}

pub(super) fn enforce_unsigned(cfg: &DsoVerifyConfig) -> Result<DsoAttestation, DsoSigError> {
    if cfg.policy == ElfVerifyPolicy::Enforcing {
        return Err(DsoSigError::MissingSignature);
    }
    if cfg.process_tier != TrustTier::UnlockedDevSandbox {
        return Err(DsoSigError::MissingSignature);
    }
    Ok(DsoAttestation::unsigned_dev())
}

pub(super) fn verify_parsed_sig_and_policy(
    cfg: &DsoVerifyConfig,
    parsed: &ParsedDinoSig<'_>,
    verify_payload: &[u8],
) -> Result<DsoAttestation, DsoSigError> {
    if parsed.header.tier == PkiTier::Tier4Tls as u32 {
        return Err(DsoSigError::Tier4TlsForbidden);
    }
    let dso_tier = TrustTier::from_pki_tier_raw(parsed.header.tier).ok_or(
        DsoSigError::TierViolation {
            process_tier: cfg.process_tier,
            dso_tier: TrustTier::UnlockedDevSandbox,
        },
    )?;

    let signer_cert = X509Certificate::from_pem_or_der(parsed.signer_cert_bytes)?;
    let cert_tiers = PkiTier::tiers_of(&signer_cert);
    if cert_tiers.contains(&PkiTier::Tier4Tls) {
        return Err(DsoSigError::Tier4TlsForbidden);
    }

    let artifact_class = match dso_tier {
        TrustTier::Tier0Kernel => ArtifactClass::Tier0Kernel,
        TrustTier::Tier1Driver => ArtifactClass::Tier1Driver,
        TrustTier::Tier2System => ArtifactClass::Tier2System,
        TrustTier::Tier3VerifiedApp => ArtifactClass::Tier3App,
        TrustTier::UnlockedDevSandbox => {
            return Err(DsoSigError::TierViolation {
                process_tier: cfg.process_tier,
                dso_tier,
            });
        }
    };

    let intermediates = parse_cert_bundle(parsed.chain_bytes)?;

    let mut owned_verifier;
    let verifier: &PkiVerifier = if let Some(ref custom) = cfg.custom_verifier {
        if cfg.crl_blobs.is_empty() {
            custom
        } else {
            owned_verifier = custom.clone();
            for blob in &cfg.crl_blobs {
                add_crls_to_verifier(&mut owned_verifier, blob)?;
            }
            &owned_verifier
        }
    } else {
        owned_verifier = pinned_user_pki_verifier(cfg.clock, &cfg.crl_blobs)?;
        &owned_verifier
    };

    let (verified_tier, publisher_cn, publisher_subject_der) = if dso_tier == TrustTier::Tier0Kernel
        && (parsed.header.flags & DINO_SIG_FLAG_TIER0_CA_SIGNER) != 0
        && signer_cert.basic_constraints.is_some_and(|bc| bc.is_ca)
    {
        if !signer_cert.has_code_signing_eku() {
            return Err(PkiError::PolicyViolation(
                "Tier-0 signer certificate missing id-kp-codeSigning EKU".into(),
            )
            .into());
        }
        if let Some(ku) = signer_cert.key_usage
            && !ku.digital_signature
        {
            return Err(PkiError::PolicyViolation(
                "Tier-0 signer certificate missing digitalSignature KeyUsage".into(),
            )
            .into());
        }
        let mut local_v = verifier.clone();
        local_v.add_tier_ca(PkiTier::Tier0Kernel, signer_cert.clone(), cfg.clock)?;
        if local_v.is_serial_revoked(&signer_cert.serial_number) {
            return Err(PkiError::CertificateRevoked {
                serial_hex: signer_cert.serial_hex(),
            }
            .into());
        }
        signer_cert.verify_payload_signature(verify_payload, parsed.sig_der)?;
        (
            TrustTier::Tier0Kernel,
            signer_cert.subject_cn,
            signer_cert.subject_raw,
        )
    } else {
        let chain = verifier.verify_artifact_signature(
            &signer_cert,
            &intermediates,
            artifact_class,
            verify_payload,
            parsed.sig_der,
            cfg.clock,
        )?;
        let tier = match chain.tier {
            PkiTier::Tier0Kernel => TrustTier::Tier0Kernel,
            PkiTier::Tier1Driver => TrustTier::Tier1Driver,
            PkiTier::Tier2System => TrustTier::Tier2System,
            PkiTier::Tier3App => TrustTier::Tier3VerifiedApp,
            PkiTier::Tier4Tls => return Err(DsoSigError::Tier4TlsForbidden),
        };
        (tier, chain.leaf.subject_cn, chain.leaf.subject_raw)
    };

    check_tier_compatibility(
        cfg.process_tier,
        verified_tier,
        cfg.process_publisher_der.as_deref(),
        cfg.process_publisher_cn.as_deref(),
        &publisher_subject_der,
        publisher_cn.as_deref(),
    )?;

    Ok(DsoAttestation {
        trust_tier: verified_tier,
        verified: true,
        publisher_cn,
        publisher_subject_der,
    })
}

/// Enforces `TrustTier` compatibility between the running process and a DSO being mapped.
pub fn check_tier_compatibility(
    process_tier: TrustTier,
    dso_tier: TrustTier,
    process_publisher_der: Option<&[u8]>,
    process_publisher_cn: Option<&str>,
    dso_publisher_der: &[u8],
    dso_publisher_cn: Option<&str>,
) -> Result<(), DsoSigError> {
    match process_tier {
        TrustTier::Tier0Kernel | TrustTier::Tier1Driver | TrustTier::Tier2System => {
            if dso_tier > TrustTier::Tier2System {
                return Err(DsoSigError::TierViolation {
                    process_tier,
                    dso_tier,
                });
            }
            Ok(())
        }
        TrustTier::Tier3VerifiedApp => {
            if dso_tier <= TrustTier::Tier2System {
                return Ok(());
            }
            if dso_tier == TrustTier::Tier3VerifiedApp {
                if let Some(expected_pub) = process_publisher_der
                    && expected_pub == dso_publisher_der
                {
                    return Ok(());
                }
                return Err(DsoSigError::CrossPublisherViolation {
                    expected_cn: process_publisher_cn.map(String::from),
                    found_cn: dso_publisher_cn.map(String::from),
                });
            }
            Err(DsoSigError::TierViolation {
                process_tier,
                dso_tier,
            })
        }
        TrustTier::UnlockedDevSandbox => Ok(()),
    }
}

/// Optional helper to read the read-only `BootVerifyHandoff` page if mapped (`BOOT_VERIFY_HANDOFF_VADDR`).
#[inline]
pub const fn boot_verify_handoff_addr() -> u64 {
    BOOT_VERIFY_HANDOFF_VADDR
}
