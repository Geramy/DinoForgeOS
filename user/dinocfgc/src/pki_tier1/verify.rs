use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use kernel_crypto_pki::{
    ArtifactClass, PkiTier, PkiVerifier, ValidityClock, X509Certificate, X509Crl,
    parse_pem_blocks,
};
use runtime_abi::sysconfig::SysConfigBlob;

use super::bundle::{
    PkiTrustAnchor, SYSCONFIG_PKI_SCHEMA, SysConfigPkiBundle, SysConfigPkiStatus, TIER1_DRIVER_OID,
    blob_sha384_hex,
};
use super::p384_sign::{
    p384_public_point_from_scalar, parse_p384_private_key_pem_or_der, sign_p384_sha384,
};

/// Signs `blob` with a Tier-1 ECDSA P-384 X.509 certificate chain and private key PEM,
/// enforcing `OID_DINOFORGE_TIER_1` (`1.3.6.1.4.1.61337.1.1`) and keypair correspondence.
pub fn sign_blob_tier1_p384(
    blob: &SysConfigBlob,
    cert_chain_pem: &str,
    private_key_pem: &[u8],
    crl_pem: Option<&str>,
) -> Result<SysConfigPkiBundle> {
    let certs_der = parse_pem_blocks(cert_chain_pem, "CERTIFICATE")
        .map_err(|e| anyhow::anyhow!("failed to parse certificate chain PEM: {e}"))?;
    let leaf_der = certs_der
        .first()
        .context("Tier-1 certificate chain PEM is empty")?;
    let leaf = X509Certificate::from_der(leaf_der)
        .map_err(|e| anyhow::anyhow!("malformed Tier-1 leaf certificate: {e}"))?;

    let tiers = PkiTier::tiers_of(&leaf);
    if tiers != [PkiTier::Tier1Driver] {
        bail!(
            "signing certificate policies {:?} do not strictly declare Tier-1 Driver OID ({TIER1_DRIVER_OID})",
            leaf.certificate_policies
        );
    }
    if !leaf.has_code_signing_eku() {
        bail!("Tier-1 signing certificate missing id-kp-codeSigning EKU");
    }

    let priv_scalar = parse_p384_private_key_pem_or_der(private_key_pem)?;
    let derived_pub = p384_public_point_from_scalar(&priv_scalar)?;
    if leaf.public_key_bytes.as_slice() != derived_pub {
        bail!("Tier-1 private key does not match leaf certificate public key");
    }

    let sig_der = sign_p384_sha384(&priv_scalar, blob.as_bytes())?;
    Ok(SysConfigPkiBundle {
        schema: SYSCONFIG_PKI_SCHEMA.to_string(),
        tier: 1,
        policy_oid: TIER1_DRIVER_OID.to_string(),
        blob_sha384: blob_sha384_hex(blob),
        signature_der_b64: BASE64_STD.encode(&sig_der),
        cert_chain_pem: cert_chain_pem.trim_end().to_string() + "\n",
        crl_pem: crl_pem.map(|s| s.trim_end().to_string() + "\n"),
        merkle_log_index: None,
        leaf_hash: None,
    })
}

/// Strictly verifies a Tier-1 ECDSA P-384 X.509 bundle over `blob` against `kernel_crypto_pki::PkiVerifier`.
///
/// - When `bundle` is `None`:
///   - `enforcing == true` -> fails cleanly (`Err`).
///   - `enforcing == false` -> returns honest `SysConfigPkiStatus::UnlockedDev` (never `Verified`!).
/// - When `bundle` is `Some`:
///   - Enforces schema, `tier == 1`, `policy_oid == 1.3.6.1.4.1.61337.1.1`, exact SHA-384 binding,
///     full X.509 P-384 chain verification under `ArtifactClass::Tier1Driver`, validity window,
///     and CRL revocation checks.
pub fn verify_blob_tier1_pki(
    blob: &SysConfigBlob,
    bundle: Option<&SysConfigPkiBundle>,
    trust: &PkiTrustAnchor,
    extra_tier1_cas_pem: &[&str],
    extra_crls_pem: &[&str],
    clock: ValidityClock,
    enforcing: bool,
) -> Result<SysConfigPkiStatus> {
    let Some(b) = bundle else {
        if enforcing {
            bail!("missing required Tier-1 ECDSA P-384 signature bundle in enforcing mode");
        }
        return Ok(SysConfigPkiStatus::UnlockedDev {
            reason: "unsigned DinoSysConfig in permissive dev mode".to_string(),
        });
    };

    if b.schema != SYSCONFIG_PKI_SCHEMA {
        bail!(
            "unsupported SysConfig PKI bundle schema '{}', expected '{SYSCONFIG_PKI_SCHEMA}'",
            b.schema
        );
    }
    if b.tier != 1 || b.policy_oid != TIER1_DRIVER_OID {
        bail!(
            "PKI tier/policy mismatch: got tier={}, oid='{}' (expected tier=1, oid='{TIER1_DRIVER_OID}')",
            b.tier,
            b.policy_oid
        );
    }

    let actual_sha384 = blob_sha384_hex(blob);
    if !b.blob_sha384.eq_ignore_ascii_case(&actual_sha384) {
        bail!(
            "SysConfig SHA-384 digest mismatch: bundle records {}, blob hashes to {actual_sha384}",
            b.blob_sha384
        );
    }

    let sig_der = BASE64_STD
        .decode(b.signature_der_b64.trim())
        .context("invalid base64 in signature_der_b64")?;

    let cert_ders = parse_pem_blocks(&b.cert_chain_pem, "CERTIFICATE")
        .map_err(|e| anyhow::anyhow!("invalid cert_chain_pem: {e}"))?;
    if cert_ders.is_empty() {
        bail!("cert_chain_pem contains zero certificates");
    }
    let mut parsed_certs = Vec::with_capacity(cert_ders.len());
    for der in &cert_ders {
        let cert = X509Certificate::from_der(der)
            .map_err(|e| anyhow::anyhow!("malformed X.509 certificate in chain: {e}"))?;
        parsed_certs.push(cert);
    }
    let leaf = &parsed_certs[0];
    let intermediates = &parsed_certs[1..];

    let mut verifier = match trust {
        PkiTrustAnchor::PinnedRoot => PkiVerifier::with_pinned_root(clock)
            .map_err(|e| anyhow::anyhow!("failed to initialize pinned Root CA verifier: {e}"))?,
        PkiTrustAnchor::CustomRootPem(pem) => {
            let root = X509Certificate::from_pem_or_der(pem.as_bytes())
                .map_err(|e| anyhow::anyhow!("malformed custom Root CA certificate: {e}"))?;
            PkiVerifier::with_custom_root(root, clock)
                .map_err(|e| anyhow::anyhow!("invalid custom Root CA: {e}"))?
        }
    };

    for ca_pem in extra_tier1_cas_pem {
        for ca_der in parse_pem_blocks(ca_pem, "CERTIFICATE")
            .map_err(|e| anyhow::anyhow!("invalid extra Tier-1 CA PEM: {e}"))?
        {
            let ca = X509Certificate::from_der(&ca_der)
                .map_err(|e| anyhow::anyhow!("malformed extra Tier-1 CA cert: {e}"))?;
            verifier
                .add_tier_ca(PkiTier::Tier1Driver, ca, clock)
                .map_err(|e| anyhow::anyhow!("Tier-1 intermediate CA rejected: {e}"))?;
        }
    }

    for ca in intermediates {
        if ca.basic_constraints.is_some_and(|bc| bc.is_ca)
            && ca.issuer_raw == verifier.root_ca.subject_raw
            && PkiTier::tiers_of(ca) == [PkiTier::Tier1Driver]
        {
            let _ = verifier.add_tier_ca(PkiTier::Tier1Driver, ca.clone(), clock);
        }
    }

    if let Some(ref crl_pem) = b.crl_pem {
        add_crls_from_pem(&mut verifier, crl_pem)?;
    }
    for crl_pem in extra_crls_pem {
        add_crls_from_pem(&mut verifier, crl_pem)?;
    }

    let verified = verifier
        .verify_artifact_signature(
            leaf,
            intermediates,
            ArtifactClass::Tier1Driver,
            blob.as_bytes(),
            &sig_der,
            clock,
        )
        .map_err(|e| anyhow::anyhow!("Tier-1 P-384 PKI verification rejected blob: {e}"))?;

    let serial_hex = verified.leaf.serial_hex();
    Ok(SysConfigPkiStatus::Verified {
        tier: verified.tier,
        subject_cn: verified.leaf.subject_cn,
        serial_hex,
        blob_sha384: actual_sha384,
    })
}

fn add_crls_from_pem(verifier: &mut PkiVerifier, crl_pem: &str) -> Result<()> {
    for crl_der in parse_pem_blocks(crl_pem, "X509 CRL")
        .map_err(|e| anyhow::anyhow!("invalid CRL PEM: {e}"))?
    {
        let crl = X509Crl::from_der(&crl_der)
            .map_err(|e| anyhow::anyhow!("malformed X.509 CRL DER: {e}"))?;
        verifier
            .add_verified_crl(crl)
            .map_err(|e| anyhow::anyhow!("CRL signature/issuer rejected: {e}"))?;
    }
    Ok(())
}
