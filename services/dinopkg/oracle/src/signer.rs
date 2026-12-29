use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, PkiTier, X509Certificate,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;

use crate::error::{OracleError, Result};
use crate::protocol::{AssetSignature, ValidatedDigest};

/// Expected file pair and policy OID for an allowed CI signing tier (`0..=2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierSpec {
    pub tier: u8,
    pub pki_tier: PkiTier,
    pub cert_filename: &'static str,
    pub key_filename: &'static str,
    pub policy_oid: &'static str,
}

pub fn tier_spec(tier: u8) -> Result<TierSpec> {
    match tier {
        0 => Ok(TierSpec {
            tier: 0,
            pki_tier: PkiTier::Tier0Kernel,
            cert_filename: "dinoforge-tier0-kernel-ca.crt",
            key_filename: "dinoforge-tier0-kernel-ca.key",
            policy_oid: OID_DINOFORGE_TIER_0,
        }),
        1 => Ok(TierSpec {
            tier: 1,
            pki_tier: PkiTier::Tier1Driver,
            cert_filename: "dinoforge-tier1-driver-ca.crt",
            key_filename: "dinoforge-tier1-driver-ca.key",
            policy_oid: OID_DINOFORGE_TIER_1,
        }),
        2 => Ok(TierSpec {
            tier: 2,
            pki_tier: PkiTier::Tier2System,
            cert_filename: "dinoforge-tier2-system-ca.crt",
            key_filename: "dinoforge-tier2-system-ca.key",
            policy_oid: OID_DINOFORGE_TIER_2,
        }),
        _ => Err(OracleError::PolicyRejected(format!(
            "tier {tier} is forbidden on CI signing oracle (only tiers 0, 1, 2 are permitted)"
        ))),
    }
}

pub struct LoadedTierSigner {
    pub spec: TierSpec,
    pub ec_key: EcKey<Private>,
    pub cert_chain_pem: String,
}

/// Loads ONLY the requested Tier-0/1/2 cert & key (and optional Root CA public cert for chain).
///
/// Validates policy OID (`1.3.6.1.4.1.61337.1.{0,1,2}`), certificate validity, P-384 curve,
/// private-to-public key match, and optional Root CA signature.
pub fn load_tier_signer(pki_dir: &Path, tier: u8) -> Result<LoadedTierSigner> {
    let spec = tier_spec(tier)?;
    let cert_path = pki_dir.join(spec.cert_filename);
    let key_path = pki_dir.join(spec.key_filename);

    let cert_pem = fs::read_to_string(&cert_path).map_err(|e| {
        OracleError::Pki(format!(
            "failed to read tier-{} cert '{}': {e}",
            tier,
            cert_path.display()
        ))
    })?;
    let key_pem = fs::read_to_string(&key_path).map_err(|e| {
        OracleError::Pki(format!(
            "failed to read tier-{} key '{}': {e}",
            tier,
            key_path.display()
        ))
    })?;

    // 1. Validate policy OID & validity via dinopkg-core X.509 parser.
    let parsed_cert = X509Certificate::from_pem_or_der(cert_pem.as_bytes())?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    parsed_cert.check_validity(now_secs)?;

    let has_expected_oid = parsed_cert
        .certificate_policies
        .iter()
        .any(|oid| oid == spec.policy_oid);
    if !has_expected_oid {
        return Err(OracleError::PolicyRejected(format!(
            "certificate '{}' lacks required policy OID {} (found {:?})",
            cert_path.display(),
            spec.policy_oid,
            parsed_cert.certificate_policies
        )));
    }

    // Reject certificates bearing a higher/different tier policy OID.
    for found_tier in parsed_cert.pki_tiers() {
        if found_tier != spec.pki_tier {
            return Err(OracleError::PolicyRejected(format!(
                "certificate '{}' carries unexpected tier policy OID {} for tier {}",
                cert_path.display(),
                found_tier.oid_str(),
                tier
            )));
        }
    }

    // 2. Parse with OpenSSL, enforce P-384, and verify private key matches certificate pubkey.
    let ossl_cert = X509::from_pem(cert_pem.as_bytes())?;
    let pkey = PKey::private_key_from_pem(key_pem.as_bytes())?;
    let cert_pub = ossl_cert.public_key()?;
    if !cert_pub.public_eq(&pkey) {
        return Err(OracleError::Pki(format!(
            "private key '{}' does not match public key in '{}'",
            key_path.display(),
            cert_path.display()
        )));
    }

    let ec_key = pkey.ec_key().map_err(|_| {
        OracleError::Pki(format!(
            "tier-{} key '{}' is not an EC key",
            tier,
            key_path.display()
        ))
    })?;

    let expected_group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    if ec_key.group().curve_name() != expected_group.curve_name() {
        return Err(OracleError::Pki(format!(
            "tier-{} key '{}' must use NIST P-384 (secp384r1)",
            tier,
            key_path.display()
        )));
    }

    // 3. If dinoforge-root-ca.crt is present, verify tier cert signature against Root CA & append to chain.
    let root_path = pki_dir.join("dinoforge-root-ca.crt");
    let cert_chain_pem = if root_path.is_file() {
        let root_pem = fs::read_to_string(&root_path)?;
        let root_ossl = X509::from_pem(root_pem.as_bytes())?;
        let root_pub = root_ossl.public_key()?;
        let ok = ossl_cert.verify(&root_pub)?;
        if !ok {
            return Err(OracleError::Pki(format!(
                "tier-{} cert '{}' failed signature verification against '{}'",
                tier,
                cert_path.display(),
                root_path.display()
            )));
        }
        format!("{}\n{}", cert_pem.trim_end(), root_pem.trim_end())
    } else {
        cert_pem.trim_end().to_owned()
    };

    Ok(LoadedTierSigner {
        spec,
        ec_key,
        cert_chain_pem: format!("{cert_chain_pem}\n"),
    })
}

/// Signs pre-computed 48-byte SHA-384 digests using ECDSA P-384 (`EcdsaSig::sign`), returning
/// ASN.1 DER signatures compatible with `openssl dgst -sha384 -verify`.
pub fn sign_sha384_digests(
    signer: &LoadedTierSigner,
    digests: &[ValidatedDigest],
) -> Result<Vec<AssetSignature>> {
    let mut out = Vec::with_capacity(digests.len());
    for d in digests {
        let sig = EcdsaSig::sign(&d.sha384_bytes, &signer.ec_key)?;
        if !sig.verify(&d.sha384_bytes, &signer.ec_key)? {
            return Err(OracleError::Pki(format!(
                "ECDSA-SHA384 self-verification failed for '{}'",
                d.file
            )));
        }
        let der = sig.to_der()?;
        out.push(AssetSignature {
            file: d.file.clone(),
            sha384: d.sha384_hex.clone(),
            signature_b64: BASE64_STD.encode(&der),
            signature_hex: hex::encode(&der),
        });
    }
    Ok(out)
}
