//! Tier-3 CA loading, tier policy enforcement, publisher certificate issuance, and CRL signing.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use dinopkg_core::x509_pki::{OID_DINOFORGE_TIER_3, PkiTier, X509Certificate, X509Crl};
use sha2::{Digest, Sha256};

use super::p384::P384SigningKey;
use super::x509_der::{
    OID_ECDSA_WITH_SHA384, encode_ec_p384_spki, encode_pem, encode_signed_container,
    encode_tbs_cert_list, encode_tier3_tbs_certificate,
};
use crate::error::{AdminError, Result};

pub const TIER3_CA_CERT_FILE: &str = "dinoforge-tier3-pkg-ca.crt";
pub const TIER3_CA_KEY_FILE: &str = "dinoforge-tier3-pkg-ca.key";

#[derive(Debug, Clone)]
pub struct IssuedTier3Cert {
    pub serial_hex: String,
    pub subject_cn: String,
    pub tier: u8,
    pub policy_oid: String,
    pub spki_sha256: String,
    pub cert_pem: String,
    pub chain_pem: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Enforces that `dinopkg-admin` NEVER issues or revokes certificates outside Tier-3 (`1.3.6.1.4.1.61337.1.3`).
pub fn validate_admin_issuance_tier(tier: PkiTier) -> Result<()> {
    if tier != PkiTier::Tier3App {
        return Err(AdminError::InvalidInput(format!(
            "PKI policy violation: dinopkg-admin may ONLY issue Tier-3 ({OID_DINOFORGE_TIER_3}) publisher certs, never {tier:?} ({})",
            tier.oid_str()
        )));
    }
    Ok(())
}

/// Loads ONLY the Tier-3 Issuing CA (`dinoforge-tier3-pkg-ca.crt` + `dinoforge-tier3-pkg-ca.key`)
/// from `pki_dir`, strictly rejecting non-Tier-3 or mismatched CA certificates/keys.
pub fn load_tier3_ca(pki_dir: &Path) -> Result<(X509Certificate, String, P384SigningKey)> {
    let cert_path = pki_dir.join(TIER3_CA_CERT_FILE);
    let key_path = pki_dir.join(TIER3_CA_KEY_FILE);
    if !cert_path.is_file() {
        return Err(AdminError::NotFound(format!(
            "Tier-3 CA certificate not found at '{}'",
            cert_path.display()
        )));
    }
    if !key_path.is_file() {
        return Err(AdminError::NotFound(format!(
            "Tier-3 CA private key not found at '{}'",
            key_path.display()
        )));
    }

    let cert_bytes = fs::read(&cert_path)?;
    let ca_cert = X509Certificate::from_pem_or_der(&cert_bytes)?;

    let bc = ca_cert.basic_constraints.ok_or_else(|| {
        AdminError::InvalidInput("Tier-3 CA certificate missing BasicConstraints".to_owned())
    })?;
    if !bc.is_ca {
        return Err(AdminError::InvalidInput(
            "Tier-3 CA certificate must have BasicConstraints CA:TRUE".to_owned(),
        ));
    }
    if let Some(ku) = ca_cert.key_usage
        && !ku.key_cert_sign
    {
        return Err(AdminError::InvalidInput(
            "Tier-3 CA certificate missing keyCertSign KeyUsage".to_owned(),
        ));
    }
    let tiers = ca_cert.pki_tiers();
    if tiers != [PkiTier::Tier3App] {
        return Err(AdminError::InvalidInput(format!(
            "Refusing non-Tier-3 CA in {}: found tiers {:?} (expected [Tier3App] / {OID_DINOFORGE_TIER_3})",
            cert_path.display(),
            tiers
        )));
    }

    let key_bytes = fs::read(&key_path)?;
    let ca_key = P384SigningKey::from_pem_or_der(&key_bytes)?;
    if ca_key.pubkey_sec1 != ca_cert.public_key_bytes {
        return Err(AdminError::InvalidInput(
            "Tier-3 CA private key does not match Tier-3 CA certificate public key".to_owned(),
        ));
    }

    let ca_pem = encode_pem("CERTIFICATE", &ca_cert.raw_der);
    Ok((ca_cert, ca_pem, ca_key))
}

/// Issues a new ECDSA P-384 Tier-3 (`1.3.6.1.4.1.61337.1.3` + `codeSigning` EKU)
/// code-signing certificate for `publisher_id`, signed by `dinoforge-tier3-pkg-ca`.
pub fn issue_tier3_publisher_cert(
    ca_cert: &X509Certificate,
    ca_pem: &str,
    ca_key: &P384SigningKey,
    publisher_id: &str,
    now_unix: u64,
    validity_days: u64,
) -> Result<IssuedTier3Cert> {
    validate_admin_issuance_tier(PkiTier::Tier3App)?;
    if publisher_id.trim().is_empty() {
        return Err(AdminError::InvalidInput(
            "publisher_id must not be empty".to_owned(),
        ));
    }
    if ca_cert.pki_tiers() != [PkiTier::Tier3App] {
        return Err(AdminError::InvalidInput(
            "issuer CA is not a Tier-3 CA".to_owned(),
        ));
    }

    let leaf_key = P384SigningKey::generate()?;
    let serial_bytes = random_positive_serial()?;
    let subject_cn = format!("dinopkg-publisher:{}", publisher_id.trim());
    let not_after = now_unix.saturating_add(validity_days.max(1) * 86_400);

    let spki_der = encode_ec_p384_spki(&leaf_key.pubkey_sec1)?;
    let spki_sha256 = hex::encode(Sha256::digest(&spki_der));

    let tbs_der = encode_tier3_tbs_certificate(
        &serial_bytes,
        &ca_cert.subject_raw,
        now_unix,
        not_after,
        &subject_cn,
        &spki_der,
    )?;
    let sig_der = ca_key.sign_sha384_der(&tbs_der)?;
    let cert_der = encode_signed_container(&tbs_der, OID_ECDSA_WITH_SHA384, &sig_der)?;

    // Self-verify against core parser & CA signature before returning.
    let parsed = X509Certificate::from_der(&cert_der)?;
    parsed.verify_signature_by(ca_cert)?;
    if parsed.pki_tiers() != [PkiTier::Tier3App] || !parsed.has_code_signing_eku() {
        return Err(AdminError::InvalidInput(
            "issued certificate failed Tier-3 self-validation".to_owned(),
        ));
    }

    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let chain_pem = format!("{cert_pem}{ca_pem}");

    Ok(IssuedTier3Cert {
        serial_hex: parsed.serial_hex(),
        subject_cn,
        tier: 3,
        policy_oid: OID_DINOFORGE_TIER_3.to_owned(),
        spki_sha256,
        cert_pem,
        chain_pem,
        issued_at_ms: (now_unix as i64) * 1000,
        expires_at_ms: (not_after as i64) * 1000,
    })
}

/// Regenerates a signed RFC 5280 v2 Tier-3 CRL (`-----BEGIN X509 CRL-----`)
/// containing all revoked `(serial_hex, revoked_at_unix)` entries.
pub fn generate_tier3_crl(
    ca_cert: &X509Certificate,
    ca_key: &P384SigningKey,
    crl_number: u64,
    revoked_entries: &[(String, u64)],
    now_unix: u64,
) -> Result<String> {
    validate_admin_issuance_tier(PkiTier::Tier3App)?;
    if ca_cert.pki_tiers() != [PkiTier::Tier3App] {
        return Err(AdminError::InvalidInput(
            "CRL issuer CA is not a Tier-3 CA".to_owned(),
        ));
    }

    let next_update = now_unix.saturating_add(7 * 86_400);
    let tbs_der = encode_tbs_cert_list(
        &ca_cert.subject_raw,
        now_unix,
        next_update,
        crl_number,
        revoked_entries,
    )?;
    let sig_der = ca_key.sign_sha384_der(&tbs_der)?;
    let crl_der = encode_signed_container(&tbs_der, OID_ECDSA_WITH_SHA384, &sig_der)?;

    // Self-verify CRL with dinopkg_core::x509_pki before returning.
    let parsed_crl = X509Crl::from_der(&crl_der)?;
    parsed_crl.verify_signature_by(ca_cert)?;

    Ok(encode_pem("X509 CRL", &crl_der))
}

fn random_positive_serial() -> Result<Vec<u8>> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[0] &= 0x7F;
    if bytes[0] == 0 {
        bytes[0] = 0x01;
    }
    Ok(bytes.to_vec())
}
