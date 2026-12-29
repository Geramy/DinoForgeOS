use base64::Engine as _;
use der::asn1::BitStringRef;
use der::{AnyRef, Decode, Encode, Reader, SliceReader};

use super::parse::{parse_algorithm_identifier, parse_tbs_certificate};
use super::{
    OID_DINOFORGE_TIER_0, OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3,
    OID_DINOFORGE_TIER_4, OID_EC_PUBLIC_KEY, OID_ECDSA_WITH_SHA256, OID_ECDSA_WITH_SHA384,
    OID_KP_CLIENT_AUTH, OID_KP_CODE_SIGNING, OID_KP_SERVER_AUTH, OID_PRIME256V1, OID_SECP384R1,
};
use crate::ecdsa_nist::{verify_ecdsa_p256_sha256, verify_ecdsa_p384_sha384};
use crate::error::{DinopkgError, Result};

/// DinoForgeOS 5-Tier PKI certificate tiers (`1.3.6.1.4.1.61337.1.<tier>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PkiTier {
    /// `1.3.6.1.4.1.61337.1.0` — Kernel / Bootloader / Base OS
    Tier0Kernel = 0,
    /// `1.3.6.1.4.1.61337.1.1` — Drivers / Firmware / SysConfig
    Tier1Driver = 1,
    /// `1.3.6.1.4.1.61337.1.2` — System Daemons (`sessiond`, `userd`, `serviced`, `loom-ui`, `dinopkg`, `sshd`)
    Tier2System = 2,
    /// `1.3.6.1.4.1.61337.1.3` — User/Publisher Apps ONLY
    Tier3App = 3,
    /// `1.3.6.1.4.1.61337.1.4` — Network & Service TLS (`serverAuth`, `clientAuth`, NO `codeSigning`!)
    Tier4Tls = 4,
}

impl PkiTier {
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::Tier0Kernel => OID_DINOFORGE_TIER_0,
            Self::Tier1Driver => OID_DINOFORGE_TIER_1,
            Self::Tier2System => OID_DINOFORGE_TIER_2,
            Self::Tier3App => OID_DINOFORGE_TIER_3,
            Self::Tier4Tls => OID_DINOFORGE_TIER_4,
        }
    }

    pub fn from_oid_str(oid: &str) -> Option<Self> {
        match oid {
            OID_DINOFORGE_TIER_0 => Some(Self::Tier0Kernel),
            OID_DINOFORGE_TIER_1 => Some(Self::Tier1Driver),
            OID_DINOFORGE_TIER_2 => Some(Self::Tier2System),
            OID_DINOFORGE_TIER_3 => Some(Self::Tier3App),
            OID_DINOFORGE_TIER_4 => Some(Self::Tier4Tls),
            _ => None,
        }
    }
}

/// Code/package artifact classification verified against the 5-Tier PKI policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactClass {
    Tier0Kernel,
    Tier1Driver,
    Tier2System,
    Tier3App,
}

impl ArtifactClass {
    pub const fn required_tier(self) -> PkiTier {
        match self {
            Self::Tier0Kernel => PkiTier::Tier0Kernel,
            Self::Tier1Driver => PkiTier::Tier1Driver,
            Self::Tier2System => PkiTier::Tier2System,
            Self::Tier3App => PkiTier::Tier3App,
        }
    }
}

/// TLS authentication usage for Tier-4 network/service certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsUsage {
    ServerAuth,
    ClientAuth,
}

/// Parsed X.509 `BasicConstraints` extension (`2.5.29.19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
}

/// Parsed X.509 `KeyUsage` bitflags (`2.5.29.15`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyUsageBits {
    pub digital_signature: bool,
    pub non_repudiation: bool,
    pub key_encipherment: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
}

/// Parsed X.509 v3 certificate with exact DER `TBSCertificate` bytes for signature checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Certificate {
    pub raw_der: Vec<u8>,
    pub tbs_raw: Vec<u8>,
    pub version: u8,
    pub serial_number: Vec<u8>,
    pub signature_alg_oid: String,
    pub issuer_raw: Vec<u8>,
    pub subject_raw: Vec<u8>,
    pub subject_cn: Option<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub spki_alg_oid: String,
    pub spki_curve_oid: Option<String>,
    pub public_key_bytes: Vec<u8>,
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<KeyUsageBits>,
    pub ext_key_usage: Vec<String>,
    pub certificate_policies: Vec<String>,
    pub signature_bytes: Vec<u8>,
}

impl X509Certificate {
    /// Parses either PEM (`-----BEGIN CERTIFICATE-----`) or raw DER bytes.
    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        if let Ok(text) = core::str::from_utf8(input)
            && text.contains("-----BEGIN CERTIFICATE-----")
        {
            let ders = parse_pem_blocks(text, "CERTIFICATE")?;
            let first = ders
                .into_iter()
                .next()
                .ok_or_else(|| DinopkgError::X509("empty PEM certificate".to_owned()))?;
            return Self::from_der(&first);
        }
        Self::from_der(input)
    }

    /// Parses a single DER-encoded X.509 certificate.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let mut reader = SliceReader::new(der_bytes)
            .map_err(|e| DinopkgError::X509(format!("invalid DER certificate: {e}")))?;

        let cert = reader
            .sequence(|outer| {
                let tbs_start = usize::try_from(u32::from(outer.position())).unwrap_or(0);
                let tbs_any = AnyRef::decode(outer)?;
                let tbs_raw = tbs_any.to_der()?;
                let _ = tbs_start;

                let sig_alg_oid = parse_algorithm_identifier(outer)?.0;
                let sig_bits = BitStringRef::decode(outer)?;
                let signature_bytes = sig_bits.raw_bytes().to_vec();

                parse_tbs_certificate(&tbs_raw, der_bytes.to_vec(), sig_alg_oid, signature_bytes)
            })
            .map_err(|e| DinopkgError::X509(format!("failed to parse X.509 certificate: {e}")))?;

        if !reader.is_finished() {
            return Err(DinopkgError::X509(
                "trailing bytes after X.509 certificate".to_owned(),
            ));
        }
        Ok(cert)
    }

    /// Returns canonical big-endian serial bytes with leading zero padding stripped.
    pub fn normalized_serial(&self) -> &[u8] {
        strip_leading_zeros(&self.serial_number)
    }

    /// Lowercase hex representation of the certificate serial number.
    pub fn serial_hex(&self) -> String {
        hex::encode(self.normalized_serial())
    }

    /// Extracts all DinoForgeOS 5-Tier policy OIDs present in `CertificatePolicies`.
    pub fn pki_tiers(&self) -> Vec<PkiTier> {
        self.certificate_policies
            .iter()
            .filter_map(|oid| PkiTier::from_oid_str(oid))
            .collect()
    }

    /// Returns `true` if `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`) is in ExtendedKeyUsage.
    pub fn has_code_signing_eku(&self) -> bool {
        self.ext_key_usage
            .iter()
            .any(|oid| oid == OID_KP_CODE_SIGNING)
    }

    /// Returns `true` if `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`) is in ExtendedKeyUsage.
    pub fn has_server_auth_eku(&self) -> bool {
        self.ext_key_usage.iter().any(|oid| oid == OID_KP_SERVER_AUTH)
    }

    /// Returns `true` if `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`) is in ExtendedKeyUsage.
    pub fn has_client_auth_eku(&self) -> bool {
        self.ext_key_usage.iter().any(|oid| oid == OID_KP_CLIENT_AUTH)
    }

    /// Checks validity window (`not_before <= now_unix <= not_after`).
    pub fn check_validity(&self, now_unix: u64) -> Result<()> {
        if now_unix < self.not_before {
            return Err(DinopkgError::X509(format!(
                "certificate '{}' not yet valid (notBefore={} > now={})",
                self.subject_cn.as_deref().unwrap_or("<unknown>"),
                self.not_before,
                now_unix
            )));
        }
        if now_unix > self.not_after {
            return Err(DinopkgError::X509(format!(
                "certificate '{}' expired (notAfter={} < now={})",
                self.subject_cn.as_deref().unwrap_or("<unknown>"),
                self.not_after,
                now_unix
            )));
        }
        Ok(())
    }

    /// Verifies this certificate's ECDSA signature using `issuer`'s public key.
    pub fn verify_signature_by(&self, issuer: &X509Certificate) -> Result<()> {
        verify_ecdsa_by_alg(
            &self.signature_alg_oid,
            issuer.spki_curve_oid.as_deref(),
            &issuer.public_key_bytes,
            &self.tbs_raw,
            &self.signature_bytes,
        )
    }

    /// Verifies an arbitrary detached payload signature created by this certificate's private key.
    pub fn verify_payload_signature(&self, payload: &[u8], signature_der: &[u8]) -> Result<()> {
        if self.spki_alg_oid != OID_EC_PUBLIC_KEY {
            return Err(DinopkgError::X509(format!(
                "unsupported SPKI algorithm '{}'",
                self.spki_alg_oid
            )));
        }
        match self.spki_curve_oid.as_deref() {
            Some(OID_SECP384R1) => {
                verify_ecdsa_p384_sha384(&self.public_key_bytes, payload, signature_der)
            }
            Some(OID_PRIME256V1) => {
                verify_ecdsa_p256_sha256(&self.public_key_bytes, payload, signature_der)
            }
            other => Err(DinopkgError::X509(format!(
                "unsupported EC curve OID {other:?}"
            ))),
        }
    }
}

/// Parses all PEM blocks of `label` (e.g. `"CERTIFICATE"`, `"X509 CRL"`) into DER byte vectors.
pub fn parse_pem_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>> {
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == begin_marker {
            in_block = true;
            b64.clear();
        } else if line == end_marker {
            if !in_block {
                return Err(DinopkgError::X509(format!(
                    "unexpected {end_marker} without matching BEGIN"
                )));
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map_err(|e| DinopkgError::X509(format!("invalid PEM base64: {e}")))?;
            blocks.push(der);
            in_block = false;
            b64.clear();
        } else if in_block {
            b64.push_str(line);
        }
    }
    if in_block {
        return Err(DinopkgError::X509(format!("unterminated PEM block {begin_marker}")));
    }
    Ok(blocks)
}

pub(super) fn verify_ecdsa_by_alg(
    sig_alg_oid: &str,
    curve_oid: Option<&str>,
    pubkey: &[u8],
    tbs: &[u8],
    sig_der: &[u8],
) -> Result<()> {
    match (sig_alg_oid, curve_oid) {
        (OID_ECDSA_WITH_SHA384, Some(OID_SECP384R1)) => {
            verify_ecdsa_p384_sha384(pubkey, tbs, sig_der)
        }
        (OID_ECDSA_WITH_SHA256, Some(OID_PRIME256V1)) => {
            verify_ecdsa_p256_sha256(pubkey, tbs, sig_der)
        }
        _ => Err(DinopkgError::X509(format!(
            "unsupported signature/curve combination ({sig_alg_oid}, {curve_oid:?})"
        ))),
    }
}

pub(super) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    if first_nonzero == bytes.len() && !bytes.is_empty() {
        &bytes[bytes.len() - 1..]
    } else {
        &bytes[first_nonzero..]
    }
}
