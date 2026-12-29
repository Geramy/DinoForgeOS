use der::asn1::BitStringRef;
use der::{AnyRef, Decode, Encode, Reader, SliceReader};

use super::cert::{X509Certificate, parse_pem_blocks, strip_leading_zeros, verify_ecdsa_by_alg};
use super::parse::{parse_algorithm_identifier, parse_tbs_cert_list};
use crate::error::{DinopkgError, Result};

/// Parsed X.509 Certificate Revocation List (`CertificateList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Crl {
    pub tbs_raw: Vec<u8>,
    pub signature_alg_oid: String,
    pub issuer_raw: Vec<u8>,
    pub this_update: u64,
    pub next_update: Option<u64>,
    pub revoked_serials: Vec<Vec<u8>>,
    pub signature_bytes: Vec<u8>,
}

impl X509Crl {
    /// Parses either PEM (`-----BEGIN X509 CRL-----`) or raw DER CRL bytes.
    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        if let Ok(text) = core::str::from_utf8(input)
            && text.contains("-----BEGIN X509 CRL-----")
        {
            let ders = parse_pem_blocks(text, "X509 CRL")?;
            let first = ders
                .into_iter()
                .next()
                .ok_or_else(|| DinopkgError::X509("empty PEM CRL".to_owned()))?;
            return Self::from_der(&first);
        }
        Self::from_der(input)
    }

    /// Parses a DER-encoded RFC 5280 `CertificateList`.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let mut reader = SliceReader::new(der_bytes)
            .map_err(|e| DinopkgError::X509(format!("invalid DER CRL: {e}")))?;
        let crl = reader
            .sequence(|outer| {
                let tbs_any = AnyRef::decode(outer)?;
                let tbs_raw = tbs_any.to_der()?;
                let sig_alg_oid = parse_algorithm_identifier(outer)?.0;
                let sig_bits = BitStringRef::decode(outer)?;
                let signature_bytes = sig_bits.raw_bytes().to_vec();
                parse_tbs_cert_list(&tbs_raw, sig_alg_oid, signature_bytes)
            })
            .map_err(|e| DinopkgError::X509(format!("failed to parse X.509 CRL: {e}")))?;

        if !reader.is_finished() {
            return Err(DinopkgError::X509("trailing bytes after CRL".to_owned()));
        }
        Ok(crl)
    }

    /// Verifies this CRL's ECDSA signature against `issuer`.
    pub fn verify_signature_by(&self, issuer: &X509Certificate) -> Result<()> {
        if self.issuer_raw != issuer.subject_raw {
            return Err(DinopkgError::X509(
                "CRL issuer does not match CA subject".to_owned(),
            ));
        }
        verify_ecdsa_by_alg(
            &self.signature_alg_oid,
            issuer.spki_curve_oid.as_deref(),
            &issuer.public_key_bytes,
            &self.tbs_raw,
            &self.signature_bytes,
        )
    }

    /// Checks whether `serial` is listed in this CRL (normalized big-endian comparison).
    pub fn is_serial_revoked(&self, serial: &[u8]) -> bool {
        let norm = strip_leading_zeros(serial);
        self.revoked_serials
            .iter()
            .any(|s| strip_leading_zeros(s) == norm)
    }
}
