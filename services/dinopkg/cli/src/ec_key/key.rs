//! `EcCurve` and `EcSigningKey` PEM/DER loading, generation, signing, and PKCS#10 CSR builder.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crypto_bigint::modular::constant_mod::ResidueParams;
use crypto_bigint::{U256, U384, Zero};
use der::asn1::{BitStringRef, ObjectIdentifier, OctetStringRef};
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, TagNumber};
use dinopkg_core::x509_pki::parse_pem_blocks;
use sha2::{Digest, Sha256, Sha384};

use super::der_asn1::{der_err, der_wrap_explicit, der_wrap_sequence, encode_pem, encode_rdn};
use super::rfc6979::{
    P256Order, P384Order, scalar_mul_base_p256, scalar_mul_base_p384, sign_rfc6979_p256,
    sign_rfc6979_p384,
};
use crate::error::{CliError, Result};

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_O: &str = "2.5.4.10";
const OID_OU: &str = "2.5.4.11";
const OID_CN: &str = "2.5.4.3";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P384,
    P256,
}

impl EcCurve {
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::P384 => OID_SECP384R1,
            Self::P256 => OID_PRIME256V1,
        }
    }

    pub const fn sig_alg_oid(self) -> &'static str {
        match self {
            Self::P384 => OID_ECDSA_WITH_SHA384,
            Self::P256 => OID_ECDSA_WITH_SHA256,
        }
    }

    pub const fn coord_len(self) -> usize {
        match self {
            Self::P384 => 48,
            Self::P256 => 32,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EcSigningKey {
    pub curve: EcCurve,
    scalar_be: Vec<u8>,
    pubkey_sec1: Vec<u8>,
}

impl core::fmt::Debug for EcSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcSigningKey")
            .field("curve", &self.curve)
            .field("pubkey_len", &self.pubkey_sec1.len())
            .finish_non_exhaustive()
    }
}

impl EcSigningKey {
    /// Generates a fresh NIST P-384 ECDSA private keypair using OS CSPRNG entropy.
    pub fn generate_p384() -> Result<Self> {
        let mut urandom = File::open("/dev/urandom").map_err(|e| {
            CliError::InvalidArg(format!("failed to open /dev/urandom for P-384 keygen: {e}"))
        })?;
        let mut buf = [0u8; 48];
        for _ in 0..64 {
            urandom.read_exact(&mut buf)?;
            let d = U384::from_be_slice(&buf);
            if !bool::from(d.is_zero()) && d < P384Order::MODULUS {
                let pubkey_sec1 = scalar_mul_base_p384(&d)?;
                return Ok(Self {
                    curve: EcCurve::P384,
                    scalar_be: buf.to_vec(),
                    pubkey_sec1,
                });
            }
        }
        Err(CliError::InvalidArg(
            "failed to sample valid P-384 scalar from /dev/urandom".into(),
        ))
    }

    /// Loads an EC private key from SEC1 (`EC PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`) PEM.
    pub fn from_pem_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        Self::from_pem_str(&text)
    }

    pub fn from_pem_str(pem: &str) -> Result<Self> {
        if pem.contains("-----BEGIN EC PRIVATE KEY-----") {
            let blocks = parse_pem_blocks(pem, "EC PRIVATE KEY")?;
            let der = blocks
                .into_iter()
                .next()
                .ok_or_else(|| CliError::InvalidArg("empty EC PRIVATE KEY PEM".into()))?;
            return Self::from_sec1_der(&der, None);
        }
        if pem.contains("-----BEGIN PRIVATE KEY-----") {
            let blocks = parse_pem_blocks(pem, "PRIVATE KEY")?;
            let der = blocks
                .into_iter()
                .next()
                .ok_or_else(|| CliError::InvalidArg("empty PRIVATE KEY PEM".into()))?;
            return Self::from_pkcs8_der(&der);
        }
        Err(CliError::InvalidArg(
            "unsupported EC private key PEM (expected EC PRIVATE KEY or PRIVATE KEY)".into(),
        ))
    }

    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self> {
        let mut r = SliceReader::new(der_bytes)
            .map_err(|e| CliError::InvalidArg(format!("invalid PKCS#8 DER: {e}")))?;
        let (curve_oid, inner_sec1) = r
            .sequence(|seq| {
                let _ver = u8::decode(seq)?;
                let curve_oid = seq.sequence(|alg| {
                    let alg_oid = ObjectIdentifier::decode(alg)?.to_string();
                    if alg_oid != OID_EC_PUBLIC_KEY {
                        return Err(der::ErrorKind::Value {
                            tag: Tag::ObjectIdentifier,
                        }
                        .into());
                    }
                    let curve = ObjectIdentifier::decode(alg)?.to_string();
                    Ok(curve)
                })?;
                let octets = OctetStringRef::decode(seq)?;
                Ok((curve_oid, octets.as_bytes().to_vec()))
            })
            .map_err(|e| CliError::InvalidArg(format!("failed to parse PKCS#8 EC key: {e}")))?;

        let curve = curve_from_oid(&curve_oid)?;
        Self::from_sec1_der(&inner_sec1, Some(curve))
    }

    pub fn from_sec1_der(der_bytes: &[u8], expected_curve: Option<EcCurve>) -> Result<Self> {
        let mut r = SliceReader::new(der_bytes)
            .map_err(|e| CliError::InvalidArg(format!("invalid SEC1 EC key DER: {e}")))?;
        let (priv_bytes, param_curve_oid) = r
            .sequence(|seq| {
                let _ver = u8::decode(seq)?;
                let priv_octets = OctetStringRef::decode(seq)?.as_bytes().to_vec();
                let mut curve_oid = None;
                while !seq.is_finished() {
                    let hdr = seq.peek_header()?;
                    if let Tag::ContextSpecific { number, .. } = hdr.tag {
                        let any = AnyRef::decode(seq)?;
                        if number == TagNumber::new(0) {
                            let mut pr = SliceReader::new(any.value())?;
                            curve_oid = Some(ObjectIdentifier::decode(&mut pr)?.to_string());
                        }
                    } else {
                        let _ = AnyRef::decode(seq)?;
                    }
                }
                Ok((priv_octets, curve_oid))
            })
            .map_err(|e| CliError::InvalidArg(format!("failed to parse SEC1 ECPrivateKey: {e}")))?;

        let curve = match (expected_curve, param_curve_oid.as_deref()) {
            (Some(c), _) => c,
            (None, Some(oid)) => curve_from_oid(oid)?,
            (None, None) => match priv_bytes.len() {
                48 => EcCurve::P384,
                32 => EcCurve::P256,
                other => {
                    return Err(CliError::InvalidArg(format!(
                        "cannot infer EC curve from {other}-byte private scalar"
                    )));
                }
            },
        };

        let coord_len = curve.coord_len();
        if priv_bytes.len() > coord_len {
            return Err(CliError::InvalidArg(format!(
                "EC scalar length {} exceeds curve size {coord_len}",
                priv_bytes.len()
            )));
        }
        let mut scalar_be = vec![0u8; coord_len];
        scalar_be[coord_len - priv_bytes.len()..].copy_from_slice(&priv_bytes);

        let pubkey_sec1 = match curve {
            EcCurve::P384 => {
                let d = U384::from_be_slice(&scalar_be);
                if bool::from(d.is_zero()) || d >= P384Order::MODULUS {
                    return Err(CliError::InvalidArg("P-384 scalar out of range".into()));
                }
                scalar_mul_base_p384(&d)?
            }
            EcCurve::P256 => {
                let d = U256::from_be_slice(&scalar_be);
                if bool::from(d.is_zero()) || d >= P256Order::MODULUS {
                    return Err(CliError::InvalidArg("P-256 scalar out of range".into()));
                }
                scalar_mul_base_p256(&d)?
            }
        };

        Ok(Self {
            curve,
            scalar_be,
            pubkey_sec1,
        })
    }

    pub fn pubkey_sec1(&self) -> &[u8] {
        &self.pubkey_sec1
    }

    /// Encodes this private key as RFC 5915 SEC1 PEM (`-----BEGIN EC PRIVATE KEY-----`).
    pub fn to_sec1_pem(&self) -> Result<String> {
        let der = self.to_sec1_der()?;
        Ok(encode_pem("EC PRIVATE KEY", &der))
    }

    pub fn to_sec1_der(&self) -> Result<Vec<u8>> {
        let curve_oid = ObjectIdentifier::new_unwrap(self.curve.oid_str());
        let param_der = der_wrap_explicit(0, &curve_oid.to_der().map_err(der_err)?);
        let pk_bits = BitStringRef::from_bytes(&self.pubkey_sec1).map_err(der_err)?;
        let pk_der = der_wrap_explicit(1, &pk_bits.to_der().map_err(der_err)?);

        let mut body = Vec::new();
        body.extend_from_slice(&1u8.to_der().map_err(der_err)?);
        let priv_oct = OctetStringRef::new(&self.scalar_be).map_err(der_err)?;
        body.extend_from_slice(&priv_oct.to_der().map_err(der_err)?);
        body.extend_from_slice(&param_der);
        body.extend_from_slice(&pk_der);
        Ok(der_wrap_sequence(&body))
    }

    pub fn save_sec1_pem(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let pem = self.to_sec1_pem()?;
        fs::write(path, pem.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Deterministic RFC 6979 ECDSA signature (DER-encoded `SEQUENCE { INTEGER r, INTEGER s }`).
    pub fn sign_der(&self, payload: &[u8]) -> Result<Vec<u8>> {
        match self.curve {
            EcCurve::P384 => {
                let digest: [u8; 48] = Sha384::digest(payload).into();
                sign_rfc6979_p384(&self.scalar_be, &digest)
            }
            EcCurve::P256 => {
                let digest: [u8; 32] = Sha256::digest(payload).into();
                sign_rfc6979_p256(&self.scalar_be, &digest)
            }
        }
    }

    /// Builds a signed RFC 2986 PKCS#10 Certificate Signing Request PEM.
    pub fn build_pkcs10_csr_pem(&self, org: &str, ou: &str, cn: &str) -> Result<String> {
        let o_oid = ObjectIdentifier::new_unwrap(OID_O);
        let ou_oid = ObjectIdentifier::new_unwrap(OID_OU);
        let cn_oid = ObjectIdentifier::new_unwrap(OID_CN);

        let rdn_o = encode_rdn(&o_oid, org)?;
        let rdn_ou = encode_rdn(&ou_oid, ou)?;
        let rdn_cn = encode_rdn(&cn_oid, cn)?;
        let mut name_body = Vec::new();
        name_body.extend_from_slice(&rdn_o);
        name_body.extend_from_slice(&rdn_ou);
        name_body.extend_from_slice(&rdn_cn);
        let subject_der = der_wrap_sequence(&name_body);

        let ec_pub_oid = ObjectIdentifier::new_unwrap(OID_EC_PUBLIC_KEY);
        let curve_oid = ObjectIdentifier::new_unwrap(self.curve.oid_str());
        let mut alg_body = Vec::new();
        alg_body.extend_from_slice(&ec_pub_oid.to_der().map_err(der_err)?);
        alg_body.extend_from_slice(&curve_oid.to_der().map_err(der_err)?);
        let alg_seq = der_wrap_sequence(&alg_body);

        let pk_bits = BitStringRef::from_bytes(&self.pubkey_sec1).map_err(der_err)?;
        let mut spki_body = Vec::new();
        spki_body.extend_from_slice(&alg_seq);
        spki_body.extend_from_slice(&pk_bits.to_der().map_err(der_err)?);
        let spki_der = der_wrap_sequence(&spki_body);

        let mut cri_body = Vec::new();
        cri_body.extend_from_slice(&0u8.to_der().map_err(der_err)?);
        cri_body.extend_from_slice(&subject_der);
        cri_body.extend_from_slice(&spki_der);
        // Empty attributes [0] IMPLICIT SET OF Attribute -> 0xA0 0x00
        cri_body.extend_from_slice(&[0xA0, 0x00]);
        let cri_der = der_wrap_sequence(&cri_body);

        let sig_der = self.sign_der(&cri_der)?;
        let sig_alg_oid = ObjectIdentifier::new_unwrap(self.curve.sig_alg_oid());
        let sig_alg_seq = der_wrap_sequence(&sig_alg_oid.to_der().map_err(der_err)?);
        let sig_bits = BitStringRef::from_bytes(&sig_der).map_err(der_err)?;

        let mut csr_body = Vec::new();
        csr_body.extend_from_slice(&cri_der);
        csr_body.extend_from_slice(&sig_alg_seq);
        csr_body.extend_from_slice(&sig_bits.to_der().map_err(der_err)?);
        let csr_der = der_wrap_sequence(&csr_body);
        Ok(encode_pem("CERTIFICATE REQUEST", &csr_der))
    }
}

fn curve_from_oid(oid: &str) -> Result<EcCurve> {
    match oid {
        OID_SECP384R1 => Ok(EcCurve::P384),
        OID_PRIME256V1 => Ok(EcCurve::P256),
        other => Err(CliError::InvalidArg(format!(
            "unsupported EC curve OID '{other}' (expected secp384r1 or prime256v1)"
        ))),
    }
}
