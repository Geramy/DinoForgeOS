//! NIST P-384 Jacobian elliptic curve math, key loading/generation, and SHA-384 ECDSA signing.

use std::fs::File;
use std::io::Read;

use crypto_bigint::modular::constant_mod::{Residue, ResidueParams};
use crypto_bigint::{Encoding, U384, Zero, impl_modulus};
use der::asn1::{OctetStringRef, UintRef};
use der::{AnyRef, Decode, Reader, SliceReader, Tag};
use dinopkg_core::x509_pki::parse_pem_blocks;
use sha2::{Digest, Sha384};

use super::x509_der::encode_ecdsa_sig_der;
use crate::error::{AdminError, Result};

impl_modulus!(
    P384Field,
    U384,
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"
);
impl_modulus!(
    P384Order,
    U384,
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"
);

const P384_GX_HEX: &str =
    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";
const P384_GY_HEX: &str =
    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F";

#[derive(Clone, Copy)]
struct JacobianP384 {
    x: Residue<P384Field, { U384::LIMBS }>,
    y: Residue<P384Field, { U384::LIMBS }>,
    z: Residue<P384Field, { U384::LIMBS }>,
}

impl JacobianP384 {
    const fn infinity() -> Self {
        Self {
            x: Residue::ZERO,
            y: Residue::ONE,
            z: Residue::ZERO,
        }
    }

    fn generator() -> Self {
        Self {
            x: Residue::new(&U384::from_be_hex(P384_GX_HEX)),
            y: Residue::new(&U384::from_be_hex(P384_GY_HEX)),
            z: Residue::ONE,
        }
    }

    fn is_infinity(&self) -> bool {
        bool::from(self.z.retrieve().is_zero())
    }

    fn double(&self) -> Self {
        if self.is_infinity() || bool::from(self.y.retrieve().is_zero()) {
            return Self::infinity();
        }
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x * gamma;
        let prod = (self.x - delta) * (self.x + delta);
        let alpha = prod + prod + prod;

        let beta2 = beta + beta;
        let beta4 = beta2 + beta2;
        let beta8 = beta4 + beta4;
        let x3 = alpha.square() - beta8;
        let z3 = (self.y + self.z).square() - gamma - delta;

        let gamma2 = gamma.square();
        let g2_2 = gamma2 + gamma2;
        let g2_4 = g2_2 + g2_2;
        let g2_8 = g2_4 + g2_4;
        let y3 = alpha * (beta4 - x3) - g2_8;

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x * z2z2;
        let u2 = other.x * z1z1;
        let s1 = self.y * other.z * z2z2;
        let s2 = other.y * self.z * z1z1;

        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            }
            return Self::infinity();
        }

        let h = u2 - u1;
        let h2 = h + h;
        let i = h2.square();
        let j = h * i;
        let s_diff = s2 - s1;
        let r = s_diff + s_diff;
        let v = u1 * i;

        let x3 = r.square() - j - (v + v);
        let s1j = s1 * j;
        let y3 = r * (v - x3) - (s1j + s1j);
        let z3 = ((self.z + other.z).square() - z1z1 - z2z2) * h;

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul_base(scalar: &U384) -> Option<(U384, U384)> {
        let g = Self::generator();
        let mut acc = Self::infinity();
        for bit_idx in (0..384).rev() {
            acc = acc.double();
            if scalar.bit_vartime(bit_idx) {
                acc = acc.add(&g);
            }
        }
        if acc.is_infinity() {
            return None;
        }
        let (z_inv, ok) = acc.z.invert();
        if !bool::from(ok) {
            return None;
        }
        let z2_inv = z_inv.square();
        let z3_inv = z2_inv * z_inv;
        let ax = (acc.x * z2_inv).retrieve();
        let ay = (acc.y * z3_inv).retrieve();
        Some((ax, ay))
    }
}

#[derive(Clone)]
pub struct P384SigningKey {
    scalar: U384,
    pub pubkey_sec1: Vec<u8>,
}

impl core::fmt::Debug for P384SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("P384SigningKey")
            .field("pubkey_len", &self.pubkey_sec1.len())
            .finish_non_exhaustive()
    }
}

impl P384SigningKey {
    pub fn generate() -> Result<Self> {
        let mut urandom = File::open("/dev/urandom")?;
        for _ in 0..64 {
            let mut raw = [0u8; 48];
            urandom.read_exact(&mut raw)?;
            let d = U384::from_be_slice(&raw);
            if !bool::from(d.is_zero())
                && d < P384Order::MODULUS
                && let Some(key) = Self::from_scalar(d)
            {
                return Ok(key);
            }
        }
        Err(AdminError::InvalidInput(
            "CSPRNG failed to generate valid P-384 private scalar".to_owned(),
        ))
    }

    pub fn from_scalar(scalar: U384) -> Option<Self> {
        if bool::from(scalar.is_zero()) || scalar >= P384Order::MODULUS {
            return None;
        }
        let (qx, qy) = JacobianP384::scalar_mul_base(&scalar)?;
        let mut pubkey_sec1 = Vec::with_capacity(97);
        pubkey_sec1.push(0x04);
        pubkey_sec1.extend_from_slice(&qx.to_be_bytes());
        pubkey_sec1.extend_from_slice(&qy.to_be_bytes());
        Some(Self {
            scalar,
            pubkey_sec1,
        })
    }

    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        let der = if let Ok(text) = core::str::from_utf8(input) {
            if text.contains("-----BEGIN EC PRIVATE KEY-----") {
                parse_pem_blocks(text, "EC PRIVATE KEY")?
                    .into_iter()
                    .next()
                    .ok_or_else(|| AdminError::InvalidInput("empty EC PRIVATE KEY PEM".to_owned()))?
            } else if text.contains("-----BEGIN PRIVATE KEY-----") {
                parse_pem_blocks(text, "PRIVATE KEY")?
                    .into_iter()
                    .next()
                    .ok_or_else(|| AdminError::InvalidInput("empty PRIVATE KEY PEM".to_owned()))?
            } else {
                input.to_vec()
            }
        } else {
            input.to_vec()
        };

        parse_p384_private_key_der(&der)
    }

    pub fn sign_sha384_der(&self, message: &[u8]) -> Result<Vec<u8>> {
        let digest: [u8; 48] = Sha384::digest(message).into();
        let z_raw = U384::from_be_slice(&digest);
        let z = Residue::<P384Order, { U384::LIMBS }>::new(&z_raw);
        let d = Residue::<P384Order, { U384::LIMBS }>::new(&self.scalar);

        let mut urandom = File::open("/dev/urandom")?;
        for _ in 0..128 {
            let mut k_bytes = [0u8; 48];
            urandom.read_exact(&mut k_bytes)?;
            let k_int = U384::from_be_slice(&k_bytes);
            if bool::from(k_int.is_zero()) || k_int >= P384Order::MODULUS {
                continue;
            }
            let Some((rx, _ry)) = JacobianP384::scalar_mul_base(&k_int) else {
                continue;
            };
            let r_mod = Residue::<P384Order, { U384::LIMBS }>::new(&rx);
            let r_int = r_mod.retrieve();
            if bool::from(r_int.is_zero()) {
                continue;
            }
            let k_res = Residue::<P384Order, { U384::LIMBS }>::new(&k_int);
            let (k_inv, inv_ok) = k_res.invert();
            if !bool::from(inv_ok) {
                continue;
            }
            let s_res = k_inv * (z + r_mod * d);
            let s_int = s_res.retrieve();
            if bool::from(s_int.is_zero()) {
                continue;
            }
            return encode_ecdsa_sig_der(&r_int.to_be_bytes(), &s_int.to_be_bytes());
        }

        Err(AdminError::InvalidInput(
            "failed to sign ECDSA P-384 payload".to_owned(),
        ))
    }
}

fn parse_p384_private_key_der(der: &[u8]) -> Result<P384SigningKey> {
    let mut outer = SliceReader::new(der)
        .map_err(|e| AdminError::InvalidInput(format!("invalid private key DER: {e}")))?;

    let scalar_bytes = outer
        .sequence(|seq| {
            let version = UintRef::decode(seq)?;
            let next_tag = seq.peek_tag()?;
            if next_tag == Tag::OctetString {
                let _ = version;
                let oct = OctetStringRef::decode(seq)?;
                while !seq.is_finished() {
                    let _ = AnyRef::decode(seq)?;
                }
                Ok(oct.as_bytes().to_vec())
            } else {
                let _alg = AnyRef::decode(seq)?;
                let pk_oct = OctetStringRef::decode(seq)?;
                while !seq.is_finished() {
                    let _ = AnyRef::decode(seq)?;
                }
                let mut inner_reader = SliceReader::new(pk_oct.as_bytes())?;
                inner_reader.sequence(|ec_seq| {
                    let _v = UintRef::decode(ec_seq)?;
                    let priv_oct = OctetStringRef::decode(ec_seq)?;
                    while !ec_seq.is_finished() {
                        let _ = AnyRef::decode(ec_seq)?;
                    }
                    Ok(priv_oct.as_bytes().to_vec())
                })
            }
        })
        .map_err(|e| AdminError::InvalidInput(format!("failed to parse P-384 private key: {e}")))?;

    if scalar_bytes.len() > 48 || scalar_bytes.is_empty() {
        return Err(AdminError::InvalidInput(format!(
            "unexpected P-384 private scalar length {} (expected <= 48)",
            scalar_bytes.len()
        )));
    }
    let mut padded = [0u8; 48];
    padded[48 - scalar_bytes.len()..].copy_from_slice(&scalar_bytes);
    let d = U384::from_be_slice(&padded);
    P384SigningKey::from_scalar(d).ok_or_else(|| {
        AdminError::InvalidInput("P-384 private key scalar out of curve order range".to_owned())
    })
}
