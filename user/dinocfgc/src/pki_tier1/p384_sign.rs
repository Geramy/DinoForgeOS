use anyhow::{Context, Result, bail};
use crypto_bigint::modular::constant_mod::{Residue, ResidueParams};
use crypto_bigint::{Encoding as _, U384, Zero, impl_modulus};
use der::asn1::{ObjectIdentifier, OctetStringRef, UintRef};
use der::{AnyRef, Decode, Reader, SliceReader, Tag, TagNumber};
use kernel_crypto_pki::{parse_pem_blocks, verify_ecdsa_p384_sha384};
use sha2::{Digest, Sha384};

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";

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

const P384_B_HEX: &str =
    "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF";
const P384_GX_HEX: &str =
    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";
const P384_GY_HEX: &str =
    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F";

/// Parses a NIST P-384 (`secp384r1`) EC private key from SEC1 (`EC PRIVATE KEY`) or PKCS#8
/// (`PRIVATE KEY`) PEM or raw DER bytes.
pub fn parse_p384_private_key_pem_or_der(input: &[u8]) -> Result<[u8; 48]> {
    if let Ok(text) = core::str::from_utf8(input) {
        if text.contains("-----BEGIN EC PRIVATE KEY-----") {
            let ders = parse_pem_blocks(text, "EC PRIVATE KEY")
                .map_err(|e| anyhow::anyhow!("invalid SEC1 PEM key: {e}"))?;
            let first = ders.first().context("empty EC PRIVATE KEY PEM block")?;
            return parse_sec1_ec_private_key(first);
        }
        if text.contains("-----BEGIN PRIVATE KEY-----") {
            let ders = parse_pem_blocks(text, "PRIVATE KEY")
                .map_err(|e| anyhow::anyhow!("invalid PKCS#8 PEM key: {e}"))?;
            let first = ders.first().context("empty PRIVATE KEY PEM block")?;
            return parse_pkcs8_p384_private_key(first);
        }
    }
    parse_sec1_ec_private_key(input).or_else(|_| parse_pkcs8_p384_private_key(input))
}

fn parse_sec1_ec_private_key(der_bytes: &[u8]) -> Result<[u8; 48]> {
    let mut reader = SliceReader::new(der_bytes)
        .map_err(|e| anyhow::anyhow!("malformed SEC1 DER reader: {e}"))?;
    let scalar = reader
        .sequence(|seq| {
            let ver = UintRef::decode(seq)?;
            if ver.as_bytes() != [1] {
                return Err(der::ErrorKind::Value { tag: Tag::Integer }.into());
            }
            let priv_octets = OctetStringRef::decode(seq)?;
            let mut curve_ok = true;
            while !seq.is_finished() {
                if let Tag::ContextSpecific { number, .. } = seq.peek_tag()?
                    && number == TagNumber::new(0)
                {
                    let inner = der::asn1::ContextSpecific::<ObjectIdentifier>::decode_explicit(
                        seq,
                        TagNumber::new(0),
                    )?;
                    if let Some(c) = inner
                        && c.value.to_string() != OID_SECP384R1
                    {
                        curve_ok = false;
                    }
                } else {
                    let _ = AnyRef::decode(seq)?;
                }
            }
            if !curve_ok {
                return Err(der::ErrorKind::Value {
                    tag: Tag::ObjectIdentifier,
                }
                .into());
            }
            Ok(priv_octets.as_bytes().to_vec())
        })
        .map_err(|e| anyhow::anyhow!("failed to decode SEC1 ECPrivateKey: {e}"))?;
    if !reader.is_finished() {
        bail!("trailing bytes after SEC1 ECPrivateKey");
    }
    fit_p384_scalar(&scalar)
}

fn parse_pkcs8_p384_private_key(der_bytes: &[u8]) -> Result<[u8; 48]> {
    let mut reader = SliceReader::new(der_bytes)
        .map_err(|e| anyhow::anyhow!("malformed PKCS#8 DER reader: {e}"))?;
    let inner_der = reader
        .sequence(|seq| {
            let _ver = UintRef::decode(seq)?;
            let (alg_oid, curve_oid) = seq.sequence(|alg| {
                let oid = ObjectIdentifier::decode(alg)?.to_string();
                let curve = if !alg.is_finished() {
                    Some(ObjectIdentifier::decode(alg)?.to_string())
                } else {
                    None
                };
                Ok((oid, curve))
            })?;
            if alg_oid != OID_EC_PUBLIC_KEY || curve_oid.as_deref() != Some(OID_SECP384R1) {
                return Err(der::ErrorKind::Value {
                    tag: Tag::ObjectIdentifier,
                }
                .into());
            }
            let oct = OctetStringRef::decode(seq)?;
            Ok(oct.as_bytes().to_vec())
        })
        .map_err(|e| anyhow::anyhow!("failed to decode PKCS#8 PrivateKeyInfo: {e}"))?;
    if !reader.is_finished() {
        bail!("trailing bytes after PKCS#8 PrivateKeyInfo");
    }
    parse_sec1_ec_private_key(&inner_der)
}

fn fit_p384_scalar(raw: &[u8]) -> Result<[u8; 48]> {
    if raw.is_empty() || raw.len() > 48 {
        bail!("invalid P-384 private scalar length {} (expected 1..=48)", raw.len());
    }
    let mut out = [0u8; 48];
    out[48 - raw.len()..].copy_from_slice(raw);
    let d_int = U384::from_be_slice(&out);
    if bool::from(d_int.is_zero()) || d_int >= P384Order::MODULUS {
        bail!("P-384 private scalar out of curve order range");
    }
    Ok(out)
}

/// Computes the uncompressed SEC1 public point (`0x04 || Qx || Qy`, 97 bytes) for `priv_scalar_be`.
pub fn p384_public_point_from_scalar(priv_scalar_be: &[u8; 48]) -> Result<[u8; 97]> {
    let d_int = U384::from_be_slice(priv_scalar_be);
    if bool::from(d_int.is_zero()) || d_int >= P384Order::MODULUS {
        bail!("P-384 scalar out of range");
    }
    let g = JacobianPoint::from_affine(
        Residue::<P384Field, { U384::LIMBS }>::new(&U384::from_be_hex(P384_GX_HEX)),
        Residue::<P384Field, { U384::LIMBS }>::new(&U384::from_be_hex(P384_GY_HEX)),
    );
    let pub_pt = scalar_mul(&g, &d_int);
    let (qx, qy) = pub_pt.to_affine().context("public point at infinity")?;
    let mut out = [0u8; 97];
    out[0] = 0x04;
    out[1..49].copy_from_slice(&qx.to_be_bytes());
    out[49..97].copy_from_slice(&qy.to_be_bytes());
    Ok(out)
}

/// Deterministically signs `payload` with ECDSA P-384 + SHA-384 per RFC 6979, returning ASN.1 DER.
pub fn sign_p384_sha384(priv_scalar_be: &[u8; 48], payload: &[u8]) -> Result<Vec<u8>> {
    let d_int = U384::from_be_slice(priv_scalar_be);
    if bool::from(d_int.is_zero()) || d_int >= P384Order::MODULUS {
        bail!("P-384 private scalar out of range");
    }
    let pub_sec1 = p384_public_point_from_scalar(priv_scalar_be)?;

    let h1: [u8; 48] = Sha384::digest(payload).into();
    let z_raw = U384::from_be_slice(&h1);
    let z_mod = if z_raw >= P384Order::MODULUS {
        z_raw.wrapping_sub(&P384Order::MODULUS)
    } else {
        z_raw
    };
    let z_octets = z_mod.to_be_bytes();

    let mut v = [0x01u8; 48];
    let mut k_mac = [0x00u8; 48];

    let mut msg0 = Vec::with_capacity(145);
    msg0.extend_from_slice(&v);
    msg0.push(0x00);
    msg0.extend_from_slice(priv_scalar_be);
    msg0.extend_from_slice(&z_octets);
    k_mac = hmac_sha384(&k_mac, &msg0);
    v = hmac_sha384(&k_mac, &v);

    let mut msg1 = Vec::with_capacity(145);
    msg1.extend_from_slice(&v);
    msg1.push(0x01);
    msg1.extend_from_slice(priv_scalar_be);
    msg1.extend_from_slice(&z_octets);
    k_mac = hmac_sha384(&k_mac, &msg1);
    v = hmac_sha384(&k_mac, &v);

    let g = JacobianPoint::from_affine(
        Residue::<P384Field, { U384::LIMBS }>::new(&U384::from_be_hex(P384_GX_HEX)),
        Residue::<P384Field, { U384::LIMBS }>::new(&U384::from_be_hex(P384_GY_HEX)),
    );
    let z_res = Residue::<P384Order, { U384::LIMBS }>::new(&z_mod);
    let d_res = Residue::<P384Order, { U384::LIMBS }>::new(&d_int);
    let half_n = P384Order::MODULUS >> 1;

    for _attempt in 0..64 {
        v = hmac_sha384(&k_mac, &v);
        let k_int = U384::from_be_slice(&v);
        if !bool::from(k_int.is_zero()) && k_int < P384Order::MODULUS {
            let r_pt = scalar_mul(&g, &k_int);
            if let Some((rx, _)) = r_pt.to_affine() {
                let r_int = if rx >= P384Order::MODULUS {
                    rx.wrapping_sub(&P384Order::MODULUS)
                } else {
                    rx
                };
                if !bool::from(r_int.is_zero()) {
                    let k_res = Residue::<P384Order, { U384::LIMBS }>::new(&k_int);
                    let (k_inv, ok) = k_res.invert();
                    if bool::from(ok) {
                        let r_res = Residue::<P384Order, { U384::LIMBS }>::new(&r_int);
                        let mut s_int = (k_inv * (z_res + r_res * d_res)).retrieve();
                        if !bool::from(s_int.is_zero()) {
                            if s_int > half_n {
                                s_int = P384Order::MODULUS.wrapping_sub(&s_int);
                            }
                            let sig_der = encode_der_ecdsa_sig(&r_int.to_be_bytes(), &s_int.to_be_bytes());
                            verify_ecdsa_p384_sha384(&pub_sec1, payload, &sig_der)
                                .map_err(|e| anyhow::anyhow!("P-384 self-verification failed: {e}"))?;
                            return Ok(sig_der);
                        }
                    }
                }
            }
        }
        let mut retry_msg = Vec::with_capacity(49);
        retry_msg.extend_from_slice(&v);
        retry_msg.push(0x00);
        k_mac = hmac_sha384(&k_mac, &retry_msg);
        v = hmac_sha384(&k_mac, &v);
    }

    bail!("RFC 6979 P-384 nonce generation failed after 64 attempts")
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: Residue<P384Field, { U384::LIMBS }>,
    y: Residue<P384Field, { U384::LIMBS }>,
    z: Residue<P384Field, { U384::LIMBS }>,
}

impl JacobianPoint {
    const fn infinity() -> Self {
        Self {
            x: Residue::ZERO,
            y: Residue::ONE,
            z: Residue::ZERO,
        }
    }

    fn from_affine(
        x: Residue<P384Field, { U384::LIMBS }>,
        y: Residue<P384Field, { U384::LIMBS }>,
    ) -> Self {
        Self { x, y, z: Residue::ONE }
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
        let alpha = Residue::new(&U384::from_u8(3)) * (self.x - delta) * (self.x + delta);
        let x3 = alpha.square() - Residue::new(&U384::from_u8(8)) * beta;
        let z3 = (self.y + self.z).square() - gamma - delta;
        let y3 = alpha * (Residue::new(&U384::from_u8(4)) * beta - x3)
            - Residue::new(&U384::from_u8(8)) * gamma.square();
        Self { x: x3, y: y3, z: z3 }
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
        let h = u2 - u1;
        if bool::from(h.retrieve().is_zero()) {
            if bool::from((s2 - s1).retrieve().is_zero()) {
                return self.double();
            }
            return Self::infinity();
        }
        let i = (h + h).square();
        let j = h * i;
        let r = Residue::new(&U384::from_u8(2)) * (s2 - s1);
        let v = u1 * i;
        let x3 = r.square() - j - (v + v);
        let y3 = r * (v - x3) - Residue::new(&U384::from_u8(2)) * s1 * j;
        let z3 = ((self.z + other.z).square() - z1z1 - z2z2) * h;
        Self { x: x3, y: y3, z: z3 }
    }

    fn to_affine(self) -> Option<(U384, U384)> {
        if self.is_infinity() {
            return None;
        }
        let (z_inv, ok) = self.z.invert();
        if !bool::from(ok) {
            return None;
        }
        let z2 = z_inv.square();
        let z3 = z2 * z_inv;
        Some(((self.x * z2).retrieve(), (self.y * z3).retrieve()))
    }
}

fn scalar_mul(base: &JacobianPoint, scalar: &U384) -> JacobianPoint {
    let mut acc = JacobianPoint::infinity();
    for bit_idx in (0..384).rev() {
        acc = acc.double();
        if scalar.bit_vartime(bit_idx) {
            acc = acc.add(base);
        }
    }
    acc
}

fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    const BLOCK: usize = 128;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed: [u8; 48] = Sha384::digest(key).into();
        k_block[..48].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha384::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest: [u8; 48] = inner.finalize().into();

    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn encode_der_ecdsa_sig(r_be: &[u8; 48], s_be: &[u8; 48]) -> Vec<u8> {
    fn encode_int(val: &[u8]) -> Vec<u8> {
        let mut trimmed = val;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let needs_pad = (trimmed[0] & 0x80) != 0;
        let len = trimmed.len() + usize::from(needs_pad);
        let mut out = Vec::with_capacity(2 + len);
        out.push(0x02);
        out.push(len as u8);
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    }

    let r_der = encode_int(r_be);
    let s_der = encode_int(s_be);
    let body_len = r_der.len() + s_der.len();
    let mut seq = Vec::with_capacity(3 + body_len);
    seq.push(0x30);
    if body_len < 0x80 {
        seq.push(body_len as u8);
    } else {
        seq.push(0x81);
        seq.push(body_len as u8);
    }
    seq.extend_from_slice(&r_der);
    seq.extend_from_slice(&s_der);
    seq
}

const _: &str = P384_B_HEX;
