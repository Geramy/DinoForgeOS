//! NIST P-384 / P-256 Jacobian elliptic curve arithmetic and deterministic RFC 6979 ECDSA signing.

use crypto_bigint::modular::constant_mod::{Residue, ResidueParams};
use crypto_bigint::{U256, U384, Uint, Zero, impl_modulus};
use sha2::{Digest, Sha256, Sha384};

use super::der_asn1::encode_der_ecdsa_sig;
use crate::error::{CliError, Result};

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

impl_modulus!(
    P256Field,
    U256,
    "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"
);
impl_modulus!(
    P256Order,
    U256,
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"
);

const P384_GX_HEX: &str =
    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";
const P384_GY_HEX: &str =
    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F";

const P256_GX_HEX: &str = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
const P256_GY_HEX: &str = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";

#[derive(Clone, Copy)]
struct JacobianPoint<MOD: ResidueParams<LIMBS>, const LIMBS: usize> {
    x: Residue<MOD, LIMBS>,
    y: Residue<MOD, LIMBS>,
    z: Residue<MOD, LIMBS>,
}

impl<MOD: ResidueParams<LIMBS>, const LIMBS: usize> JacobianPoint<MOD, LIMBS> {
    const fn infinity() -> Self {
        Self {
            x: Residue::ZERO,
            y: Residue::ONE,
            z: Residue::ZERO,
        }
    }

    fn from_affine(x: Residue<MOD, LIMBS>, y: Residue<MOD, LIMBS>) -> Self {
        Self {
            x,
            y,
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

        let x_minus_delta = self.x - delta;
        let x_plus_delta = self.x + delta;
        let prod = x_minus_delta * x_plus_delta;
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
}

fn scalar_mul_point<F: ResidueParams<LIMBS>, const LIMBS: usize>(
    k: &Uint<LIMBS>,
    gx: Uint<LIMBS>,
    gy: Uint<LIMBS>,
    coord_len: usize,
) -> Result<(Uint<LIMBS>, Uint<LIMBS>)> {
    let g = JacobianPoint::from_affine(
        Residue::<F, LIMBS>::new(&gx),
        Residue::<F, LIMBS>::new(&gy),
    );
    let mut acc = JacobianPoint::<F, LIMBS>::infinity();
    for bit_idx in (0..coord_len * 8).rev() {
        acc = acc.double();
        if k.bit_vartime(bit_idx) {
            acc = acc.add(&g);
        }
    }
    if acc.is_infinity() {
        return Err(CliError::InvalidArg("EC point at infinity".into()));
    }
    let (z_inv, ok) = acc.z.invert();
    if !bool::from(ok) {
        return Err(CliError::InvalidArg("EC Jacobian Z inversion failed".into()));
    }
    let z2_inv = z_inv.square();
    let z3_inv = z2_inv * z_inv;
    let ax = (acc.x * z2_inv).retrieve();
    let ay = (acc.y * z3_inv).retrieve();
    Ok((ax, ay))
}

pub(super) fn scalar_mul_base_p384(k: &U384) -> Result<Vec<u8>> {
    let (x, y) = scalar_mul_point::<P384Field, { U384::LIMBS }>(
        k,
        U384::from_be_hex(P384_GX_HEX),
        U384::from_be_hex(P384_GY_HEX),
        48,
    )?;
    let mut out = Vec::with_capacity(97);
    out.push(0x04);
    out.extend_from_slice(&uint_to_be_48(&x));
    out.extend_from_slice(&uint_to_be_48(&y));
    Ok(out)
}

pub(super) fn scalar_mul_base_p256(k: &U256) -> Result<Vec<u8>> {
    let (x, y) = scalar_mul_point::<P256Field, { U256::LIMBS }>(
        k,
        U256::from_be_hex(P256_GX_HEX),
        U256::from_be_hex(P256_GY_HEX),
        32,
    )?;
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(&uint_to_be_32(&x));
    out.extend_from_slice(&uint_to_be_32(&y));
    Ok(out)
}

pub(super) fn sign_rfc6979_p384(d_be: &[u8], digest: &[u8; 48]) -> Result<Vec<u8>> {
    let d_int = U384::from_be_slice(d_be);
    let d_res = Residue::<P384Order, { U384::LIMBS }>::new(&d_int);
    let z_raw = U384::from_be_slice(digest);
    let z_res = Residue::<P384Order, { U384::LIMBS }>::new(&z_raw);

    let mut v = [0x01u8; 48];
    let mut k_hmac = [0x00u8; 48];
    let h1_oct = uint_to_be_48(&z_res.retrieve());

    let mut seed_a = Vec::with_capacity(48 + 1 + 48 + 48);
    seed_a.extend_from_slice(&v);
    seed_a.push(0x00);
    seed_a.extend_from_slice(d_be);
    seed_a.extend_from_slice(&h1_oct);
    k_hmac = hmac_sha384(&k_hmac, &seed_a);
    v = hmac_sha384(&k_hmac, &v);

    let mut seed_b = Vec::with_capacity(48 + 1 + 48 + 48);
    seed_b.extend_from_slice(&v);
    seed_b.push(0x01);
    seed_b.extend_from_slice(d_be);
    seed_b.extend_from_slice(&h1_oct);
    k_hmac = hmac_sha384(&k_hmac, &seed_b);
    v = hmac_sha384(&k_hmac, &v);

    for _ in 0..64 {
        v = hmac_sha384(&k_hmac, &v);
        let k_int = U384::from_be_slice(&v);
        if !bool::from(k_int.is_zero()) && k_int < P384Order::MODULUS {
            let (rx, _) = scalar_mul_point::<P384Field, { U384::LIMBS }>(
                &k_int,
                U384::from_be_hex(P384_GX_HEX),
                U384::from_be_hex(P384_GY_HEX),
                48,
            )?;
            let r_res = Residue::<P384Order, { U384::LIMBS }>::new(&rx);
            let r_int = r_res.retrieve();
            if !bool::from(r_int.is_zero()) {
                let k_res = Residue::<P384Order, { U384::LIMBS }>::new(&k_int);
                let (k_inv, ok) = k_res.invert();
                if bool::from(ok) {
                    let s_res = k_inv * (z_res + r_res * d_res);
                    let s_int = s_res.retrieve();
                    if !bool::from(s_int.is_zero()) {
                        return Ok(encode_der_ecdsa_sig(
                            &uint_to_be_48(&r_int),
                            &uint_to_be_48(&s_int),
                        ));
                    }
                }
            }
        }
        let mut retry = Vec::with_capacity(49);
        retry.extend_from_slice(&v);
        retry.push(0x00);
        k_hmac = hmac_sha384(&k_hmac, &retry);
        v = hmac_sha384(&k_hmac, &v);
    }

    Err(CliError::InvalidArg("RFC 6979 P-384 signing retry limit exceeded".into()))
}

pub(super) fn sign_rfc6979_p256(d_be: &[u8], digest: &[u8; 32]) -> Result<Vec<u8>> {
    let d_int = U256::from_be_slice(d_be);
    let d_res = Residue::<P256Order, { U256::LIMBS }>::new(&d_int);
    let z_raw = U256::from_be_slice(digest);
    let z_res = Residue::<P256Order, { U256::LIMBS }>::new(&z_raw);

    let mut v = [0x01u8; 32];
    let mut k_hmac = [0x00u8; 32];
    let h1_oct = uint_to_be_32(&z_res.retrieve());

    let mut seed_a = Vec::with_capacity(32 + 1 + 32 + 32);
    seed_a.extend_from_slice(&v);
    seed_a.push(0x00);
    seed_a.extend_from_slice(d_be);
    seed_a.extend_from_slice(&h1_oct);
    k_hmac = hmac_sha256(&k_hmac, &seed_a);
    v = hmac_sha256(&k_hmac, &v);

    let mut seed_b = Vec::with_capacity(32 + 1 + 32 + 32);
    seed_b.extend_from_slice(&v);
    seed_b.push(0x01);
    seed_b.extend_from_slice(d_be);
    seed_b.extend_from_slice(&h1_oct);
    k_hmac = hmac_sha256(&k_hmac, &seed_b);
    v = hmac_sha256(&k_hmac, &v);

    for _ in 0..64 {
        v = hmac_sha256(&k_hmac, &v);
        let k_int = U256::from_be_slice(&v);
        if !bool::from(k_int.is_zero()) && k_int < P256Order::MODULUS {
            let (rx, _) = scalar_mul_point::<P256Field, { U256::LIMBS }>(
                &k_int,
                U256::from_be_hex(P256_GX_HEX),
                U256::from_be_hex(P256_GY_HEX),
                32,
            )?;
            let r_res = Residue::<P256Order, { U256::LIMBS }>::new(&rx);
            let r_int = r_res.retrieve();
            if !bool::from(r_int.is_zero()) {
                let k_res = Residue::<P256Order, { U256::LIMBS }>::new(&k_int);
                let (k_inv, ok) = k_res.invert();
                if bool::from(ok) {
                    let s_res = k_inv * (z_res + r_res * d_res);
                    let s_int = s_res.retrieve();
                    if !bool::from(s_int.is_zero()) {
                        return Ok(encode_der_ecdsa_sig(
                            &uint_to_be_32(&r_int),
                            &uint_to_be_32(&s_int),
                        ));
                    }
                }
            }
        }
        let mut retry = Vec::with_capacity(33);
        retry.extend_from_slice(&v);
        retry.push(0x00);
        k_hmac = hmac_sha256(&k_hmac, &retry);
        v = hmac_sha256(&k_hmac, &v);
    }

    Err(CliError::InvalidArg("RFC 6979 P-256 signing retry limit exceeded".into()))
}

fn hmac_sha384(key: &[u8; 48], data: &[u8]) -> [u8; 48] {
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5Cu8; 128];
    for i in 0..48 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha384::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash: [u8; 48] = inner.finalize().into();

    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn uint_to_be_48(v: &U384) -> [u8; 48] {
    let mut out = [0u8; 48];
    let words = v.as_words();
    for (i, &w) in words.iter().rev().enumerate() {
        let b = w.to_be_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&b);
    }
    out
}

fn uint_to_be_32(v: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    let words = v.as_words();
    for (i, &w) in words.iter().rev().enumerate() {
        let b = w.to_be_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&b);
    }
    out
}
