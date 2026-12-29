use crypto_bigint::modular::constant_mod::{Residue, ResidueParams};
use crypto_bigint::{ConcatMixed, U256, U384, Uint, Zero, impl_modulus};
use der::asn1::UintRef;
use der::{Decode, Reader, SliceReader};
use sha2::{Digest, Sha256, Sha384};

use crate::error::{DinopkgError, Result};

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

const P384_B_HEX: &str =
    "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF";
const P384_GX_HEX: &str =
    "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7";
const P384_GY_HEX: &str =
    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F";

const P256_B_HEX: &str = "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B";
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

/// Verifies an ECDSA P-384 + SHA-384 DER-encoded signature over `msg` against an uncompressed SEC1 pubkey.
pub fn verify_ecdsa_p384_sha384(pubkey_sec1: &[u8], msg: &[u8], sig_der: &[u8]) -> Result<()> {
    let digest: [u8; 48] = Sha384::digest(msg).into();
    verify_ecdsa_generic::<P384Field, P384Order, { U384::LIMBS }>(
        pubkey_sec1,
        &digest,
        sig_der,
        48,
        U384::from_be_hex(P384_B_HEX),
        U384::from_be_hex(P384_GX_HEX),
        U384::from_be_hex(P384_GY_HEX),
        "P-384",
    )
}

/// Verifies an ECDSA P-256 + SHA-256 DER-encoded signature over `msg` against an uncompressed SEC1 pubkey.
pub fn verify_ecdsa_p256_sha256(pubkey_sec1: &[u8], msg: &[u8], sig_der: &[u8]) -> Result<()> {
    let digest: [u8; 32] = Sha256::digest(msg).into();
    verify_ecdsa_generic::<P256Field, P256Order, { U256::LIMBS }>(
        pubkey_sec1,
        &digest,
        sig_der,
        32,
        U256::from_be_hex(P256_B_HEX),
        U256::from_be_hex(P256_GX_HEX),
        U256::from_be_hex(P256_GY_HEX),
        "P-256",
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_ecdsa_generic<F, N, const LIMBS: usize>(
    pubkey_sec1: &[u8],
    digest: &[u8],
    sig_der: &[u8],
    coord_len: usize,
    curve_b: Uint<LIMBS>,
    gx: Uint<LIMBS>,
    gy: Uint<LIMBS>,
    label: &str,
) -> Result<()>
where
    F: ResidueParams<LIMBS>,
    N: ResidueParams<LIMBS>,
    Uint<LIMBS>: ConcatMixed,
{
    if pubkey_sec1.len() != 1 + 2 * coord_len || pubkey_sec1[0] != 0x04 {
        return Err(DinopkgError::X509(format!(
            "unsupported {label} public key encoding (expected uncompressed SEC1)"
        )));
    }

    let qx = Uint::<LIMBS>::from_be_slice(&pubkey_sec1[1..1 + coord_len]);
    let qy = Uint::<LIMBS>::from_be_slice(&pubkey_sec1[1 + coord_len..]);
    if qx >= F::MODULUS || qy >= F::MODULUS {
        return Err(DinopkgError::X509(format!(
            "{label} public key coordinates out of field range"
        )));
    }

    let qx_res = Residue::<F, LIMBS>::new(&qx);
    let qy_res = Residue::<F, LIMBS>::new(&qy);
    let b_res = Residue::<F, LIMBS>::new(&curve_b);
    let three = Residue::<F, LIMBS>::new(&Uint::<LIMBS>::from_u8(3));

    // Curve check: y^2 == x^3 - 3*x + b (mod p)
    let lhs = qy_res.square();
    let rhs = qx_res.square() * qx_res - three * qx_res + b_res;
    if lhs != rhs {
        return Err(DinopkgError::X509(format!(
            "{label} public key is not on curve"
        )));
    }

    let (r_bytes, s_bytes) = decode_der_ecdsa_sig(sig_der, coord_len)?;
    let r_int = Uint::<LIMBS>::from_be_slice(&r_bytes);
    let s_int = Uint::<LIMBS>::from_be_slice(&s_bytes);
    if bool::from(r_int.is_zero())
        || bool::from(s_int.is_zero())
        || r_int >= N::MODULUS
        || s_int >= N::MODULUS
    {
        return Err(DinopkgError::X509(format!(
            "{label} ECDSA signature scalar out of range [1, n-1]"
        )));
    }

    let z_raw = Uint::<LIMBS>::from_be_slice(digest);
    let z = Residue::<N, LIMBS>::new(&z_raw);
    let r = Residue::<N, LIMBS>::new(&r_int);
    let s = Residue::<N, LIMBS>::new(&s_int);

    let (w, invertible) = s.invert();
    if !bool::from(invertible) {
        return Err(DinopkgError::X509(format!(
            "{label} ECDSA signature s is not invertible"
        )));
    }

    let u1 = (z * w).retrieve();
    let u2 = (r * w).retrieve();

    let g = JacobianPoint::from_affine(
        Residue::<F, LIMBS>::new(&gx),
        Residue::<F, LIMBS>::new(&gy),
    );
    let q = JacobianPoint::from_affine(qx_res, qy_res);
    let g_plus_q = g.add(&q);

    let mut acc = JacobianPoint::<F, LIMBS>::infinity();
    let total_bits = coord_len * 8;
    for bit_idx in (0..total_bits).rev() {
        acc = acc.double();
        match (u1.bit_vartime(bit_idx), u2.bit_vartime(bit_idx)) {
            (true, true) => acc = acc.add(&g_plus_q),
            (true, false) => acc = acc.add(&g),
            (false, true) => acc = acc.add(&q),
            (false, false) => {}
        }
    }

    if acc.is_infinity() {
        return Err(DinopkgError::X509(format!(
            "{label} ECDSA verification reached point at infinity"
        )));
    }

    let (z2_inv, z_ok) = acc.z.square().invert();
    if !bool::from(z_ok) {
        return Err(DinopkgError::X509(format!(
            "{label} ECDSA Jacobian Z inversion failed"
        )));
    }
    let rx = (acc.x * z2_inv).retrieve();
    let rx_mod_n = if rx >= N::MODULUS {
        rx.wrapping_sub(&N::MODULUS)
    } else {
        rx
    };

    if rx_mod_n != r_int {
        return Err(DinopkgError::X509(format!(
            "{label} ECDSA signature verification failed"
        )));
    }

    Ok(())
}

fn decode_der_ecdsa_sig(sig_der: &[u8], coord_len: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut reader = SliceReader::new(sig_der)
        .map_err(|e| DinopkgError::X509(format!("malformed ECDSA DER signature: {e}")))?;
    let (r_pad, s_pad) = reader
        .sequence(|seq| {
            let r_uint = UintRef::decode(seq)?;
            let s_uint = UintRef::decode(seq)?;
            Ok((
                pad_be(r_uint.as_bytes(), coord_len)?,
                pad_be(s_uint.as_bytes(), coord_len)?,
            ))
        })
        .map_err(|e| DinopkgError::X509(format!("invalid ECDSA signature sequence: {e}")))?;
    if !reader.is_finished() {
        return Err(DinopkgError::X509(
            "trailing bytes after ECDSA DER signature".to_owned(),
        ));
    }
    Ok((r_pad, s_pad))
}

fn pad_be(bytes: &[u8], target_len: usize) -> der::Result<Vec<u8>> {
    if bytes.len() > target_len {
        return Err(der::ErrorKind::Length {
            tag: der::Tag::Integer,
        }
        .into());
    }
    let mut out = vec![0u8; target_len];
    let offset = target_len - bytes.len();
    out[offset..].copy_from_slice(bytes);
    Ok(out)
}
