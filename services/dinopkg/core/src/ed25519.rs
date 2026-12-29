use std::fs::File;
use std::io::Read;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Deserializer, Serializer};
use sha2::{Digest, Sha512};

use crate::error::{DinopkgError, Result};

/// Serde helper module for encoding/decoding fixed byte arrays as lowercase hex strings.
pub mod serde_hex {
    use super::*;

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<[u8; N], D::Error> {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
        decoded.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected {N} bytes, got {}", v.len()))
        })
    }
}

/// RFC 8032 Ed25519 256-bit private signing key.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKey {
    seed: [u8; 32],
    scalar: Scalar,
    prefix: [u8; 32],
    verifying: VerifyingKey,
}

/// RFC 8032 Ed25519 256-bit public verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey {
    bytes: [u8; 32],
    point: EdwardsPoint,
}

/// RFC 8032 Ed25519 512-bit signature (`R || S`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    bytes: [u8; 64],
}

impl Signature {
    pub const fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self { bytes: *bytes }
    }

    pub const fn to_bytes(&self) -> [u8; 64] {
        self.bytes
    }
}

impl SigningKey {
    /// Constructs an Ed25519 signing key from a 32-byte private seed (RFC 8032 §5.1.5).
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let digest: [u8; 64] = Sha512::digest(seed).into();
        let mut clamped = [0u8; 32];
        clamped.copy_from_slice(&digest[0..32]);
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;

        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&digest[32..64]);

        let point = EdwardsPoint::mul_base_clamped(clamped);
        let scalar = Scalar::from_bytes_mod_order(clamped);
        let verifying = VerifyingKey {
            bytes: point.compress().to_bytes(),
            point,
        };

        Self {
            seed: *seed,
            scalar,
            prefix,
            verifying,
        }
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.seed
    }

    pub const fn verifying_key(&self) -> VerifyingKey {
        self.verifying
    }

    /// Signs `msg` deterministically per RFC 8032 §5.1.6.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        let mut r_hasher = Sha512::new();
        r_hasher.update(self.prefix);
        r_hasher.update(msg);
        let r_digest: [u8; 64] = r_hasher.finalize().into();
        let r = Scalar::from_bytes_mod_order_wide(&r_digest);

        let r_point = &r * ED25519_BASEPOINT_TABLE;
        let r_bytes = r_point.compress().to_bytes();

        let mut k_hasher = Sha512::new();
        k_hasher.update(r_bytes);
        k_hasher.update(self.verifying.bytes);
        k_hasher.update(msg);
        let k_digest: [u8; 64] = k_hasher.finalize().into();
        let k = Scalar::from_bytes_mod_order_wide(&k_digest);

        let s = r + k * self.scalar;
        let s_bytes = s.to_bytes();

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        Signature { bytes: sig }
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying", &self.verifying)
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Decodes a 32-byte compressed Edwards-Y public key, rejecting all-zero and small-order keys.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(DinopkgError::Signature(
                "rejected all-zero Ed25519 public key".to_owned(),
            ));
        }
        let point = CompressedEdwardsY(*bytes).decompress().ok_or_else(|| {
            DinopkgError::Signature("invalid compressed Edwards-Y public key".to_owned())
        })?;
        if point.is_small_order() {
            return Err(DinopkgError::Signature(
                "rejected small-order Ed25519 public key".to_owned(),
            ));
        }
        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// Strict RFC 8032 Ed25519 verification rejecting non-canonical `S` and small-order points.
    pub fn verify_strict(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        if sig.bytes.iter().all(|&b| b == 0) {
            return Err(DinopkgError::Signature(
                "rejected all-zero Ed25519 signature".to_owned(),
            ));
        }
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig.bytes[0..32]);
        s_bytes.copy_from_slice(&sig.bytes[32..64]);

        let s_opt: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
        let s = s_opt.ok_or_else(|| {
            DinopkgError::Signature("non-canonical Ed25519 S scalar".to_owned())
        })?;

        let r_point = CompressedEdwardsY(r_bytes).decompress().ok_or_else(|| {
            DinopkgError::Signature("invalid compressed Ed25519 R point".to_owned())
        })?;
        if r_point.is_small_order() || self.point.is_small_order() {
            return Err(DinopkgError::Signature(
                "rejected small-order Ed25519 signature component".to_owned(),
            ));
        }

        let mut k_hasher = Sha512::new();
        k_hasher.update(r_bytes);
        k_hasher.update(self.bytes);
        k_hasher.update(msg);
        let k_digest: [u8; 64] = k_hasher.finalize().into();
        let k = Scalar::from_bytes_mod_order_wide(&k_digest);

        let expected_r =
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-self.point), &s);
        if expected_r.compress().to_bytes() != r_bytes {
            return Err(DinopkgError::Signature(
                "Ed25519 signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Generates a fresh 256-bit Ed25519 keypair from OS CSPRNG entropy.
pub fn generate_keypair() -> Result<(SigningKey, VerifyingKey)> {
    let mut seed = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| DinopkgError::Signature(format!("failed to open /dev/urandom: {e}")))?;
    urandom
        .read_exact(&mut seed)
        .map_err(|e| DinopkgError::Signature(format!("failed to read OS entropy: {e}")))?;
    if seed.iter().all(|&b| b == 0) {
        return Err(DinopkgError::Signature(
            "OS CSPRNG returned all-zero key material".to_owned(),
        ));
    }
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    Ok((sk, vk))
}

/// Derives a deterministic key identifier (`key_id`) from a 32-byte Ed25519 public key.
pub fn key_id_from_pubkey(pubkey: &[u8; 32]) -> String {
    let digest = blake3::hash(pubkey);
    hex::encode(&digest.as_bytes()[..16])
}

/// Validates and decodes a 32-byte Ed25519 public key, rejecting all-zero and small-order points.
pub fn parse_verifying_key(pubkey: &[u8; 32]) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(pubkey)
}

/// Performs strict RFC 8032 Ed25519 signature verification, rejecting malleable/weak signatures.
pub fn verify_ed25519_strict(pubkey: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(pubkey)?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(message, &sig)
}
