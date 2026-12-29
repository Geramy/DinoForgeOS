use anyhow::{Context, Result, bail};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use runtime_abi::sysconfig::{SYSCONFIG_FLAG_SIGNED, SysConfigBlob};
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

unsafe extern "C" {
    fn getentropy(buf: *mut u8, buflen: usize) -> i32;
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
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let compressed = CompressedEdwardsY(*bytes);
        let point = compressed
            .decompress()
            .context("invalid compressed Edwards Y public key")?;
        if point.is_small_order() {
            bail!("rejected small-order Ed25519 public key");
        }
        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    pub fn verify_strict(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig.bytes[0..32]);
        s_bytes.copy_from_slice(&sig.bytes[32..64]);

        let s_opt: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
        let s = s_opt.context("non-canonical Ed25519 S scalar")?;

        let r_compressed = CompressedEdwardsY(r_bytes);
        let r_point = r_compressed
            .decompress()
            .context("invalid compressed Ed25519 R point")?;
        if r_point.is_small_order() || self.point.is_small_order() {
            bail!("rejected small-order Ed25519 signature component");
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
            bail!("Ed25519 signature verification failed");
        }
        Ok(())
    }
}

/// Generates a fresh 256-bit Ed25519 signing/verifying keypair from OS CSPRNG entropy.
pub fn generate_signing_keypair() -> Result<(SigningKey, VerifyingKey)> {
    let mut seed = [0u8; 32];
    let rc = unsafe { getentropy(seed.as_mut_ptr(), seed.len()) };
    if rc != 0 {
        let mut f = fs::File::open("/dev/urandom")
            .context("getentropy failed and /dev/urandom unavailable")?;
        f.read_exact(&mut seed)
            .context("failed to read 32 random bytes from /dev/urandom")?;
    }
    if seed.iter().all(|&b| b == 0) {
        bail!("CSPRNG returned all-zero key material");
    }
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    Ok((sk, vk))
}

/// Saves a 32-byte Ed25519 private seed (hex-encoded) with `0600` permissions.
pub fn save_signing_key(path: &Path, sk: &SigningKey) -> Result<()> {
    let hex = encode_hex(&sk.to_bytes());
    crate::atomic_lkg::atomic_write_file(path, format!("{hex}\n").as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Saves a 32-byte Ed25519 public verifying key (hex-encoded) with `0644` permissions.
pub fn save_verifying_key(path: &Path, vk: &VerifyingKey) -> Result<()> {
    let hex = encode_hex(&vk.to_bytes());
    crate::atomic_lkg::atomic_write_file(path, format!("{hex}\n").as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// Loads an Ed25519 [`SigningKey`] from a 32-byte raw binary or 64-char hex file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = fs::read(path)
        .with_context(|| format!("failed to read signing key {}", path.display()))?;
    let bytes = decode_32_byte_key(&raw)
        .with_context(|| format!("invalid Ed25519 signing key in {}", path.display()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Loads an Ed25519 [`VerifyingKey`] from a 32-byte raw binary or 64-char hex file.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let raw = fs::read(path)
        .with_context(|| format!("failed to read verifying key {}", path.display()))?;
    let bytes = decode_32_byte_key(&raw)
        .with_context(|| format!("invalid Ed25519 verifying key in {}", path.display()))?;
    VerifyingKey::from_bytes(&bytes)
        .with_context(|| format!("malformed Ed25519 public key {}", path.display()))
}

fn decode_32_byte_key(raw: &[u8]) -> Result<[u8; 32]> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text =
        core::str::from_utf8(raw).context("key file is neither 32 raw bytes nor UTF-8 hex")?;
    let trimmed: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if trimmed.len() != 64 {
        bail!(
            "expected 64 hex chars or 32 raw bytes, got {} chars",
            trimmed.len()
        );
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte_str = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte_str, 16)
            .with_context(|| format!("invalid hex byte '{byte_str}'"))?;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Canonical 112-byte signing transcript binding header metadata and payload SHA-256.
pub fn signing_message(blob: &SysConfigBlob) -> [u8; 112] {
    let mut msg = [0u8; 112];
    msg[0..16].copy_from_slice(b"DFSCFG-SIG-V1\0\0\0");
    msg[16..20].copy_from_slice(&blob.header.abi_version.to_le_bytes());
    msg[20..28].copy_from_slice(&blob.header.generation.to_le_bytes());
    msg[28..32].copy_from_slice(&blob.header.flags.to_le_bytes());
    msg[32..40].copy_from_slice(&blob.header.min_ram_bytes.to_le_bytes());
    msg[40..48].copy_from_slice(&blob.header.estimated_ram_bytes.to_le_bytes());
    msg[48..80].copy_from_slice(&blob.header.profile_id);
    msg[80..112].copy_from_slice(&blob.header.payload_sha256);
    msg
}

/// Computes the real SHA-256 payload digest, sets `SYSCONFIG_FLAG_SIGNED`,
/// and populates `header.ed25519_sig` using `signing_key`.
pub fn sign_blob(blob: &mut SysConfigBlob, signing_key: &SigningKey) {
    blob.header.flags |= SYSCONFIG_FLAG_SIGNED;
    blob.seal_payload_sha256();
    let digest: [u8; 32] = Sha256::digest(blob.payload_bytes()).into();
    blob.header.payload_sha256 = digest;
    let msg = signing_message(blob);
    let sig = signing_key.sign(&msg);
    blob.header.ed25519_sig = sig.to_bytes();
}

/// Verifies bounds, RAM budget, security invariants, SHA-256 payload digest,
/// and strict Ed25519 signature (honestly rejecting unsigned or forged blobs in release mode).
pub fn verify_signed_blob(
    blob: &SysConfigBlob,
    verifying_key: Option<&VerifyingKey>,
    ram_bytes: u64,
    release_mode: bool,
) -> Result<()> {
    if let Err(e) = blob.validate_bounds_and_ram_with_release(ram_bytes, release_mode) {
        bail!("sysconfig ABI/RAM/security validation failed: {e:?}");
    }

    let expected_sha: [u8; 32] = Sha256::digest(blob.payload_bytes()).into();
    if expected_sha != blob.header.payload_sha256 {
        bail!("sysconfig payload SHA-256 mismatch (tampered payload)");
    }
    if let Err(e) = blob.verify_payload_sha256() {
        bail!("sysconfig internal payload digest check failed: {e:?}");
    }

    let is_signed_flag = (blob.header.flags & SYSCONFIG_FLAG_SIGNED) != 0;
    let unsigned_allowed = !release_mode && blob.security.allow_unsigned_blob != 0;

    if !is_signed_flag {
        if unsigned_allowed {
            return Ok(());
        }
        bail!("unsigned sysconfig blob rejected (SYSCONFIG_FLAG_SIGNED missing)");
    }

    let vk = verifying_key
        .context("signed sysconfig blob requires a trusted Ed25519 verifying key")?;
    let sig = Signature::from_bytes(&blob.header.ed25519_sig);
    let msg = signing_message(blob);
    vk.verify_strict(&msg, &sig)
        .context("Ed25519 signature verification failed")?;

    Ok(())
}
