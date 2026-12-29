use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use kernel_crypto_pki::{OID_DINOFORGE_TIER_1, PkiTier};
use runtime_abi::sysconfig::SysConfigBlob;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::fmt::Write as _;
use std::path::Path;

pub const SYSCONFIG_PKI_SCHEMA: &str = "dinoforge.sysconfig.pki.v1";
pub const SYSCONFIG_PKI_ATTACHED_MAGIC: [u8; 8] = *b"DFSPKI1\0";
pub const TIER1_DRIVER_OID: &str = OID_DINOFORGE_TIER_1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysConfigPkiBundle {
    pub schema: String,
    pub tier: u8,
    pub policy_oid: String,
    pub blob_sha384: String,
    pub signature_der_b64: String,
    pub cert_chain_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_log_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SysConfigPkiStatus {
    Verified {
        tier: PkiTier,
        subject_cn: Option<String>,
        serial_hex: String,
        blob_sha384: String,
    },
    UnlockedDev {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkiTrustAnchor {
    PinnedRoot,
    CustomRootPem(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleDigestInput {
    pub file: String,
    pub sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleSignRequest {
    pub tag: String,
    pub repo: String,
    pub run_id: String,
    pub tier: u8,
    pub digests: Vec<OracleDigestInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleAssetSignature {
    pub file: String,
    pub sha384: String,
    pub signature_b64: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleSignResponse {
    pub repo: String,
    pub tag: String,
    pub run_id: String,
    pub tier: u8,
    pub policy_oid: String,
    pub signatures: Vec<OracleAssetSignature>,
    pub cert_chain_pem: String,
    #[serde(default)]
    pub merkle_log_index: u64,
    #[serde(default)]
    pub leaf_hash: String,
}

/// Computes lowercase hex SHA-384 digest over all 384 bytes of [`SysConfigBlob`].
pub fn blob_sha384_hex(blob: &SysConfigBlob) -> String {
    let digest: [u8; 48] = Sha384::digest(blob.as_bytes()).into();
    let mut out = String::with_capacity(96);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Constructs a `dinopkg-sign-oracle` Tier-1 signing request JSON struct for `sysconfig.bin`.
pub fn build_oracle_sign_request(
    blob: &SysConfigBlob,
    tag: &str,
    repo: &str,
    run_id: &str,
    file: &str,
) -> OracleSignRequest {
    OracleSignRequest {
        tag: tag.to_string(),
        repo: repo.to_string(),
        run_id: run_id.to_string(),
        tier: 1,
        digests: vec![OracleDigestInput {
            file: file.to_string(),
            sha384: blob_sha384_hex(blob),
        }],
    }
}

/// Converts a `dinopkg-sign-oracle` Tier-1 [`OracleSignResponse`] into a [`SysConfigPkiBundle`],
/// enforcing Tier-1 (`1.3.6.1.4.1.61337.1.1`) and exact SHA-384 binding to `blob`.
pub fn bundle_from_oracle_response(
    blob: &SysConfigBlob,
    resp: &OracleSignResponse,
    target_file: &str,
    crl_pem: Option<&str>,
) -> Result<SysConfigPkiBundle> {
    if resp.tier != 1 {
        bail!(
            "oracle response has tier {}, but DinoSysConfig requires Tier 1 ({TIER1_DRIVER_OID})",
            resp.tier
        );
    }
    if resp.policy_oid != TIER1_DRIVER_OID {
        bail!(
            "oracle response policy OID '{}' does not match Tier 1 '{TIER1_DRIVER_OID}'",
            resp.policy_oid
        );
    }
    let expected_sha = blob_sha384_hex(blob);
    let sig_entry = resp
        .signatures
        .iter()
        .find(|s| s.file == target_file)
        .or_else(|| {
            if resp.signatures.len() == 1 {
                resp.signatures.first()
            } else {
                None
            }
        })
        .with_context(|| {
            format!("oracle response missing signature entry for '{target_file}'")
        })?;

    if !sig_entry.sha384.eq_ignore_ascii_case(&expected_sha) {
        bail!(
            "oracle signature digest mismatch: response has {}, blob has {expected_sha}",
            sig_entry.sha384
        );
    }
    if BASE64_STD.decode(sig_entry.signature_b64.trim()).is_err() {
        bail!("oracle response signature_b64 is not valid base64");
    }

    Ok(SysConfigPkiBundle {
        schema: SYSCONFIG_PKI_SCHEMA.to_string(),
        tier: 1,
        policy_oid: TIER1_DRIVER_OID.to_string(),
        blob_sha384: expected_sha,
        signature_der_b64: sig_entry.signature_b64.trim().to_string(),
        cert_chain_pem: resp.cert_chain_pem.clone(),
        crl_pem: crl_pem.map(str::to_string),
        merkle_log_index: Some(resp.merkle_log_index),
        leaf_hash: if resp.leaf_hash.is_empty() {
            None
        } else {
            Some(resp.leaf_hash.clone())
        },
    })
}

/// Serializes `[384B SysConfigBlob] || [DFSPKI1\0 (8B)] || [len (u32 LE)] || [flags=0 (u32 LE)] || [bundle JSON]`.
pub fn encode_attached_sysconfig_bin(
    blob: &SysConfigBlob,
    bundle: &SysConfigPkiBundle,
) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(bundle)?;
    let len = u32::try_from(json.len()).context("SysConfig PKI bundle exceeds 4 GiB")?;
    let mut out = Vec::with_capacity(core::mem::size_of::<SysConfigBlob>() + 16 + json.len());
    out.extend_from_slice(blob.as_bytes());
    out.extend_from_slice(&SYSCONFIG_PKI_ATTACHED_MAGIC);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Decodes either a plain 384-byte `SysConfigBlob` or an attached `DFSPKI1\0` `sysconfig.bin` container.
pub fn decode_attached_sysconfig_bin(
    raw: &[u8],
) -> Result<(SysConfigBlob, Option<SysConfigPkiBundle>)> {
    let blob_len = core::mem::size_of::<SysConfigBlob>();
    if raw.len() < blob_len {
        bail!("sysconfig binary truncated: {} bytes < {blob_len}", raw.len());
    }
    // SAFETY: SysConfigBlob is #[repr(C, align(64))] POD.
    let blob = unsafe {
        let mut dst = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
        core::ptr::copy_nonoverlapping(raw.as_ptr(), dst.as_mut_ptr() as *mut u8, blob_len);
        dst.assume_init()
    };

    if raw.len() == blob_len {
        return Ok((blob, None));
    }

    if raw.len() < blob_len + 16 {
        bail!(
            "unexpected sysconfig binary length {} (expected {blob_len} or >= {} with DFSPKI1 trailer)",
            raw.len(),
            blob_len + 16
        );
    }
    if raw[blob_len..blob_len + 8] != SYSCONFIG_PKI_ATTACHED_MAGIC {
        bail!("invalid attached SysConfig PKI trailer magic");
    }
    let json_len = u32::from_le_bytes(raw[blob_len + 8..blob_len + 12].try_into().unwrap()) as usize;
    let payload_start = blob_len + 16;
    if payload_start + json_len != raw.len() {
        bail!(
            "attached SysConfig PKI trailer length mismatch: header declares {json_len}B, trailing has {}B",
            raw.len() - payload_start
        );
    }
    let bundle: SysConfigPkiBundle = serde_json::from_slice(&raw[payload_start..])
        .context("corrupt attached SysConfigPkiBundle JSON")?;
    Ok((blob, Some(bundle)))
}

pub fn save_pki_bundle_file(path: &Path, bundle: &SysConfigPkiBundle) -> Result<()> {
    let mut json = serde_json::to_vec_pretty(bundle)?;
    json.push(b'\n');
    crate::atomic_lkg::atomic_write_file(path, &json)
}

pub fn load_pki_bundle_file(path: &Path) -> Result<SysConfigPkiBundle> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to read PKI bundle {}", path.display()))?;
    serde_json::from_slice(&raw)
        .with_context(|| format!("invalid SysConfigPkiBundle JSON in {}", path.display()))
}
