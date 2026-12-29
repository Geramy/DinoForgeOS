use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{OracleError, Result};

/// Maximum JSON request payload accepted on `stdin` (1 MiB).
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
/// Maximum number of artifact digests in a single signing request.
pub const MAX_DIGESTS: usize = 256;

/// Strictly allowlisted GitHub repositories permitted to request CI release signatures.
pub const ALLOWED_REPOS: &[&str] = &["Geramy/DinoForgeOS", "Geramy/DinoForge"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestInput {
    pub file: String,
    pub sha384: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub tag: String,
    pub repo: String,
    pub run_id: String,
    pub tier: u8,
    pub digests: Vec<DigestInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDigest {
    pub file: String,
    pub sha384_hex: String,
    pub sha384_bytes: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRequest {
    pub tag: String,
    pub repo: String,
    pub run_id: String,
    pub tier: u8,
    pub digests: Vec<ValidatedDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSignature {
    pub file: String,
    pub sha384: String,
    pub signature_b64: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResponse {
    pub repo: String,
    pub tag: String,
    pub run_id: String,
    pub tier: u8,
    pub policy_oid: String,
    pub signatures: Vec<AssetSignature>,
    pub cert_chain_pem: String,
    pub merkle_log_index: u64,
    pub leaf_hash: String,
}

/// Parses raw JSON bytes (enforcing `<= MAX_STDIN_BYTES`) and validates all security invariants
/// BEFORE touching PKI keys or SQLite DB.
pub fn parse_and_validate_json(bytes: &[u8]) -> Result<ValidatedRequest> {
    if bytes.len() > MAX_STDIN_BYTES {
        return Err(OracleError::Validation(format!(
            "request size {} exceeds maximum {} bytes",
            bytes.len(),
            MAX_STDIN_BYTES
        )));
    }
    let req: SignRequest = serde_json::from_slice(bytes)?;
    validate_request(&req)
}

/// Validates a [`SignRequest`] against strict repository, tier, filename, and SHA-384 invariants.
pub fn validate_request(req: &SignRequest) -> Result<ValidatedRequest> {
    // 1. Repository allowlist.
    if !ALLOWED_REPOS.contains(&req.repo.as_str()) {
        return Err(OracleError::PolicyRejected(format!(
            "repository '{}' is not in allowlist",
            req.repo
        )));
    }

    // 2. Strict Tier 0/1/2 enforcement (Tier 3 stays with dinopkg-hub; Tier 4 & Root stay offline).
    if !matches!(req.tier, 0..=2) {
        return Err(OracleError::PolicyRejected(format!(
            "signing tier {} is forbidden on CI oracle (only tiers 0, 1, 2 are permitted; Tier 3 belongs to dinopkg-hub and Tier 4/Root stay offline)",
            req.tier
        )));
    }

    // 3. Tag and run_id validation.
    validate_safe_token("tag", &req.tag, 128)?;
    validate_safe_token("run_id", &req.run_id, 64)?;

    // 4. Digest count bounds.
    if req.digests.is_empty() {
        return Err(OracleError::Validation(
            "digests array must not be empty".to_owned(),
        ));
    }
    if req.digests.len() > MAX_DIGESTS {
        return Err(OracleError::Validation(format!(
            "digests count {} exceeds maximum {MAX_DIGESTS}",
            req.digests.len()
        )));
    }

    // 5. Per-digest filename and 48-byte SHA-384 validation.
    let mut seen_files = BTreeSet::new();
    let mut validated = Vec::with_capacity(req.digests.len());

    for entry in &req.digests {
        validate_safe_basename(&entry.file)?;
        if !seen_files.insert(entry.file.as_str()) {
            return Err(OracleError::Validation(format!(
                "duplicate file entry '{}'",
                entry.file
            )));
        }

        let sha384_bytes = decode_sha384_48(&entry.sha384, &entry.file)?;
        let sha384_hex = hex::encode(sha384_bytes);
        validated.push(ValidatedDigest {
            file: entry.file.clone(),
            sha384_hex,
            sha384_bytes,
        });
    }

    Ok(ValidatedRequest {
        tag: req.tag.clone(),
        repo: req.repo.clone(),
        run_id: req.run_id.clone(),
        tier: req.tier,
        digests: validated,
    })
}

fn validate_safe_token(field: &str, value: &str, max_len: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_len {
        return Err(OracleError::Validation(format!(
            "{field} length must be 1..={max_len} bytes"
        )));
    }
    if value
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(OracleError::Validation(format!(
            "{field} '{value}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_safe_basename(file: &str) -> Result<()> {
    if file.is_empty() || file.len() > 255 {
        return Err(OracleError::Validation(
            "digest file basename must be 1..=255 bytes".to_owned(),
        ));
    }
    if file.contains('/') || file.contains('\\') || file.contains("..") || file.starts_with('.') {
        return Err(OracleError::Validation(format!(
            "unsafe file basename '{file}': path separators, '..', and leading '.' are forbidden"
        )));
    }
    if !file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(OracleError::Validation(format!(
            "file basename '{file}' must contain only [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

fn decode_sha384_48(hex_str: &str, file: &str) -> Result<[u8; 48]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 96 {
        return Err(OracleError::Validation(format!(
            "sha384 for '{file}' must be 96 hex chars (48 bytes), got {} chars",
            trimmed.len()
        )));
    }
    let decoded = hex::decode(trimmed).map_err(|e| {
        OracleError::Validation(format!("invalid hex in sha384 for '{file}': {e}"))
    })?;
    decoded.try_into().map_err(|v: Vec<u8>| {
        OracleError::Validation(format!(
            "sha384 for '{file}' decoded to {} bytes (expected 48)",
            v.len()
        ))
    })
}
