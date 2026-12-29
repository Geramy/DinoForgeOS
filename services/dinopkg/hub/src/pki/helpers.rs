use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{ArtifactClass, DinopkgError, PkiTrustStore, X509Crl};

use crate::error::{HubError, Result};

pub fn parse_artifact_class(raw: Option<&str>) -> Result<ArtifactClass> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("tier3_app") | Some("tier3") | Some("app") => Ok(ArtifactClass::Tier3App),
        Some("tier0_kernel") | Some("tier0") | Some("kernel") => Ok(ArtifactClass::Tier0Kernel),
        Some("tier1_driver") | Some("tier1") | Some("driver") => Ok(ArtifactClass::Tier1Driver),
        Some("tier2_system") | Some("tier2") | Some("system") => Ok(ArtifactClass::Tier2System),
        Some(other) => Err(HubError::BadRequest(format!(
            "unknown artifact_class '{other}'"
        ))),
    }
}

pub fn normalize_serial_hex(input: &str) -> Result<String> {
    let stripped = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    if stripped.is_empty() {
        return Err(HubError::BadRequest("serial_hex must not be empty".to_owned()));
    }
    let padded = if stripped.len() % 2 == 1 {
        format!("0{stripped}")
    } else {
        stripped.to_owned()
    };
    let bytes = hex::decode(&padded)
        .map_err(|e| HubError::BadRequest(format!("invalid serial_hex '{input}': {e}")))?;
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    let norm = if idx == bytes.len() {
        &bytes[bytes.len() - 1..]
    } else {
        &bytes[idx..]
    };
    Ok(hex::encode(norm))
}


pub(super) fn map_pki_error(err: DinopkgError) -> HubError {
    match err {
        DinopkgError::PkiPolicyViolation(msg) => HubError::Forbidden(msg),
        DinopkgError::CertificateRevoked(serial) => {
            HubError::Forbidden(format!("certificate serial '{serial}' is revoked"))
        }
        DinopkgError::X509(msg) => {
            if msg.contains("expired") || msg.contains("not yet valid") {
                HubError::Unauthorized(msg)
            } else {
                HubError::Unauthorized(format!("X.509 verification failed: {msg}"))
            }
        }
        other => HubError::Core(other),
    }
}


pub(super) fn decode_sig_bytes(encoded: &str) -> Result<Vec<u8>> {
    let s = encoded.trim();
    if s.is_empty() {
        return Err(HubError::BadRequest("x509_signature must not be empty".to_owned()));
    }
    if s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex::decode(s)
            .map_err(|e| HubError::BadRequest(format!("invalid hex x509_signature: {e}")));
    }
    BASE64_STD
        .decode(s)
        .map_err(|e| HubError::BadRequest(format!("invalid base64/hex x509_signature: {e}")))
}


pub(super) fn generate_positive_serial_hex() -> String {
    let mut bytes = *uuid::Uuid::new_v4().as_bytes();
    bytes[0] = (bytes[0] & 0x7F) | 0x10;
    bytes[15] |= 0x01;
    hex::encode(bytes)
}


pub(super) fn validate_common_name(cn: &str) -> Result<()> {
    if cn.trim().is_empty() || cn.len() > 64 {
        return Err(HubError::BadRequest(
            "common_name must be 1..=64 characters".to_owned(),
        ));
    }
    if cn
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '=' | '\0'))
    {
        return Err(HubError::BadRequest(
            "common_name contains disallowed characters".to_owned(),
        ));
    }
    Ok(())
}


pub(super) fn find_first_existing(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}


pub(super) fn find_tier_file(dir: &Path, exact_names: &[&str], prefix: &str, suffix: &str) -> Option<PathBuf> {
    if let Some(p) = find_first_existing(dir, exact_names) {
        return Some(p);
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with(prefix) && name.ends_with(suffix))
        })
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}


pub(super) fn load_crls_from_dir(dir: &Path, store: &mut PkiTrustStore) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("crl") {
            let bytes = fs::read(&p)?;
            let crl = X509Crl::from_pem_or_der(&bytes)?;
            store.add_verified_crl(crl)?;
        }
    }
    Ok(())
}


pub(super) fn path_str(p: &Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| HubError::Internal("non-UTF8 PKI temp path".to_owned()))
}


pub(super) fn run_openssl(args: &[&str], cwd: &Path, context: &str) -> Result<()> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| HubError::Internal(format!("failed to spawn openssl: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(HubError::BadRequest(format!("{context}: {}", stderr.trim())));
    }
    Ok(())
}


pub(super) fn run_openssl_stdout(args: &[&str], cwd: &Path, context: &str) -> Result<String> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| HubError::Internal(format!("failed to spawn openssl: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(HubError::Internal(format!("{context}: {}", stderr.trim())));
    }
    String::from_utf8(out.stdout)
        .map_err(|_| HubError::Internal("openssl emitted non-UTF8 output".to_owned()))
}


pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
