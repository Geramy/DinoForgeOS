use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::x509_pki::{ArtifactClass, PkiTier, X509Certificate, parse_pem_blocks};
use serde::Serialize;
use serde_json::Value;

use crate::ec_key::{EcSigningKey, encode_pem};
use crate::error::{CliError, Result};
use crate::http::{DEFAULT_HUB_URL, join_url, post_json};
use crate::keys::{default_config_dir, default_private_key_path, load_signing_key};
use crate::pki::{load_local_pki_store, now_unix_secs, resolve_pki_dir};

#[derive(Debug, Clone, Default)]
pub struct CertIssueOptions {
    pub publisher_id: String,
    pub cn: Option<String>,
    pub key_path: Option<PathBuf>,
    pub ed25519_key_path: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub pki_dir: Option<PathBuf>,
    pub validity_days: Option<u32>,
    pub hub_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertIssueResult {
    pub publisher_id: String,
    pub common_name: String,
    pub tier_oid: String,
    pub serial_hex: String,
    pub key_path: PathBuf,
    pub cert_path: PathBuf,
    pub chain_path: PathBuf,
    pub crl_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CertRevokeOptions {
    pub serial: String,
    pub reason: String,
    pub publisher_id: Option<String>,
    pub ed25519_key_path: Option<PathBuf>,
    pub hub_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertRevokeResult {
    pub serial_hex: String,
    pub publisher_id: String,
    pub revoke_reason: String,
    pub revoked_at_ms: u64,
    pub crl_number: Option<u64>,
    pub crl_url: Option<String>,
}

/// Canonical domain-separated transcript signed for `POST /v1/certs/issue`
/// (aligned 1:1 with `services/dinopkg/hub/src/auth.rs`).
pub fn cert_issue_transcript(
    publisher_id: &str,
    common_name: &str,
    key_material_pem: &str,
    validity_days: u32,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + key_material_pem.len());
    msg.extend_from_slice(b"DINOPKG-CERT-ISSUE-V1\0");
    push_len_prefixed(&mut msg, publisher_id.as_bytes());
    push_len_prefixed(&mut msg, common_name.as_bytes());
    push_len_prefixed(&mut msg, key_material_pem.as_bytes());
    msg.extend_from_slice(&validity_days.to_le_bytes());
    push_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

/// Canonical domain-separated transcript signed for `POST /v1/certs/revoke`
/// (aligned 1:1 with `services/dinopkg/hub/src/auth.rs`).
pub fn cert_revoke_transcript(
    publisher_id: &str,
    serial_hex: &str,
    reason: &str,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"DINOPKG-CERT-REVOKE-V1\0");
    push_len_prefixed(&mut msg, publisher_id.as_bytes());
    push_len_prefixed(&mut msg, serial_hex.as_bytes());
    push_len_prefixed(&mut msg, reason.as_bytes());
    push_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

pub fn run_cert_issue(opts: CertIssueOptions) -> Result<CertIssueResult> {
    let cfg_dir = default_config_dir();
    let key_path = opts
        .key_path
        .unwrap_or_else(|| cfg_dir.join("publisher-x509.key"));
    let cert_path = opts.out_path.unwrap_or_else(|| cfg_dir.join("cert.pem"));
    let chain_path = cert_path
        .parent()
        .map(|p| p.join("chain.pem"))
        .unwrap_or_else(|| PathBuf::from("chain.pem"));

    let key = if key_path.is_file() {
        EcSigningKey::from_pem_file(&key_path)?
    } else {
        let generated = EcSigningKey::generate_p384()?;
        generated.save_sec1_pem(&key_path)?;
        generated
    };

    let common_name = opts.cn.unwrap_or_else(|| opts.publisher_id.clone());
    let csr_pem = key.build_pkcs10_csr_pem("DinoForgeOS", "Tier-3 Verified Apps", &common_name)?;
    let validity_days = opts.validity_days.unwrap_or(365);

    let ed_key_path = opts.ed25519_key_path.unwrap_or_else(default_private_key_path);
    let (ed_sk, _, _) = load_signing_key(&ed_key_path)?;
    let (nonce, timestamp_ms) = make_auth_nonce(&opts.publisher_id, &common_name);
    let transcript = cert_issue_transcript(
        &opts.publisher_id,
        &common_name,
        &csr_pem,
        validity_days,
        &nonce,
        timestamp_ms,
    );
    let sig_hex = hex::encode(ed_sk.sign(&transcript).to_bytes());

    let hub = if opts.hub_url.trim().is_empty() {
        DEFAULT_HUB_URL.to_owned()
    } else {
        opts.hub_url
    };
    let url = join_url(&hub, "/v1/certs/issue");
    let req = serde_json::json!({
        "publisher_id": opts.publisher_id,
        "common_name": common_name,
        "csr_pem": csr_pem,
        "validity_days": validity_days,
        "nonce": nonce,
        "timestamp_ms": timestamp_ms,
        "signature": sig_hex,
    });

    let resp = post_json(&url, &req)?;
    let resp_val: Value = serde_json::from_slice(&resp.body)?;

    let cert_pem = resp_val
        .get("cert_pem")
        .or_else(|| resp_val.get("certificate_pem"))
        .or_else(|| resp_val.get("cert"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::Http {
            status: 502,
            message: "certificate issue response missing 'cert_pem'".to_owned(),
        })?
        .to_owned();

    let chain_pem = resp_val
        .get("chain_pem")
        .or_else(|| resp_val.get("ca_chain_pem"))
        .or_else(|| resp_val.get("chain"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();

    let crl_url = resp_val
        .get("crl_url")
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    let leaf = X509Certificate::from_pem_or_der(cert_pem.as_bytes())?;
    if !leaf.pki_tiers().contains(&PkiTier::Tier3App) || leaf.pki_tiers().contains(&PkiTier::Tier4Tls) {
        return Err(CliError::CheckFailed(format!(
            "issued certificate does not carry required Tier-3 policy ({})",
            PkiTier::Tier3App.oid_str()
        )));
    }
    if !leaf.has_code_signing_eku() {
        return Err(CliError::CheckFailed(
            "issued certificate missing id-kp-codeSigning EKU".into(),
        ));
    }

    // Verify issued certificate against local PKI store if available.
    if let Ok(pki_dir) = resolve_pki_dir(opts.pki_dir.as_deref(), Some(&cert_path))
        && let Ok(store) = load_local_pki_store(&pki_dir, now_unix_secs())
    {
        let mut ints = Vec::new();
        if chain_pem.contains("-----BEGIN CERTIFICATE-----") {
            for der in parse_pem_blocks(&chain_pem, "CERTIFICATE")? {
                let c = X509Certificate::from_der(&der)?;
                if c.issuer_raw != c.subject_raw {
                    ints.push(c);
                }
            }
        }
        let _ = store.verify_code_signing_chain(
            &leaf,
            &ints,
            ArtifactClass::Tier3App,
            now_unix_secs(),
        )?;
    }

    if let Some(parent) = cert_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let normalized_leaf_pem = if cert_pem.contains("-----BEGIN CERTIFICATE-----") {
        cert_pem
    } else {
        encode_pem("CERTIFICATE", &leaf.raw_der)
    };
    fs::write(&cert_path, normalized_leaf_pem.as_bytes())?;
    fs::write(&chain_path, chain_pem.as_bytes())?;

    Ok(CertIssueResult {
        publisher_id: opts.publisher_id,
        common_name,
        tier_oid: PkiTier::Tier3App.oid_str().to_owned(),
        serial_hex: leaf.serial_hex(),
        key_path,
        cert_path,
        chain_path,
        crl_url,
    })
}

pub fn run_cert_revoke(opts: CertRevokeOptions) -> Result<CertRevokeResult> {
    let serial_hex = opts.serial.trim().trim_start_matches("0x").to_owned();
    if serial_hex.is_empty() {
        return Err(CliError::InvalidArg("certificate serial must not be empty".into()));
    }

    let ed_key_path = opts.ed25519_key_path.unwrap_or_else(default_private_key_path);
    let (ed_sk, _, key_pub_id) = load_signing_key(&ed_key_path)?;
    let publisher_id = opts
        .publisher_id
        .or(key_pub_id)
        .unwrap_or_else(|| "org.dinoforge.dev".to_owned());

    let (nonce, timestamp_ms) = make_auth_nonce(&publisher_id, &serial_hex);
    let transcript = cert_revoke_transcript(
        &publisher_id,
        &serial_hex,
        &opts.reason,
        &nonce,
        timestamp_ms,
    );
    let sig_hex = hex::encode(ed_sk.sign(&transcript).to_bytes());

    let hub = if opts.hub_url.trim().is_empty() {
        DEFAULT_HUB_URL.to_owned()
    } else {
        opts.hub_url
    };
    let url = join_url(&hub, "/v1/certs/revoke");
    let req = serde_json::json!({
        "publisher_id": publisher_id,
        "serial_hex": serial_hex,
        "reason": opts.reason,
        "nonce": nonce,
        "timestamp_ms": timestamp_ms,
        "signature": sig_hex,
    });
    let resp = post_json(&url, &req)?;
    let val: Value = serde_json::from_slice(&resp.body)?;

    Ok(CertRevokeResult {
        serial_hex: val
            .get("serial_hex")
            .and_then(|v| v.as_str())
            .unwrap_or(&serial_hex)
            .to_owned(),
        publisher_id: val
            .get("publisher_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&publisher_id)
            .to_owned(),
        revoke_reason: val
            .get("revoke_reason")
            .and_then(|v| v.as_str())
            .unwrap_or(&opts.reason)
            .to_owned(),
        revoked_at_ms: val.get("revoked_at_ms").and_then(|v| v.as_u64()).unwrap_or(0),
        crl_number: val.get("crl_number").and_then(|v| v.as_u64()),
        crl_url: val
            .get("crl_url")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
    })
}

fn make_auth_nonce(a: &str, b: &str) -> (String, u64) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let digest = blake3::hash(format!("{a}:{b}:{ts_ms}").as_bytes());
    (hex::encode(&digest.as_bytes()[..16]), ts_ms)
}

fn push_len_prefixed(dst: &mut Vec<u8>, slice: &[u8]) {
    dst.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    dst.extend_from_slice(slice);
}
