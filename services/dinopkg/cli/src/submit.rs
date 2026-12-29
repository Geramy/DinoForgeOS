use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dinopkg_core::{DpkArchive, PackageSignatureEnvelope};
use serde::{Deserialize, Serialize};

use crate::ec_key::EcSigningKey;
use crate::error::{CliError, Result};
use crate::http::{join_url, post_json};
use crate::keys::{
    default_config_dir, default_private_key_path, load_certificate, load_signing_key,
};
use crate::pack::{pack_directory_in_memory, wrap_binary_in_memory};
use crate::pki::{
    artifact_class_str, is_x509_cert_file, load_x509_cert_and_chain, parse_artifact_class,
    verify_x509_for_artifact,
};
use crate::status::{SubmissionStatus, watch_submission};

#[derive(Debug, Clone, Default)]
pub struct SubmitOptions {
    pub input_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: Option<PathBuf>,
    pub ed25519_key_path: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub pki_dir: Option<PathBuf>,
    pub tier: Option<String>,
    pub hub_url: String,
    pub watch: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmissionRequest {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub nonce: String,
    pub timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope: Option<PackageSignatureEnvelope>,
    pub payload_kind: &'static str,
    pub dpk_base64: String,
    pub submission_signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_chain_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_class: Option<&'static str>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubmissionAcceptedResponse {
    pub submission_id: String,
    #[serde(default = "default_queued")]
    pub status: String,
    #[serde(default)]
    pub stream_url: Option<String>,
    #[serde(default)]
    pub ws_url: Option<String>,
    #[serde(default)]
    pub status_url: Option<String>,
}

fn default_queued() -> String {
    "queued".to_owned()
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmitResult {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub status: String,
    pub final_status: Option<SubmissionStatus>,
}

pub fn run_submit(opts: SubmitOptions) -> Result<SubmitResult> {
    if !opts.input_path.exists() {
        return Err(CliError::InvalidArg(format!(
            "submission input '{}' does not exist",
            opts.input_path.display()
        )));
    }
    if !opts.cert_path.exists() {
        return Err(CliError::InvalidArg(format!(
            "certificate '{}' does not exist",
            opts.cert_path.display()
        )));
    }

    if is_x509_cert_file(&opts.cert_path) {
        return run_submit_x509(opts);
    }

    let cert = load_certificate(&opts.cert_path)?;
    let key_path = opts.key_path.unwrap_or_else(default_private_key_path);
    let (signing_key, key_id, key_pub_id) = load_signing_key(&key_path)?;
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);

    if !cert.ed25519_pubkey.trim().is_empty()
        && !cert.ed25519_pubkey.eq_ignore_ascii_case(&pubkey_hex)
    {
        return Err(CliError::InvalidArg(format!(
            "signing key '{}' does not match public key in certificate '{}'",
            key_path.display(),
            opts.cert_path.display()
        )));
    }

    let fallback_publisher = if !cert.publisher_id.trim().is_empty() {
        Some(cert.publisher_id.as_str())
    } else {
        key_pub_id.as_deref()
    };

    let (archive, dpk_bytes) = load_submission_archive(
        &opts.input_path,
        opts.manifest_path.as_deref(),
        fallback_publisher,
    )?;

    let envelope = PackageSignatureEnvelope::sign_publisher(
        &archive.manifest,
        archive.archive_blake3,
        &key_id,
        &signing_key,
    )?;

    let content_b3 = *blake3::hash(&dpk_bytes).as_bytes();
    let (nonce, timestamp_ms) = make_nonce_and_ts(&archive.manifest.name, &archive.manifest.version.to_string(), &content_b3);
    let transcript = submission_signing_transcript(
        &archive.manifest_blake3,
        &content_b3,
        &archive.manifest.publisher_id,
        &nonce,
        timestamp_ms,
    );
    let sig_hex = hex::encode(signing_key.sign(&transcript).to_bytes());

    let req = SubmissionRequest {
        package_name: archive.manifest.name.clone(),
        version: archive.manifest.version.to_string(),
        arch: archive.manifest.arch.as_str().to_owned(),
        publisher_id: archive.manifest.publisher_id.clone(),
        nonce,
        timestamp_ms,
        envelope: Some(envelope),
        payload_kind: "dpk",
        dpk_base64: base64::engine::general_purpose::STANDARD.encode(&dpk_bytes),
        submission_signature: sig_hex,
        x509_cert_pem: None,
        x509_chain_pem: None,
        x509_signature: None,
        artifact_class: None,
    };

    dispatch_submission(req, &archive, &opts.hub_url, opts.watch, opts.json)
}

fn run_submit_x509(opts: SubmitOptions) -> Result<SubmitResult> {
    let loaded_cert = load_x509_cert_and_chain(&opts.cert_path)?;
    let fallback_publisher = loaded_cert.leaf.subject_cn.as_deref();
    let (archive, dpk_bytes) = load_submission_archive(
        &opts.input_path,
        opts.manifest_path.as_deref(),
        fallback_publisher,
    )?;

    let artifact_class = parse_artifact_class(opts.tier.as_deref(), Some(&archive.manifest))?;
    let hub_opt = if opts.hub_url.trim().is_empty() {
        None
    } else {
        Some(opts.hub_url.as_str())
    };
    let (_, verified) = verify_x509_for_artifact(
        &opts.cert_path,
        opts.pki_dir.as_deref(),
        hub_opt,
        artifact_class,
    )?;

    let ec_key_path = resolve_ec_key_path(opts.key_path.as_deref(), &opts.cert_path)?;
    let ec_key = EcSigningKey::from_pem_file(&ec_key_path)?;
    if ec_key.pubkey_sec1() != verified.leaf.public_key_bytes.as_slice() {
        return Err(CliError::InvalidArg(format!(
            "EC private key '{}' does not match public key in X.509 certificate '{}'",
            ec_key_path.display(),
            opts.cert_path.display()
        )));
    }

    let content_b3 = *blake3::hash(&dpk_bytes).as_bytes();
    let (nonce, timestamp_ms) = make_nonce_and_ts(
        &archive.manifest.name,
        &archive.manifest.version.to_string(),
        &content_b3,
    );
    let transcript = submission_signing_transcript(
        &archive.manifest_blake3,
        &content_b3,
        &archive.manifest.publisher_id,
        &nonce,
        timestamp_ms,
    );
    // Align with `dinopkg-hub/src/auth.rs`: for `payload_kind: "dpk"`, `x509_signature` signs raw `.dpk` bytes.
    let x509_sig_hex = hex::encode(ec_key.sign_der(&dpk_bytes)?);

    // Also attach Ed25519 envelope/signature if an Ed25519 publisher key exists locally.
    let ed_path = opts
        .ed25519_key_path
        .unwrap_or_else(default_private_key_path);
    let (envelope, submission_signature) = if ed_path.is_file()
        && let Ok((sk, key_id, _)) = load_signing_key(&ed_path)
    {
        let env = PackageSignatureEnvelope::sign_publisher(
            &archive.manifest,
            archive.archive_blake3,
            &key_id,
            &sk,
        )?;
        let ed_sig = hex::encode(sk.sign(&transcript).to_bytes());
        (Some(env), ed_sig)
    } else {
        (None, String::new())
    };

    let req = SubmissionRequest {
        package_name: archive.manifest.name.clone(),
        version: archive.manifest.version.to_string(),
        arch: archive.manifest.arch.as_str().to_owned(),
        publisher_id: archive.manifest.publisher_id.clone(),
        nonce,
        timestamp_ms,
        envelope,
        payload_kind: "dpk",
        dpk_base64: base64::engine::general_purpose::STANDARD.encode(&dpk_bytes),
        submission_signature,
        x509_cert_pem: Some(loaded_cert.leaf_pem),
        x509_chain_pem: Some(loaded_cert.chain_pem),
        x509_signature: Some(x509_sig_hex),
        artifact_class: Some(artifact_class_str(artifact_class)),
    };

    dispatch_submission(req, &archive, &opts.hub_url, opts.watch, opts.json)
}

fn resolve_ec_key_path(explicit: Option<&Path>, cert_path: &Path) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let stem_key = cert_path.with_extension("key");
    if stem_key.is_file() {
        return Ok(stem_key);
    }
    if let Some(parent) = cert_path.parent() {
        for cand in ["publisher-x509.key", "user.key", "key.pem"] {
            let p = parent.join(cand);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    let def = default_config_dir().join("publisher-x509.key");
    if def.is_file() {
        return Ok(def);
    }
    Err(CliError::InvalidArg(
        "missing --key <priv.pem> for X.509 submission signing".into(),
    ))
}

fn load_submission_archive(
    input_path: &Path,
    manifest_path: Option<&Path>,
    fallback_publisher: Option<&str>,
) -> Result<(DpkArchive, Vec<u8>)> {
    if input_path.is_dir() {
        pack_directory_in_memory(input_path, manifest_path)
    } else if input_path.extension().is_some_and(|e| e == "dpk") {
        let bytes = fs::read(input_path)?;
        let arch = DpkArchive::from_dpk_bytes(&bytes)?;
        Ok((arch, bytes))
    } else {
        wrap_binary_in_memory(input_path, manifest_path, fallback_publisher)
    }
}

fn make_nonce_and_ts(pkg_name: &str, version: &str, content_b3: &[u8; 32]) -> (String, u64) {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let nonce_digest = blake3::hash(
        format!(
            "{pkg_name}:{version}:{timestamp_ms}:{}",
            hex::encode(&content_b3[..8])
        )
        .as_bytes(),
    );
    (hex::encode(&nonce_digest.as_bytes()[..16]), timestamp_ms)
}

fn dispatch_submission(
    req: SubmissionRequest,
    archive: &DpkArchive,
    hub_url: &str,
    watch: bool,
    json: bool,
) -> Result<SubmitResult> {
    let endpoint = join_url(hub_url, "/v1/submissions");
    let resp = post_json(&endpoint, &req)?;
    let accepted: SubmissionAcceptedResponse = serde_json::from_slice(&resp.body)?;

    let final_status = if watch {
        let stream_override = accepted.stream_url.as_deref().or(accepted.ws_url.as_deref());
        Some(watch_submission(
            hub_url,
            &accepted.submission_id,
            stream_override,
            accepted.ws_url.as_deref(),
            json,
        )?)
    } else {
        None
    };

    let status = final_status
        .as_ref()
        .map(|s| s.status.clone())
        .unwrap_or(accepted.status);

    Ok(SubmitResult {
        submission_id: accepted.submission_id,
        package_name: archive.manifest.name.clone(),
        version: archive.manifest.version.to_string(),
        arch: archive.manifest.arch.as_str().to_owned(),
        status,
        final_status,
    })
}

pub fn submission_signing_transcript(
    manifest_blake3: &[u8; 32],
    content_blake3: &[u8; 32],
    publisher_id: &str,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + publisher_id.len() + nonce.len());
    msg.extend_from_slice(b"DINOPKG-SUBMIT-V1\0");
    msg.extend_from_slice(manifest_blake3);
    msg.extend_from_slice(content_blake3);
    msg.extend_from_slice(&(publisher_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(publisher_id.as_bytes());
    msg.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
    msg.extend_from_slice(nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}
