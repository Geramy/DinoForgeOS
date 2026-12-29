use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{SigningKey, VerifyingKey, generate_keypair, key_id_from_pubkey};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::http::{DEFAULT_HUB_URL, get_json, join_url, post_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherPrivateKeyFile {
    pub format: String,
    pub key_id: String,
    pub publisher_id: String,
    pub ed25519_seed: String,
    pub ed25519_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherPublicKeyFile {
    pub format: String,
    pub key_id: String,
    pub publisher_id: String,
    pub ed25519_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherCertificate {
    #[serde(default)]
    pub cert_id: String,
    pub publisher_id: String,
    pub key_id: String,
    pub ed25519_pubkey: String,
    #[serde(default)]
    pub hub_url: Option<String>,
    #[serde(default)]
    pub issued_at: Option<u64>,
    #[serde(default)]
    pub hub_signature: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KeygenOptions {
    pub out_dir: Option<PathBuf>,
    pub publisher_id: String,
    pub register: bool,
    pub hub_url: String,
    pub force: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeygenResult {
    pub key_id: String,
    pub publisher_id: String,
    pub ed25519_pubkey: String,
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub cert_path: Option<PathBuf>,
    pub registered: bool,
}

pub fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("dinopkg");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".config").join("dinopkg");
    }
    PathBuf::from(".dinopkg")
}

pub fn default_private_key_path() -> PathBuf {
    default_config_dir().join("publisher.key")
}

pub fn run_keygen(opts: KeygenOptions) -> Result<KeygenResult> {
    let dir = match opts.out_dir {
        Some(p) if p.extension().is_some_and(|e| e == "key" || e == "pub") => p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
        Some(p) => p,
        None => default_config_dir(),
    };
    fs::create_dir_all(&dir)?;

    let key_path = dir.join("publisher.key");
    let pub_path = dir.join("publisher.pub");
    if !opts.force && (key_path.exists() || pub_path.exists()) {
        return Err(CliError::InvalidArg(format!(
            "key files already exist in {} (pass --force to overwrite)",
            dir.display()
        )));
    }

    let (sk, vk) = generate_keypair()?;
    let pubkey_bytes = vk.to_bytes();
    let key_id = key_id_from_pubkey(&pubkey_bytes);
    let pubkey_hex = hex::encode(pubkey_bytes);
    let seed_hex = hex::encode(sk.to_bytes());

    let priv_doc = PublisherPrivateKeyFile {
        format: "dinopkg-ed25519-private-v1".to_owned(),
        key_id: key_id.clone(),
        publisher_id: opts.publisher_id.clone(),
        ed25519_seed: seed_hex,
        ed25519_pubkey: pubkey_hex.clone(),
    };
    let pub_doc = PublisherPublicKeyFile {
        format: "dinopkg-ed25519-public-v1".to_owned(),
        key_id: key_id.clone(),
        publisher_id: opts.publisher_id.clone(),
        ed25519_pubkey: pubkey_hex.clone(),
    };

    write_private_file(&key_path, &serde_json::to_vec_pretty(&priv_doc)?)?;
    fs::write(&pub_path, serde_json::to_vec_pretty(&pub_doc)?)?;

    let mut cert_path = None;
    let mut registered = false;
    if opts.register {
        let hub = if opts.hub_url.trim().is_empty() {
            DEFAULT_HUB_URL.to_owned()
        } else {
            opts.hub_url.clone()
        };
        let challenge_url = join_url(
            &hub,
            &format!("/v1/publishers/challenge?publisher_id={}", opts.publisher_id),
        );
        let challenge_val = get_json(&challenge_url)?;
        let challenge = challenge_val
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CliError::Http {
                status: 502,
                message: "challenge response missing 'challenge' field".to_owned(),
            })?
            .to_owned();

        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let transcript = publisher_registration_transcript(
            &opts.publisher_id,
            &pubkey_bytes,
            &challenge,
            timestamp_ms,
        );
        let reg_sig_hex = hex::encode(sk.sign(&transcript).to_bytes());

        let endpoint = join_url(&hub, "/v1/publishers/register");
        let reg_req = serde_json::json!({
            "publisher_id": opts.publisher_id,
            "ed25519_pubkey": pubkey_hex,
            "challenge": challenge,
            "timestamp_ms": timestamp_ms,
            "signature": reg_sig_hex,
        });
        let resp = post_json(&endpoint, &reg_req)?;
        let cert_file = dir.join("publisher.cert");
        if let Ok(mut cert_val) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
            if let Some(obj) = cert_val.as_object_mut() {
                obj.entry("cert_id")
                    .or_insert_with(|| serde_json::Value::String(format!("cert-{key_id}")));
                obj.entry("publisher_id")
                    .or_insert_with(|| serde_json::Value::String(opts.publisher_id.clone()));
                obj.entry("key_id")
                    .or_insert_with(|| serde_json::Value::String(key_id.clone()));
                obj.entry("ed25519_pubkey")
                    .or_insert_with(|| serde_json::Value::String(pubkey_hex.clone()));
                obj.entry("hub_url")
                    .or_insert_with(|| serde_json::Value::String(hub));
                if let Some(reg_at) = obj.get("registered_at").and_then(|v| v.as_u64()) {
                    obj.entry("issued_at")
                        .or_insert_with(|| serde_json::Value::Number(reg_at.into()));
                }
            }
            fs::write(&cert_file, serde_json::to_vec_pretty(&cert_val)?)?;
        } else {
            let fallback_cert = PublisherCertificate {
                cert_id: format!("cert-{key_id}"),
                publisher_id: opts.publisher_id.clone(),
                key_id: key_id.clone(),
                ed25519_pubkey: pubkey_hex.clone(),
                hub_url: Some(hub),
                issued_at: Some(timestamp_ms / 1000),
                hub_signature: None,
            };
            fs::write(&cert_file, serde_json::to_vec_pretty(&fallback_cert)?)?;
        }
        cert_path = Some(cert_file);
        registered = true;
    }

    Ok(KeygenResult {
        key_id,
        publisher_id: opts.publisher_id,
        ed25519_pubkey: pubkey_hex,
        private_key_path: key_path,
        public_key_path: pub_path,
        cert_path,
        registered,
    })
}

pub fn load_signing_key(path: &Path) -> Result<(SigningKey, String, Option<String>)> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let doc: PublisherPrivateKeyFile = serde_json::from_str(trimmed)?;
        let seed_vec = hex::decode(doc.ed25519_seed.trim())?;
        let seed: [u8; 32] = seed_vec.try_into().map_err(|_| {
            CliError::InvalidArg("ed25519_seed in key file must be 32 bytes (64 hex chars)".into())
        })?;
        let sk = SigningKey::from_bytes(&seed);
        let key_id = if doc.key_id.trim().is_empty() {
            key_id_from_pubkey(&sk.verifying_key().to_bytes())
        } else {
            doc.key_id
        };
        let pub_id = if doc.publisher_id.trim().is_empty() {
            None
        } else {
            Some(doc.publisher_id)
        };
        return Ok((sk, key_id, pub_id));
    }

    let seed_vec = hex::decode(trimmed)?;
    let seed: [u8; 32] = seed_vec.try_into().map_err(|_| {
        CliError::InvalidArg("private key file must contain 32-byte hex seed or JSON".into())
    })?;
    let sk = SigningKey::from_bytes(&seed);
    let key_id = key_id_from_pubkey(&sk.verifying_key().to_bytes());
    Ok((sk, key_id, None))
}

pub fn load_verifying_key(path: &Path) -> Result<(VerifyingKey, String)> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let doc: PublisherPublicKeyFile = serde_json::from_str(trimmed)?;
        let pk_vec = hex::decode(doc.ed25519_pubkey.trim())?;
        let pk: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| CliError::InvalidArg("ed25519_pubkey must be 32 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&pk)?;
        let key_id = if doc.key_id.trim().is_empty() {
            key_id_from_pubkey(&pk)
        } else {
            doc.key_id
        };
        return Ok((vk, key_id));
    }

    let pk_vec = hex::decode(trimmed)?;
    let pk: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| CliError::InvalidArg("public key must be 32 bytes (64 hex chars)".into()))?;
    let vk = VerifyingKey::from_bytes(&pk)?;
    Ok((vk, key_id_from_pubkey(&pk)))
}

pub fn load_certificate(path: &Path) -> Result<PublisherCertificate> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let cert: PublisherCertificate = serde_json::from_str(trimmed)?;
        return Ok(cert);
    }
    Err(CliError::InvalidArg(format!(
        "certificate '{}' must be a JSON publisher certificate",
        path.display()
    )))
}

/// Canonical domain-separated transcript signed for `POST /v1/publishers/register`
/// (aligned 1:1 with `services/dinopkg/hub/src/auth.rs`).
pub fn publisher_registration_transcript(
    publisher_id: &str,
    pubkey: &[u8; 32],
    challenge: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96 + publisher_id.len() + challenge.len());
    msg.extend_from_slice(b"DINOPKG-PUBLISHER-REG-V1\0");
    msg.extend_from_slice(&(publisher_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(publisher_id.as_bytes());
    msg.extend_from_slice(pubkey);
    msg.extend_from_slice(&(challenge.len() as u32).to_le_bytes());
    msg.extend_from_slice(challenge.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
