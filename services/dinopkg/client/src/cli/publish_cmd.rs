use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::{
    DpkArchive, PackageSignatureEnvelope, SigningKey, generate_keypair, key_id_from_pubkey,
};
use serde::{Deserialize, Serialize};

use super::build_bundle::build_dpk_from_dir;
use super::req_val;
use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};
use crate::hub_client::{
    DEFAULT_HUB_URL, follow_submission, get_submission_status, register_publisher_with_hub,
    submit_dpk_to_hub,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrivateKeyDoc {
    format: String,
    key_id: String,
    publisher_id: String,
    ed25519_seed: String,
    ed25519_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicKeyDoc {
    format: String,
    key_id: String,
    publisher_id: String,
    ed25519_pubkey: String,
}

pub(super) fn run_keygen(root: &Path, args: &[String]) -> Result<i32> {
    let mut publisher_id = "org.dinoforge.local".to_owned();
    let mut out_dir = root.join("etc/dinopkg/keys");
    let mut register = false;
    let mut hub = DEFAULT_HUB_URL.to_owned();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--publisher" => {
                publisher_id = req_val(args, i, "--publisher")?.to_owned();
                i += 2;
            }
            "--out" => {
                out_dir = PathBuf::from(req_val(args, i, "--out")?);
                i += 2;
            }
            "--register" => {
                register = true;
                i += 1;
            }
            "--hub" => {
                hub = req_val(args, i, "--hub")?.to_owned();
                i += 2;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected arg '{other}' in dino keygen"
                )));
            }
        }
    }

    ensure_dir_tree(&out_dir)?;
    let (sk, vk) = generate_keypair()?;
    let pub_bytes = vk.to_bytes();
    let key_id = key_id_from_pubkey(&pub_bytes);

    let priv_doc = PrivateKeyDoc {
        format: "dinopkg-ed25519-private-v1".to_owned(),
        key_id: key_id.clone(),
        publisher_id: publisher_id.clone(),
        ed25519_seed: hex::encode(sk.to_bytes()),
        ed25519_pubkey: hex::encode(pub_bytes),
    };
    let pub_doc = PublicKeyDoc {
        format: "dinopkg-ed25519-public-v1".to_owned(),
        key_id: key_id.clone(),
        publisher_id: publisher_id.clone(),
        ed25519_pubkey: hex::encode(pub_bytes),
    };

    let priv_path = out_dir.join("publisher.key");
    let pub_path = out_dir.join("publisher.pub");
    fs::write(&priv_path, serde_json::to_vec_pretty(&priv_doc)?)
        .io_ctx(|| format!("write '{}'", priv_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))
            .io_ctx(|| format!("set_permissions '{}'", priv_path.display()))?;
    }
    fs::write(&pub_path, serde_json::to_vec_pretty(&pub_doc)?)
        .io_ctx(|| format!("write '{}'", pub_path.display()))?;

    if register {
        let cert = register_publisher_with_hub(&hub, &publisher_id, &sk)?;
        let cert_path = out_dir.join("publisher.cert");
        fs::write(&cert_path, serde_json::to_vec_pretty(&cert)?)
            .io_ctx(|| format!("write '{}'", cert_path.display()))?;
    }

    println!("generated key_id={key_id} at {}", priv_path.display());
    Ok(0)
}

pub(super) fn run_publish(root: &Path, args: &[String]) -> Result<i32> {
    if args.first().map(String::as_str) == Some("status") {
        let id = args.get(1).ok_or_else(|| {
            ClientError::InvalidArg("dino publish status requires <submission_id>".to_owned())
        })?;
        let mut hub = DEFAULT_HUB_URL.to_owned();
        if args.len() >= 4 && args[2] == "--hub" {
            hub = args[3].clone();
        }
        let status = get_submission_status(&hub, id)?;
        println!("{}", serde_json::to_string_pretty(&status)?);
        return Ok(0);
    }

    let mut target = PathBuf::from(".");
    let mut follow = false;
    let mut hub = DEFAULT_HUB_URL.to_owned();
    let etc_key = root.join("etc/dinopkg/keys/publisher.key");
    let mut key_path = if etc_key.is_file() {
        etc_key
    } else {
        let legacy = root.join("config/dinopkg/keys/publisher.key");
        if legacy.is_file() { legacy } else { etc_key }
    };

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--follow" => {
                follow = true;
                i += 1;
            }
            "--hub" => {
                hub = req_val(args, i, "--hub")?.to_owned();
                i += 2;
            }
            "--key" => {
                key_path = PathBuf::from(req_val(args, i, "--key")?);
                i += 2;
            }
            arg if !arg.starts_with('-') => {
                target = PathBuf::from(arg);
                i += 1;
            }
            other => {
                return Err(ClientError::InvalidArg(format!(
                    "unexpected arg '{other}' in dino publish"
                )));
            }
        }
    }

    let (archive, dpk_bytes) = if target.is_file() {
        let bytes = fs::read(&target).io_ctx(|| format!("read '{}'", target.display()))?;
        let arch = DpkArchive::from_dpk_bytes(&bytes)?;
        (arch, bytes)
    } else {
        build_dpk_from_dir(&target)?
    };

    let (sk, key_id) = load_signing_key(&key_path)?;
    let env = PackageSignatureEnvelope::sign_publisher(
        &archive.manifest,
        archive.archive_blake3,
        key_id,
        &sk,
    )?;
    let accepted = submit_dpk_to_hub(&hub, &archive.manifest, &dpk_bytes, env, &sk)?;
    println!(
        "submitted {} {} -> submission_id={} ({})",
        archive.manifest.name, archive.manifest.version, accepted.submission_id, accepted.status
    );

    if follow {
        let hint = accepted
            .stream_url
            .as_deref()
            .or(accepted.events_url.as_deref());
        let final_status = follow_submission(&hub, &accepted.submission_id, hint, |ev| {
            println!("{ev}");
        })?;
        if final_status.status != "accepted" {
            return Ok(1);
        }
    }
    Ok(0)
}

pub(super) fn load_signing_key(path: &Path) -> Result<(SigningKey, String)> {
    let raw = fs::read_to_string(path).io_ctx(|| format!("read signing key '{}'", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let doc: PrivateKeyDoc = serde_json::from_str(trimmed)?;
        let seed: [u8; 32] = hex::decode(doc.ed25519_seed.trim())
            .map_err(|e| ClientError::InvalidArg(format!("invalid hex seed: {e}")))?
            .try_into()
            .map_err(|_| ClientError::InvalidArg("seed must be 32 bytes".to_owned()))?;
        return Ok((SigningKey::from_bytes(&seed), doc.key_id));
    }
    let seed: [u8; 32] = hex::decode(trimmed)
        .map_err(|e| ClientError::InvalidArg(format!("invalid hex seed: {e}")))?
        .try_into()
        .map_err(|_| ClientError::InvalidArg("seed must be 32 bytes".to_owned()))?;
    let sk = SigningKey::from_bytes(&seed);
    let key_id = key_id_from_pubkey(&sk.verifying_key().to_bytes());
    Ok((sk, key_id))
}
