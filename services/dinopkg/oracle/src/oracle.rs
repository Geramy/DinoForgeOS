use std::env;
use std::path::PathBuf;

use crate::db::{commit_release_signature, open_wal_db};
use crate::error::Result;
use crate::protocol::{SignResponse, parse_and_validate_json};
use crate::signer::{load_tier_signer, sign_sha384_digests};

pub const DEFAULT_DB_PATH: &str = "/var/lib/dinopkg-hub/dinopkg-hub.db";
pub const DEFAULT_PKI_DIR: &str = "/etc/dinopkg-oracle/pki";

#[derive(Debug, Clone)]
pub struct OracleConfig {
    pub db_path: PathBuf,
    pub pki_dir: PathBuf,
    pub ssh_fp: String,
}

impl OracleConfig {
    pub fn resolve_ssh_fp(cli_fp: Option<&str>) -> String {
        if let Some(fp) = cli_fp
            && !fp.trim().is_empty()
        {
            return fp.trim().to_owned();
        }
        if let Ok(fp) = env::var("DINOCI_KEY_FP")
            && !fp.trim().is_empty()
        {
            return fp.trim().to_owned();
        }
        if let Ok(auth_info) = env::var("SSH_AUTH_INFO_0")
            && !auth_info.trim().is_empty()
        {
            for tok in auth_info.split_whitespace() {
                if tok.starts_with("SHA256:") || tok.starts_with("MD5:") {
                    return tok.to_owned();
                }
            }
            return auth_info.trim().to_owned();
        }
        "unknown-ssh-fp".to_owned()
    }
}

/// Validates JSON on stdin, signs Tier-0/1/2 pre-hashed SHA-384 digests, and atomically commits
/// `merkle_log` + `admin_audit_log` entries to SQLite WAL.
pub fn handle_sign_request(stdin_bytes: &[u8], cfg: &OracleConfig) -> Result<SignResponse> {
    // Strictly validate repo, tier (0/1/2 only), safe basenames, and 48-byte SHA-384 digests
    // BEFORE touching PKI keys or SQLite DB.
    let req = parse_and_validate_json(stdin_bytes)?;

    let tier_signer = load_tier_signer(&cfg.pki_dir, req.tier)?;
    let signatures = sign_sha384_digests(&tier_signer, &req.digests)?;

    let commit = commit_release_signature(
        &cfg.db_path,
        &req,
        tier_signer.spec.policy_oid,
        &cfg.ssh_fp,
        &signatures,
    )?;

    Ok(SignResponse {
        repo: req.repo,
        tag: req.tag,
        run_id: req.run_id,
        tier: req.tier,
        policy_oid: tier_signer.spec.policy_oid.to_owned(),
        signatures,
        cert_chain_pem: tier_signer.cert_chain_pem,
        merkle_log_index: commit.log_index,
        leaf_hash: commit.leaf_hash_hex,
    })
}

/// Non-mutating health check verifying Tier-0/1/2 PKI certs/keys and SQLite WAL access.
pub fn smoke_check(cfg: &OracleConfig) -> Result<Vec<u8>> {
    for tier in 0..=2u8 {
        let _ = load_tier_signer(&cfg.pki_dir, tier)?;
    }
    let _conn = open_wal_db(&cfg.db_path)?;
    Ok(br#"{"status":"ok","tiers":[0,1,2]}"#.to_vec())
}
