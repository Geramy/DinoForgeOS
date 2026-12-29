use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::hash_leaf;
use serde::Serialize;

use crate::error::Result;
use crate::protocol::{AssetSignature, ValidatedRequest};
use crate::sqlite_ffi::{SqlParam, SqliteConnection};

/// Schema subset matching `services/dinopkg/hub/src/db.rs` and `services/dinopkg/admin/src/db.rs` 1:1.
const ORACLE_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS merkle_log (
    log_index    INTEGER PRIMARY KEY,
    leaf_hash    TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version      TEXT NOT NULL,
    arch         TEXT NOT NULL,
    publisher_id TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    target_type  TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);
";

#[derive(Serialize)]
struct CanonicalReleaseManifest<'a> {
    arch: &'a str,
    digests: &'a [AssetSignature],
    package_name: &'a str,
    policy_oid: &'a str,
    repo: &'a str,
    run_id: &'a str,
    tag: &'a str,
    tier: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparencyCommit {
    pub log_index: u64,
    pub leaf_hash_hex: String,
    pub release_blake3_hex: String,
}

/// Computes the deterministic canonical release manifest JSON, BLAKE3 digest, and RFC 6962 leaf hash.
pub fn compute_release_leaf(
    req: &ValidatedRequest,
    policy_oid: &str,
    signatures: &[AssetSignature],
) -> Result<(String, String)> {
    let package_name = format!("ci-release:{}", req.repo);
    let arch = format!("tier{}", req.tier);
    let canonical = CanonicalReleaseManifest {
        arch: &arch,
        digests: signatures,
        package_name: &package_name,
        policy_oid,
        repo: &req.repo,
        run_id: &req.run_id,
        tag: &req.tag,
        tier: req.tier,
    };
    let canonical_json = serde_json::to_vec(&canonical)?;
    let release_blake3_hex = hex::encode(blake3::hash(&canonical_json).as_bytes());
    let leaf_hash_hex = hex::encode(hash_leaf(&canonical_json));
    Ok((release_blake3_hex, leaf_hash_hex))
}

/// Opens the SQLite WAL database, ensures hub-compatible tables exist, and verifies connectivity.
pub fn open_wal_db(db_path: &Path) -> Result<SqliteConnection> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let conn = SqliteConnection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;",
    )?;
    conn.execute_batch(ORACLE_SCHEMA_SQL)?;
    Ok(conn)
}

/// Atomically appends a CI release leaf into `merkle_log` and records `ci_oracle_sign` in
/// `admin_audit_log` inside a `BEGIN IMMEDIATE` WAL transaction.
pub fn commit_release_signature(
    db_path: &Path,
    req: &ValidatedRequest,
    policy_oid: &str,
    operator_fp: &str,
    signatures: &[AssetSignature],
) -> Result<TransparencyCommit> {
    let conn = open_wal_db(db_path)?;
    let (release_blake3_hex, leaf_hash_hex) = compute_release_leaf(req, policy_oid, signatures)?;
    let package_name = format!("ci-release:{}", req.repo);
    let arch = format!("tier{}", req.tier);
    let publisher_id = format!("ci-oracle:{release_blake3_hex}");
    let target_id = format!("{}@{}", req.repo, req.tag);
    let now_i64 = i64::try_from(now_ms()).unwrap_or(i64::MAX);

    let log_index = conn.with_transaction(|tx| {
        let next_idx = tx
            .query_one_i64("SELECT COALESCE(MAX(log_index) + 1, 0) FROM merkle_log;", &[])?
            .unwrap_or(0);

        tx.execute(
            "INSERT INTO merkle_log (log_index, leaf_hash, package_name, version, arch, publisher_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            &[
                SqlParam::Int(next_idx),
                SqlParam::Text(&leaf_hash_hex),
                SqlParam::Text(&package_name),
                SqlParam::Text(&req.tag),
                SqlParam::Text(&arch),
                SqlParam::Text(&publisher_id),
                SqlParam::Int(now_i64),
            ],
        )?;

        let details_json = serde_json::json!({
            "repo": req.repo,
            "tag": req.tag,
            "run_id": req.run_id,
            "tier": req.tier,
            "policy_oid": policy_oid,
            "dpk_blake3": release_blake3_hex,
            "leaf_hash": leaf_hash_hex,
            "log_index": next_idx,
            "operator_fp": operator_fp,
            "files": signatures.iter().map(|s| &s.file).collect::<Vec<_>>(),
        })
        .to_string();

        tx.execute(
            "INSERT INTO admin_audit_log (actor, action, target_type, target_id, details_json, created_at)
             VALUES (?1, 'ci_oracle_sign', 'release', ?2, ?3, ?4);",
            &[
                SqlParam::Text(operator_fp),
                SqlParam::Text(&target_id),
                SqlParam::Text(&details_json),
                SqlParam::Int(now_i64),
            ],
        )?;

        Ok(u64::try_from(next_idx).unwrap_or(0))
    })?;

    Ok(TransparencyCommit {
        log_index,
        leaf_hash_hex,
        release_blake3_hex,
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
