use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{Checkpoint, ConsistencyProof, InclusionProof, PackageSignatureEnvelope};
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::sqlite_ffi::SqliteRow;
use crate::verifier::GateDiagnostic;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherRecord {
    pub publisher_id: String,
    pub key_id: String,
    pub ed25519_pubkey: String,
    pub status: String,
    pub registered_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionRecord {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub status: String,
    pub current_gate: u8,
    pub diagnostics: Vec<GateDiagnostic>,
    pub package_blake3: Option<String>,
    pub error_message: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageRecord {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub manifest_blake3: String,
    pub archive_blake3: String,
    pub dpk_blake3: String,
    #[serde(default, skip_serializing)]
    pub dpk_path: String,
    pub size_bytes: u64,
    pub envelope: PackageSignatureEnvelope,
    pub log_index: u64,
    pub yanked: bool,
    pub created_at: u64,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeltaRecord {
    pub from_key: String,
    pub to_key: String,
    pub package_name: String,
    pub from_version: String,
    pub to_version: String,
    pub arch: String,
    pub base_blake3: String,
    pub target_blake3: String,
    pub delta_blake3: String,
    #[serde(default, skip_serializing)]
    pub delta_path: String,
    pub size_bytes: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointResponse {
    pub checkpoint: Checkpoint,
    pub tree_size: u64,
    pub root_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofResponse {
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub checkpoint: Checkpoint,
    pub inclusion_proof: InclusionProof,
    pub consistency_proof: ConsistencyProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X509CertRecord {
    pub serial_hex: String,
    pub publisher_id: String,
    pub subject_cn: String,
    pub tier: u8,
    pub policy_oid: String,
    pub spki_sha256: String,
    pub cert_pem: String,
    pub chain_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub revoke_reason: Option<String>,
    pub issued_by_fp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrlStateRecord {
    pub crl_number: u64,
    pub crl_pem: String,
    pub updated_at_ms: u64,
}


pub(super) fn row_to_publisher(row: &SqliteRow<'_>) -> Result<PublisherRecord> {
    Ok(PublisherRecord {
        publisher_id: row.get_string(0)?,
        key_id: row.get_string(1)?,
        ed25519_pubkey: row.get_string(2)?,
        status: row.get_string(3)?,
        registered_at: row.get_u64(4)?,
        updated_at: row.get_u64(5)?,
    })
}

pub(super) fn row_to_submission(row: &SqliteRow<'_>) -> Result<SubmissionRecord> {
    let diags_json = row.get_string(7)?;
    let diagnostics: Vec<GateDiagnostic> = serde_json::from_str(&diags_json)?;
    Ok(SubmissionRecord {
        submission_id: row.get_string(0)?,
        package_name: row.get_string(1)?,
        version: row.get_string(2)?,
        arch: row.get_string(3)?,
        publisher_id: row.get_string(4)?,
        status: row.get_string(5)?,
        current_gate: u8::try_from(row.get_i64(6)?).unwrap_or(0),
        diagnostics,
        package_blake3: row.get_opt_string(8)?,
        error_message: row.get_opt_string(9)?,
        created_at: row.get_u64(10)?,
        updated_at: row.get_u64(11)?,
    })
}

pub(super) fn row_to_package(row: &SqliteRow<'_>) -> Result<PackageRecord> {
    let name = row.get_string(0)?;
    let version = row.get_string(1)?;
    let arch = row.get_string(2)?;
    let envelope_json = row.get_string(9)?;
    let envelope: PackageSignatureEnvelope = serde_json::from_str(&envelope_json)?;
    let download_url = format!("/v1/packages/{name}/{version}/{arch}.dpk");
    Ok(PackageRecord {
        name,
        version,
        arch,
        publisher_id: row.get_string(3)?,
        manifest_blake3: row.get_string(4)?,
        archive_blake3: row.get_string(5)?,
        dpk_blake3: row.get_string(6)?,
        dpk_path: row.get_string(7)?,
        size_bytes: row.get_u64(8)?,
        envelope,
        log_index: row.get_u64(10)?,
        yanked: row.get_i64(11)? != 0,
        created_at: row.get_u64(12)?,
        download_url,
    })
}

pub(super) fn row_to_delta(row: &SqliteRow<'_>) -> Result<DeltaRecord> {
    Ok(DeltaRecord {
        from_key: row.get_string(0)?,
        to_key: row.get_string(1)?,
        package_name: row.get_string(2)?,
        from_version: row.get_string(3)?,
        to_version: row.get_string(4)?,
        arch: row.get_string(5)?,
        base_blake3: row.get_string(6)?,
        target_blake3: row.get_string(7)?,
        delta_blake3: row.get_string(8)?,
        delta_path: row.get_string(9)?,
        size_bytes: row.get_u64(10)?,
        created_at: row.get_u64(11)?,
    })
}

pub(super) fn row_to_x509_cert(row: &SqliteRow<'_>) -> Result<X509CertRecord> {
    Ok(X509CertRecord {
        serial_hex: row.get_string(0)?,
        publisher_id: row.get_string(1)?,
        subject_cn: row.get_string(2)?,
        tier: u8::try_from(row.get_i64(3)?).unwrap_or(3),
        policy_oid: row.get_string(4)?,
        spki_sha256: row.get_string(5)?,
        cert_pem: row.get_string(6)?,
        chain_pem: row.get_string(7)?,
        issued_at_ms: row.get_u64(8)?,
        expires_at_ms: row.get_u64(9)?,
        revoked_at_ms: row.get_opt_u64(10)?,
        revoke_reason: row.get_opt_string(11)?,
        issued_by_fp: row.get_opt_string(12)?,
    })
}

pub(super) fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = dest.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

