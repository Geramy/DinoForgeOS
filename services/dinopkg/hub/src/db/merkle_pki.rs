use dinopkg_core::Checkpoint;

use crate::error::{HubError, Result};
use crate::sqlite_ffi::SqlParam;
use super::RegistryDb;
use super::models::{
    CheckpointResponse, CrlStateRecord, MerkleProofResponse, X509CertRecord, now_ms,
    row_to_x509_cert,
};

impl RegistryDb {
    pub fn current_checkpoint(&self) -> Result<CheckpointResponse> {
        let mut guard = self.lock()?;
        guard.sync_merkle_from_conn()?;
        let tree_size = guard.tree.len();
        let root_hash = hex::encode(guard.tree.root());
        let ckpt_json = guard
            .conn
            .query_one_opt(
                "SELECT checkpoint_json FROM merkle_checkpoints ORDER BY tree_size DESC LIMIT 1;",
                &[],
                |r| r.get_string(0),
            )?
            .ok_or_else(|| HubError::Internal("missing merkle checkpoint".to_owned()))?;
        let checkpoint: Checkpoint = serde_json::from_str(&ckpt_json)?;
        Ok(CheckpointResponse {
            checkpoint,
            tree_size,
            root_hash,
        })
    }

    pub fn merkle_proof_for_index(
        &self,
        leaf_index: u64,
        from_size_opt: Option<u64>,
    ) -> Result<MerkleProofResponse> {
        let mut guard = self.lock()?;
        guard.sync_merkle_from_conn()?;
        let tree_size = guard.tree.len();
        if tree_size == 0 || leaf_index >= tree_size {
            return Err(HubError::NotFound(format!(
                "merkle log index {leaf_index} out of bounds (tree_size={tree_size})"
            )));
        }

        let leaf_hash = hex::encode(guard.leaf_hashes[leaf_index as usize]);
        let inclusion_proof = guard.tree.inclusion_proof(leaf_index)?;
        let from_size = from_size_opt.unwrap_or(if tree_size > 1 { 1 } else { 0 });
        if from_size > tree_size {
            return Err(HubError::BadRequest(format!(
                "from_size {from_size} exceeds current tree_size {tree_size}"
            )));
        }
        let consistency_proof = guard.tree.consistency_proof(from_size, tree_size)?;

        let ckpt_json = guard
            .conn
            .query_one_opt(
                "SELECT checkpoint_json FROM merkle_checkpoints WHERE tree_size = ?1;",
                &[SqlParam::Int(i64::try_from(tree_size).unwrap_or(i64::MAX))],
                |r| r.get_string(0),
            )?
            .ok_or_else(|| HubError::Internal("missing checkpoint for current tree_size".to_owned()))?;
        let checkpoint: Checkpoint = serde_json::from_str(&ckpt_json)?;

        Ok(MerkleProofResponse {
            leaf_index,
            leaf_hash,
            checkpoint,
            inclusion_proof,
            consistency_proof,
        })
    }

    pub fn tree_len(&self) -> Result<u64> {
        let mut guard = self.lock()?;
        guard.sync_merkle_from_conn()?;
        Ok(guard.tree.len())
    }

    /// Synchronizes from SQLite WAL and returns all persisted `merkle_log` leaf hashes in order.
    pub fn merkle_leaf_hashes(&self) -> Result<Vec<[u8; 32]>> {
        let mut guard = self.lock()?;
        guard.sync_merkle_from_conn()?;
        Ok(guard.leaf_hashes.clone())
    }

    pub fn consume_nonce(&self, scope: &str, nonce: &str, seen_at: u64) -> Result<()> {
        let seen_i64 = i64::try_from(seen_at).unwrap_or(i64::MAX);
        let guard = self.lock()?;
        guard.conn.with_transaction(|conn| {
            let dup = conn.query_one_opt(
                "SELECT 1 FROM submission_nonces WHERE publisher_id = ?1 AND nonce = ?2;",
                &[SqlParam::Text(scope), SqlParam::Text(nonce)],
                |r| r.get_i64(0),
            )?;
            if dup.is_some() {
                return Err(HubError::Conflict(format!(
                    "replay detected: nonce '{nonce}' already used"
                )));
            }
            conn.execute(
                "INSERT INTO submission_nonces (publisher_id, nonce, seen_at) VALUES (?1, ?2, ?3);",
                &[
                    SqlParam::Text(scope),
                    SqlParam::Text(nonce),
                    SqlParam::Int(seen_i64),
                ],
            )
        })
    }

    pub fn insert_x509_cert(&self, rec: &X509CertRecord) -> Result<()> {
        let guard = self.lock()?;
        guard.conn.execute(
            "INSERT INTO x509_certs (
                serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms, revoke_reason, issued_by_fp
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);",
            &[
                SqlParam::Text(&rec.serial_hex),
                SqlParam::Text(&rec.publisher_id),
                SqlParam::Text(&rec.subject_cn),
                SqlParam::Int(i64::from(rec.tier)),
                SqlParam::Text(&rec.policy_oid),
                SqlParam::Text(&rec.spki_sha256),
                SqlParam::Text(&rec.cert_pem),
                SqlParam::Text(&rec.chain_pem),
                SqlParam::Int(i64::try_from(rec.issued_at_ms).unwrap_or(i64::MAX)),
                SqlParam::Int(i64::try_from(rec.expires_at_ms).unwrap_or(i64::MAX)),
                match rec.revoked_at_ms {
                    Some(v) => SqlParam::Int(i64::try_from(v).unwrap_or(i64::MAX)),
                    None => SqlParam::Null,
                },
                match rec.revoke_reason.as_deref() {
                    Some(s) => SqlParam::Text(s),
                    None => SqlParam::Null,
                },
                match rec.issued_by_fp.as_deref() {
                    Some(s) => SqlParam::Text(s),
                    None => SqlParam::Null,
                },
            ],
        )
    }

    pub fn get_x509_cert(&self, serial_hex: &str) -> Result<Option<X509CertRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                    cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms,
                    revoke_reason, issued_by_fp
             FROM x509_certs WHERE serial_hex = ?1;",
            &[SqlParam::Text(serial_hex)],
            row_to_x509_cert,
        )
    }

    pub fn list_revoked_x509_certs(&self) -> Result<Vec<X509CertRecord>> {
        let guard = self.lock()?;
        guard.conn.query_map(
            "SELECT serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                    cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms,
                    revoke_reason, issued_by_fp
             FROM x509_certs WHERE revoked_at_ms IS NOT NULL ORDER BY revoked_at_ms ASC;",
            &[],
            row_to_x509_cert,
        )
    }

    pub fn revoke_x509_cert(
        &self,
        serial_hex: &str,
        expected_publisher_id: Option<&str>,
        reason: &str,
    ) -> Result<X509CertRecord> {
        let revoked_at = now_ms();
        let revoked_i64 = i64::try_from(revoked_at).unwrap_or(i64::MAX);
        let guard = self.lock()?;
        guard.conn.with_transaction(|conn| {
            let mut rec = conn
                .query_one_opt(
                    "SELECT serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                            cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms,
                            revoke_reason, issued_by_fp
                     FROM x509_certs WHERE serial_hex = ?1;",
                    &[SqlParam::Text(serial_hex)],
                    row_to_x509_cert,
                )?
                .ok_or_else(|| {
                    HubError::NotFound(format!("certificate serial '{serial_hex}' not found"))
                })?;

            if let Some(pub_id) = expected_publisher_id
                && rec.publisher_id != pub_id
            {
                return Err(HubError::Forbidden(format!(
                    "certificate '{serial_hex}' does not belong to publisher '{pub_id}'"
                )));
            }
            if rec.revoked_at_ms.is_some() {
                return Err(HubError::Conflict(format!(
                    "certificate '{serial_hex}' is already revoked"
                )));
            }

            conn.execute(
                "UPDATE x509_certs SET revoked_at_ms = ?1, revoke_reason = ?2 WHERE serial_hex = ?3;",
                &[
                    SqlParam::Int(revoked_i64),
                    SqlParam::Text(reason),
                    SqlParam::Text(serial_hex),
                ],
            )?;
            rec.revoked_at_ms = Some(revoked_at);
            rec.revoke_reason = Some(reason.to_owned());
            Ok(rec)
        })
    }

    pub fn get_crl_state(&self) -> Result<Option<CrlStateRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT crl_number, crl_pem, updated_at_ms FROM crl_state WHERE id = 1;",
            &[],
            |row| {
                Ok(CrlStateRecord {
                    crl_number: row.get_u64(0)?,
                    crl_pem: row.get_string(1)?,
                    updated_at_ms: row.get_u64(2)?,
                })
            },
        )
    }

    pub fn upsert_crl_state(&self, crl_number: u64, crl_pem: &str) -> Result<CrlStateRecord> {
        let updated_at_ms = now_ms();
        let guard = self.lock()?;
        guard.conn.execute(
            "INSERT INTO crl_state (id, crl_number, crl_pem, updated_at_ms)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 crl_number = excluded.crl_number,
                 crl_pem = excluded.crl_pem,
                 updated_at_ms = excluded.updated_at_ms;",
            &[
                SqlParam::Int(i64::try_from(crl_number).unwrap_or(i64::MAX)),
                SqlParam::Text(crl_pem),
                SqlParam::Int(i64::try_from(updated_at_ms).unwrap_or(i64::MAX)),
            ],
        )?;
        Ok(CrlStateRecord {
            crl_number,
            crl_pem: crl_pem.to_owned(),
            updated_at_ms,
        })
    }

}
