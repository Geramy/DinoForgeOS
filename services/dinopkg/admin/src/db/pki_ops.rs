//! Tier-3 X.509 issuance, CRL regeneration, and Merkle chain verification for `HubDb`.

use std::path::Path;

use dinopkg_core::x509_pki::{OID_DINOFORGE_TIER_3, PkiTier};
use dinopkg_core::{Checkpoint, MerkleTree};

use super::HubDb;
use crate::error::{AdminError, Result};
use crate::model::{
    CrlStateRecord, MerkleVerificationReport, X509CertRecord, now_epoch_ms,
};
use crate::pki::{
    generate_tier3_crl, issue_tier3_publisher_cert, load_tier3_ca, validate_admin_issuance_tier,
};

impl HubDb {
    /// Issues a Tier-3 (`1.3.6.1.4.1.61337.1.3`) ECDSA P-384 code-signing certificate for `publisher_id`,
    /// strictly enforcing that `dinopkg-admin` NEVER issues Tier 0/1/2/4 certs.
    pub fn issue_tier3_x509_cert(
        &self,
        pki_dir: &Path,
        publisher_id: &str,
        audit_fp: &str,
    ) -> Result<X509CertRecord> {
        self.issue_x509_cert_for_tier(pki_dir, publisher_id, PkiTier::Tier3App, audit_fp)
    }

    pub fn issue_x509_cert_for_tier(
        &self,
        pki_dir: &Path,
        publisher_id: &str,
        tier: PkiTier,
        audit_fp: &str,
    ) -> Result<X509CertRecord> {
        validate_admin_issuance_tier(tier)?;

        let (ca_cert, ca_pem, ca_key) = load_tier3_ca(pki_dir)?;
        let now_ms = now_epoch_ms();
        let now_unix = u64::try_from(now_ms / 1000).unwrap_or(0);
        let issued =
            issue_tier3_publisher_cert(&ca_cert, &ca_pem, &ca_key, publisher_id, now_unix, 365)?;

        let tx = self.conn.begin_immediate()?;
        let mut check = self
            .conn
            .prepare("SELECT status FROM publishers WHERE publisher_id = ?1")?;
        check.bind_text(1, publisher_id)?;
        if !check.step()? {
            return Err(AdminError::NotFound(format!(
                "publisher '{publisher_id}' not found"
            )));
        }
        let pub_status = check.col_text(0);
        drop(check);
        if pub_status == "revoked" {
            return Err(AdminError::InvalidInput(format!(
                "cannot issue certificate for revoked publisher '{publisher_id}'"
            )));
        }

        let mut ins = self.conn.prepare(
            "INSERT INTO x509_certs
                (serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                 cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms, revoke_reason, issued_by_fp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, ?11)",
        )?;
        ins.bind_text(1, &issued.serial_hex)?;
        ins.bind_text(2, publisher_id)?;
        ins.bind_text(3, &issued.subject_cn)?;
        ins.bind_i64(4, i64::from(issued.tier))?;
        ins.bind_text(5, &issued.policy_oid)?;
        ins.bind_text(6, &issued.spki_sha256)?;
        ins.bind_text(7, &issued.cert_pem)?;
        ins.bind_text(8, &issued.chain_pem)?;
        ins.bind_i64(9, issued.issued_at_ms)?;
        ins.bind_i64(10, issued.expires_at_ms)?;
        ins.bind_text(11, audit_fp)?;
        ins.exec()?;

        let details = serde_json::json!({
            "publisher_id": publisher_id,
            "serial_hex": issued.serial_hex,
            "tier": issued.tier,
            "policy_oid": issued.policy_oid,
            "spki_sha256": issued.spki_sha256,
            "expires_at_ms": issued.expires_at_ms,
        })
        .to_string();
        self.insert_audit_log(
            audit_fp,
            "issue_x509_cert",
            "x509_cert",
            &issued.serial_hex,
            &details,
        )?;
        tx.commit()?;

        Ok(X509CertRecord {
            serial_hex: issued.serial_hex,
            publisher_id: publisher_id.to_owned(),
            subject_cn: issued.subject_cn,
            tier: i64::from(issued.tier),
            policy_oid: issued.policy_oid,
            spki_sha256: issued.spki_sha256,
            cert_pem: issued.cert_pem,
            chain_pem: issued.chain_pem,
            issued_at_ms: issued.issued_at_ms,
            expires_at_ms: issued.expires_at_ms,
            revoked_at_ms: None,
            revoke_reason: None,
            issued_by_fp: Some(audit_fp.to_owned()),
        })
    }

    /// Revokes a Tier-3 X.509 certificate, regenerates the signed Tier-3 PEM CRL into `crl_state`,
    /// and records the revocation in `admin_audit_log` with the operator's SSH key fingerprint.
    pub fn revoke_x509_cert_and_update_crl(
        &self,
        pki_dir: &Path,
        serial_hex: &str,
        reason: &str,
        audit_fp: &str,
    ) -> Result<CrlStateRecord> {
        let (ca_cert, _ca_pem, ca_key) = load_tier3_ca(pki_dir)?;
        let now_ms = now_epoch_ms();
        let now_unix = u64::try_from(now_ms / 1000).unwrap_or(0);

        let tx = self.conn.begin_immediate()?;
        let mut check = self.conn.prepare(
            "SELECT publisher_id, tier, policy_oid, revoked_at_ms
             FROM x509_certs
             WHERE serial_hex = ?1",
        )?;
        check.bind_text(1, serial_hex)?;
        if !check.step()? {
            return Err(AdminError::NotFound(format!(
                "X.509 certificate '{serial_hex}' not found"
            )));
        }
        let publisher_id = check.col_text(0);
        let tier = check.col_i64(1);
        let policy_oid = check.col_text(2);
        let already_revoked = check.col_opt_text(3).is_some();
        drop(check);

        if tier != 3 || policy_oid != OID_DINOFORGE_TIER_3 {
            return Err(AdminError::InvalidInput(format!(
                "PKI policy violation: dinopkg-admin may ONLY revoke Tier-3 ({OID_DINOFORGE_TIER_3}) certs (got tier={tier}, oid={policy_oid})"
            )));
        }
        if already_revoked {
            return Err(AdminError::InvalidInput(format!(
                "X.509 certificate '{serial_hex}' is already revoked"
            )));
        }

        let mut upd = self.conn.prepare(
            "UPDATE x509_certs
             SET revoked_at_ms = ?1, revoke_reason = ?2
             WHERE serial_hex = ?3",
        )?;
        upd.bind_i64(1, now_ms)?;
        upd.bind_text(2, reason)?;
        upd.bind_text(3, serial_hex)?;
        upd.exec()?;

        // Gather all revoked Tier-3 serials for CRL regeneration.
        let mut rev_stmt = self.conn.prepare(
            "SELECT serial_hex, revoked_at_ms
             FROM x509_certs
             WHERE tier = 3 AND revoked_at_ms IS NOT NULL
             ORDER BY revoked_at_ms ASC, serial_hex ASC",
        )?;
        let mut revoked_entries = Vec::new();
        while rev_stmt.step()? {
            let s_hex = rev_stmt.col_text(0);
            let rev_ms = rev_stmt.col_i64(1);
            let rev_unix = u64::try_from(rev_ms / 1000).unwrap_or(now_unix);
            revoked_entries.push((s_hex, rev_unix));
        }
        drop(rev_stmt);

        let cur_crl_num = self
            .load_crl_state()?
            .map(|c| c.crl_number.max(0) as u64)
            .unwrap_or(0);
        let new_crl_num = cur_crl_num.saturating_add(1);
        let crl_pem =
            generate_tier3_crl(&ca_cert, &ca_key, new_crl_num, &revoked_entries, now_unix)?;

        let mut crl_upsert = self.conn.prepare(
            "INSERT INTO crl_state (id, crl_number, crl_pem, updated_at_ms)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                crl_number = excluded.crl_number,
                crl_pem = excluded.crl_pem,
                updated_at_ms = excluded.updated_at_ms",
        )?;
        crl_upsert.bind_i64(1, new_crl_num as i64)?;
        crl_upsert.bind_text(2, &crl_pem)?;
        crl_upsert.bind_i64(3, now_ms)?;
        crl_upsert.exec()?;

        let details = serde_json::json!({
            "publisher_id": publisher_id,
            "serial_hex": serial_hex,
            "reason": reason,
            "crl_number": new_crl_num,
            "revoked_count": revoked_entries.len(),
        })
        .to_string();
        self.insert_audit_log(
            audit_fp,
            "revoke_x509_cert",
            "x509_cert",
            serial_hex,
            &details,
        )?;
        tx.commit()?;

        Ok(CrlStateRecord {
            id: 1,
            crl_number: new_crl_num as i64,
            crl_pem,
            updated_at_ms: now_ms,
        })
    }

    pub fn verify_merkle_integrity(&self) -> Result<MerkleVerificationReport> {
        let entries = self.load_merkle_entries()?;
        let latest_cp = self.load_latest_checkpoint()?;
        let mut errors = Vec::new();
        let mut leaf_hashes = Vec::with_capacity(entries.len());
        let mut contiguous_indices = true;

        for (expected_idx, entry) in entries.iter().enumerate() {
            if entry.log_index != expected_idx as i64 {
                contiguous_indices = false;
                errors.push(format!(
                    "non-contiguous log_index: expected {expected_idx}, found {}",
                    entry.log_index
                ));
            }
            match decode_hash32(&entry.leaf_hash) {
                Ok(h) => leaf_hashes.push(h),
                Err(msg) => errors.push(format!(
                    "invalid leaf_hash hex at log_index {}: {msg}",
                    entry.log_index
                )),
            }
        }

        let tree = MerkleTree::from_leaf_hashes(leaf_hashes);
        let computed_root = tree.root();
        let computed_root_hex = hex::encode(computed_root);

        let mut checkpoint_sig_valid = None;
        let mut checkpoint_tree_size = None;
        let mut checkpoint_root_hex = None;

        if let Some(cp_row) = latest_cp {
            checkpoint_tree_size = Some(cp_row.tree_size);
            checkpoint_root_hex = Some(cp_row.root_hash.clone());
            match serde_json::from_str::<Checkpoint>(&cp_row.checkpoint_json) {
                Ok(cp) => {
                    let sig_ok = cp.verify(&cp.ed25519_pubkey).is_ok();
                    checkpoint_sig_valid = Some(sig_ok);
                    if !sig_ok {
                        errors.push("checkpoint Ed25519 signature verification failed".to_owned());
                    }
                    if cp.tree_size != cp_row.tree_size as u64 {
                        errors.push(format!(
                            "checkpoint JSON tree_size ({}) != column ({})",
                            cp.tree_size, cp_row.tree_size
                        ));
                    }
                    let cp_json_root = hex::encode(cp.root_hash);
                    if !cp_json_root.eq_ignore_ascii_case(&cp_row.root_hash) {
                        errors.push(format!(
                            "checkpoint JSON root ({cp_json_root}) != column ({})",
                            cp_row.root_hash
                        ));
                    }
                    match tree.root_at(cp.tree_size) {
                        Ok(hist_root) => {
                            if hist_root != cp.root_hash {
                                errors.push(format!(
                                    "checkpoint root mismatch at size {}: expected {}, computed {}",
                                    cp.tree_size,
                                    hex::encode(cp.root_hash),
                                    hex::encode(hist_root)
                                ));
                            }
                        }
                        Err(e) => errors.push(format!("checkpoint tree_size invalid: {e}")),
                    }
                }
                Err(e) => {
                    checkpoint_sig_valid = Some(false);
                    errors.push(format!("invalid checkpoint_json: {e}"));
                }
            }
        }

        let chain_intact = errors.is_empty();
        Ok(MerkleVerificationReport {
            verified_at_ms: now_epoch_ms(),
            entry_count: entries.len(),
            computed_root_hex,
            checkpoint_tree_size,
            checkpoint_root_hex,
            checkpoint_sig_valid,
            contiguous_indices,
            chain_intact,
            errors,
        })
    }
}

pub(super) fn decode_hash32(hex_str: &str) -> core::result::Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}
