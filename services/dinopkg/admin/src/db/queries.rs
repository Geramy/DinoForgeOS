//! Snapshot, package, publisher, submission, Merkle, and dashboard stats queries for `HubDb`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::HubDb;
use crate::error::Result;
use crate::model::{
    AdminAuditEntry, CrlStateRecord, GateDiagnostic, GateEvent, HubSnapshot,
    MerkleCheckpointRecord, MerkleLogEntry, PackageRecord, PublisherRecord, SubmissionRecord,
    X509CertRecord, now_epoch_ms,
};
use crate::sysinfo::collect_system_metrics;

impl HubDb {
    pub fn load_snapshot(&self, db_path: &Path) -> Result<HubSnapshot> {
        let now_ms = now_epoch_ms();
        let download_counts = self.load_package_download_counts()?;
        let packages = self.load_packages(&download_counts)?;
        let publishers = self.load_publishers(&packages)?;
        let submissions = self.load_submissions()?;
        let merkle_entries = self.load_merkle_entries()?;
        let latest_checkpoint = self.load_latest_checkpoint()?;
        let audit_log = self.load_audit_log(500)?;
        let x509_certs = self.load_x509_certs()?;
        let crl_state = self.load_crl_state()?;
        let stats = self.compute_dashboard_stats(
            now_ms,
            &packages,
            &publishers,
            &submissions,
            &merkle_entries,
            latest_checkpoint.as_ref(),
        )?;
        let sys = collect_system_metrics(db_path);

        Ok(HubSnapshot {
            loaded_at_ms: now_ms,
            stats,
            packages,
            publishers,
            submissions,
            merkle_entries,
            latest_checkpoint,
            audit_log,
            x509_certs,
            crl_state,
            sys,
        })
    }

    pub(super) fn load_package_download_counts(
        &self,
    ) -> Result<BTreeMap<(String, String, String), u64>> {
        let mut counts = BTreeMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT package_name, version, arch, COUNT(*)
             FROM downloads
             GROUP BY package_name, version, arch",
        )?;
        while stmt.step()? {
            let key = (stmt.col_text(0), stmt.col_text(1), stmt.col_text(2));
            let count = stmt.col_i64(3).max(0) as u64;
            counts.insert(key, count);
        }
        Ok(counts)
    }

    pub(super) fn load_packages(
        &self,
        download_counts: &BTreeMap<(String, String, String), u64>,
    ) -> Result<Vec<PackageRecord>> {
        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                    dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at
             FROM packages
             ORDER BY created_at DESC, name ASC, version DESC",
        )?;
        while stmt.step()? {
            let name = stmt.col_text(0);
            let version = stmt.col_text(1);
            let arch = stmt.col_text(2);
            let dl = download_counts
                .get(&(name.clone(), version.clone(), arch.clone()))
                .copied()
                .unwrap_or(0);
            rows.push(PackageRecord {
                name,
                version,
                arch,
                publisher_id: stmt.col_text(3),
                manifest_blake3: stmt.col_text(4),
                archive_blake3: stmt.col_text(5),
                dpk_blake3: stmt.col_text(6),
                dpk_path: stmt.col_text(7),
                size_bytes: stmt.col_i64(8),
                envelope_json: stmt.col_text(9),
                log_index: stmt.col_i64(10),
                yanked: stmt.col_i64(11) != 0,
                created_at: stmt.col_i64(12),
                download_count: dl,
            });
        }
        Ok(rows)
    }

    fn load_publishers(&self, packages: &[PackageRecord]) -> Result<Vec<PublisherRecord>> {
        let mut app_names_by_pub: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut versions_by_pub: BTreeMap<&str, u64> = BTreeMap::new();
        let mut downloads_by_pub: BTreeMap<&str, u64> = BTreeMap::new();
        for pkg in packages {
            app_names_by_pub
                .entry(pkg.publisher_id.as_str())
                .or_default()
                .insert(pkg.name.as_str());
            *versions_by_pub
                .entry(pkg.publisher_id.as_str())
                .or_insert(0) += 1;
            *downloads_by_pub
                .entry(pkg.publisher_id.as_str())
                .or_insert(0) += pkg.download_count;
        }

        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at
             FROM publishers
             ORDER BY registered_at DESC, publisher_id ASC",
        )?;
        while stmt.step()? {
            let publisher_id = stmt.col_text(0);
            let app_count = app_names_by_pub
                .get(publisher_id.as_str())
                .map_or(0, |s| s.len() as u64);
            let version_count = versions_by_pub
                .get(publisher_id.as_str())
                .copied()
                .unwrap_or(0);
            let total_downloads = downloads_by_pub
                .get(publisher_id.as_str())
                .copied()
                .unwrap_or(0);
            rows.push(PublisherRecord {
                publisher_id,
                key_id: stmt.col_text(1),
                ed25519_pubkey: stmt.col_text(2),
                status: stmt.col_text(3),
                registered_at: stmt.col_i64(4),
                updated_at: stmt.col_i64(5),
                app_count,
                version_count,
                total_downloads,
            });
        }
        Ok(rows)
    }

    fn load_submissions(&self) -> Result<Vec<SubmissionRecord>> {
        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT submission_id, package_name, version, arch, publisher_id, status,
                    current_gate, diagnostics_json, events_json, package_blake3,
                    error_message, created_at, updated_at
             FROM submissions
             ORDER BY updated_at DESC, created_at DESC
             LIMIT 500",
        )?;
        while stmt.step()? {
            let diag_raw = stmt.col_text(7);
            let events_raw = stmt.col_text(8);
            let diagnostics: Vec<GateDiagnostic> =
                serde_json::from_str(&diag_raw).unwrap_or_default();
            let events: Vec<GateEvent> = serde_json::from_str(&events_raw).unwrap_or_default();
            let gate = stmt.col_i64(6).clamp(0, 6) as u8;
            rows.push(SubmissionRecord {
                submission_id: stmt.col_text(0),
                package_name: stmt.col_text(1),
                version: stmt.col_text(2),
                arch: stmt.col_text(3),
                publisher_id: stmt.col_text(4),
                status: stmt.col_text(5),
                current_gate: gate,
                diagnostics,
                events,
                package_blake3: stmt.col_opt_text(9),
                error_message: stmt.col_opt_text(10),
                created_at: stmt.col_i64(11),
                updated_at: stmt.col_i64(12),
            });
        }
        Ok(rows)
    }

    pub(super) fn load_merkle_entries(&self) -> Result<Vec<MerkleLogEntry>> {
        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT log_index, leaf_hash, package_name, version, arch, publisher_id, created_at
             FROM merkle_log
             ORDER BY log_index ASC",
        )?;
        while stmt.step()? {
            rows.push(MerkleLogEntry {
                log_index: stmt.col_i64(0),
                leaf_hash: stmt.col_text(1),
                package_name: stmt.col_text(2),
                version: stmt.col_text(3),
                arch: stmt.col_text(4),
                publisher_id: stmt.col_text(5),
                created_at: stmt.col_i64(6),
            });
        }
        Ok(rows)
    }

    pub(super) fn load_latest_checkpoint(&self) -> Result<Option<MerkleCheckpointRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT tree_size, root_hash, checkpoint_json, created_at
             FROM merkle_checkpoints
             ORDER BY tree_size DESC
             LIMIT 1",
        )?;
        if stmt.step()? {
            Ok(Some(MerkleCheckpointRecord {
                tree_size: stmt.col_i64(0),
                root_hash: stmt.col_text(1),
                checkpoint_json: stmt.col_text(2),
                created_at: stmt.col_i64(3),
            }))
        } else {
            Ok(None)
        }
    }

    fn load_audit_log(&self, limit: i64) -> Result<Vec<AdminAuditEntry>> {
        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, action, target_type, target_id, details_json, created_at
             FROM admin_audit_log
             ORDER BY created_at DESC, id DESC
             LIMIT ?1",
        )?;
        stmt.bind_i64(1, limit)?;
        while stmt.step()? {
            rows.push(AdminAuditEntry {
                id: stmt.col_i64(0),
                actor: stmt.col_text(1),
                action: stmt.col_text(2),
                target_type: stmt.col_text(3),
                target_id: stmt.col_text(4),
                details_json: stmt.col_text(5),
                created_at: stmt.col_i64(6),
            });
        }
        Ok(rows)
    }

    fn load_x509_certs(&self) -> Result<Vec<X509CertRecord>> {
        let mut rows = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT serial_hex, publisher_id, subject_cn, tier, policy_oid, spki_sha256,
                    cert_pem, chain_pem, issued_at_ms, expires_at_ms, revoked_at_ms,
                    revoke_reason, issued_by_fp
             FROM x509_certs
             ORDER BY issued_at_ms DESC, serial_hex ASC",
        )?;
        while stmt.step()? {
            let revoked_at_ms = {
                let raw = stmt.col_opt_text(10);
                raw.and_then(|s| s.parse::<i64>().ok())
            };
            rows.push(X509CertRecord {
                serial_hex: stmt.col_text(0),
                publisher_id: stmt.col_text(1),
                subject_cn: stmt.col_text(2),
                tier: stmt.col_i64(3),
                policy_oid: stmt.col_text(4),
                spki_sha256: stmt.col_text(5),
                cert_pem: stmt.col_text(6),
                chain_pem: stmt.col_text(7),
                issued_at_ms: stmt.col_i64(8),
                expires_at_ms: stmt.col_i64(9),
                revoked_at_ms,
                revoke_reason: stmt.col_opt_text(11),
                issued_by_fp: stmt.col_opt_text(12),
            });
        }
        Ok(rows)
    }

    pub(super) fn load_crl_state(&self) -> Result<Option<CrlStateRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, crl_number, crl_pem, updated_at_ms
             FROM crl_state
             WHERE id = 1",
        )?;
        if stmt.step()? {
            Ok(Some(CrlStateRecord {
                id: stmt.col_i64(0),
                crl_number: stmt.col_i64(1),
                crl_pem: stmt.col_text(2),
                updated_at_ms: stmt.col_i64(3),
            }))
        } else {
            Ok(None)
        }
    }
}
