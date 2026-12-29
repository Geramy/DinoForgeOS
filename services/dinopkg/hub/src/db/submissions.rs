use dinopkg_core::key_id_from_pubkey;

use crate::error::{HubError, Result};
use crate::sqlite_ffi::SqlParam;
use crate::verifier::{GateDiagnostic, GateEvent};
use super::RegistryDb;
use super::models::{PublisherRecord, SubmissionRecord, now_ms, row_to_publisher, row_to_submission};

impl RegistryDb {
    pub fn register_publisher(
        &self,
        publisher_id: &str,
        pubkey: &[u8; 32],
    ) -> Result<(PublisherRecord, bool)> {
        let key_id = key_id_from_pubkey(pubkey);
        let pubkey_hex = hex::encode(pubkey);
        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);

        let guard = self.lock()?;
        guard.conn.with_transaction(|conn| {
            let existing = conn.query_one_opt(
                "SELECT publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at
                 FROM publishers WHERE publisher_id = ?1;",
                &[SqlParam::Text(publisher_id)],
                row_to_publisher,
            )?;

            if let Some(rec) = existing {
                if rec.ed25519_pubkey != pubkey_hex {
                    return Err(HubError::Conflict(format!(
                        "publisher '{publisher_id}' already registered with a different Ed25519 key"
                    )));
                }
                if rec.status != "active" {
                    return Err(HubError::Forbidden(format!(
                        "publisher '{publisher_id}' status is '{}'",
                        rec.status
                    )));
                }
                return Ok((rec, false));
            }

            let key_owner = conn.query_one_opt(
                "SELECT publisher_id FROM publishers WHERE key_id = ?1;",
                &[SqlParam::Text(&key_id)],
                |row| row.get_string(0),
            )?;
            if let Some(other) = key_owner {
                return Err(HubError::Conflict(format!(
                    "Ed25519 key '{key_id}' is already bound to publisher '{other}'"
                )));
            }

            conn.execute(
                "INSERT INTO publishers (publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?4);",
                &[
                    SqlParam::Text(publisher_id),
                    SqlParam::Text(&key_id),
                    SqlParam::Text(&pubkey_hex),
                    SqlParam::Int(now_i64),
                ],
            )?;

            Ok((
                PublisherRecord {
                    publisher_id: publisher_id.to_owned(),
                    key_id,
                    ed25519_pubkey: pubkey_hex,
                    status: "active".to_owned(),
                    registered_at: now,
                    updated_at: now,
                },
                true,
            ))
        })
    }

    pub fn get_publisher(&self, publisher_id: &str) -> Result<Option<PublisherRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at
             FROM publishers WHERE publisher_id = ?1;",
            &[SqlParam::Text(publisher_id)],
            row_to_publisher,
        )
    }

    pub fn list_publishers(&self) -> Result<Vec<PublisherRecord>> {
        let guard = self.lock()?;
        guard.conn.query_map(
            "SELECT publisher_id, key_id, ed25519_pubkey, status, registered_at, updated_at
             FROM publishers ORDER BY registered_at DESC;",
            &[],
            row_to_publisher,
        )
    }

    /// Checks and consumes an anti-replay nonce atomically, and inserts the queued submission row.
    pub fn record_submission_and_nonce(
        &self,
        submission_id: &str,
        package_name: &str,
        version: &str,
        arch: &str,
        publisher_id: &str,
        nonce: &str,
        seen_at: u64,
    ) -> Result<()> {
        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let seen_i64 = i64::try_from(seen_at).unwrap_or(now_i64);

        let guard = self.lock()?;
        guard.conn.with_transaction(|conn| {
            let dup = conn.query_one_opt(
                "SELECT 1 FROM submission_nonces WHERE publisher_id = ?1 AND nonce = ?2;",
                &[SqlParam::Text(publisher_id), SqlParam::Text(nonce)],
                |row| row.get_i64(0),
            )?;
            if dup.is_some() {
                return Err(HubError::Conflict(format!(
                    "replay detected: nonce '{nonce}' already used by '{publisher_id}'"
                )));
            }

            conn.execute(
                "INSERT INTO submission_nonces (publisher_id, nonce, seen_at) VALUES (?1, ?2, ?3);",
                &[
                    SqlParam::Text(publisher_id),
                    SqlParam::Text(nonce),
                    SqlParam::Int(seen_i64),
                ],
            )?;

            conn.execute(
                "INSERT INTO submissions (
                    submission_id, package_name, version, arch, publisher_id,
                    status, current_gate, diagnostics_json, events_json,
                    package_blake3, error_message, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'queued', 0, '[]', '[]', NULL, NULL, ?6, ?6);",
                &[
                    SqlParam::Text(submission_id),
                    SqlParam::Text(package_name),
                    SqlParam::Text(version),
                    SqlParam::Text(arch),
                    SqlParam::Text(publisher_id),
                    SqlParam::Int(now_i64),
                ],
            )?;
            Ok(())
        })
    }

    pub fn append_gate_event(&self, submission_id: &str, event: &GateEvent) -> Result<()> {
        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let gate_i64 = i64::from(event.gate());

        let guard = self.lock()?;
        guard.conn.with_transaction(|conn| {
            let row = conn.query_one_opt(
                "SELECT status, diagnostics_json, events_json FROM submissions WHERE submission_id = ?1;",
                &[SqlParam::Text(submission_id)],
                |r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)),
            )?;
            let Some((mut status, diags_json, events_json)) = row else {
                return Err(HubError::NotFound(format!(
                    "submission '{submission_id}' not found"
                )));
            };

            let mut events: Vec<GateEvent> = serde_json::from_str(&events_json)?;
            events.push(event.clone());
            let new_events_json = serde_json::to_string(&events)?;

            let mut diags: Vec<GateDiagnostic> = serde_json::from_str(&diags_json)?;
            match event {
                GateEvent::Diagnostic { diagnostic, .. } => {
                    diags.push(diagnostic.clone());
                }
                GateEvent::Rejected { diagnostics, .. } => {
                    for d in diagnostics {
                        if !diags.contains(d) {
                            diags.push(d.clone());
                        }
                    }
                    status = "rejected".to_owned();
                }
                GateEvent::Started { .. } | GateEvent::Log { .. } | GateEvent::Passed { .. } => {
                    if status == "queued" {
                        status = "running".to_owned();
                    }
                }
            }
            let new_diags_json = serde_json::to_string(&diags)?;

            conn.execute(
                "UPDATE submissions
                 SET status = ?1, current_gate = ?2, diagnostics_json = ?3, events_json = ?4, updated_at = ?5
                 WHERE submission_id = ?6;",
                &[
                    SqlParam::Text(&status),
                    SqlParam::Int(gate_i64),
                    SqlParam::Text(&new_diags_json),
                    SqlParam::Text(&new_events_json),
                    SqlParam::Int(now_i64),
                    SqlParam::Text(submission_id),
                ],
            )
        })
    }

    pub fn finalize_submission_rejected(
        &self,
        submission_id: &str,
        final_gate: u8,
        diagnostics: &[GateDiagnostic],
        reason: Option<&str>,
    ) -> Result<()> {
        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let diags_json = serde_json::to_string(diagnostics)?;
        let err_param = match reason {
            Some(r) => SqlParam::Text(r),
            None => SqlParam::Null,
        };

        let guard = self.lock()?;
        guard.conn.execute(
            "UPDATE submissions
             SET status = 'rejected', current_gate = ?1, diagnostics_json = ?2, error_message = ?3, updated_at = ?4
             WHERE submission_id = ?5;",
            &[
                SqlParam::Int(i64::from(final_gate)),
                SqlParam::Text(&diags_json),
                err_param,
                SqlParam::Int(now_i64),
                SqlParam::Text(submission_id),
            ],
        )
    }

    pub fn finalize_submission_failed(&self, submission_id: &str, reason: &str) -> Result<()> {
        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let guard = self.lock()?;
        guard.conn.execute(
            "UPDATE submissions
             SET status = 'failed', error_message = ?1, updated_at = ?2
             WHERE submission_id = ?3;",
            &[
                SqlParam::Text(reason),
                SqlParam::Int(now_i64),
                SqlParam::Text(submission_id),
            ],
        )
    }

    pub fn get_submission(&self, submission_id: &str) -> Result<Option<SubmissionRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT submission_id, package_name, version, arch, publisher_id, status,
                    current_gate, diagnostics_json, package_blake3, error_message,
                    created_at, updated_at
             FROM submissions WHERE submission_id = ?1;",
            &[SqlParam::Text(submission_id)],
            row_to_submission,
        )
    }

    pub fn get_submission_events(&self, submission_id: &str) -> Result<Option<Vec<GateEvent>>> {
        let guard = self.lock()?;
        let opt = guard.conn.query_one_opt(
            "SELECT events_json FROM submissions WHERE submission_id = ?1;",
            &[SqlParam::Text(submission_id)],
            |row| row.get_string(0),
        )?;
        match opt {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn list_recent_submissions(&self, limit: usize) -> Result<Vec<SubmissionRecord>> {
        let guard = self.lock()?;
        let lim = i64::try_from(limit.min(500)).unwrap_or(50);
        guard.conn.query_map(
            "SELECT submission_id, package_name, version, arch, publisher_id, status,
                    current_gate, diagnostics_json, package_blake3, error_message,
                    created_at, updated_at
             FROM submissions ORDER BY created_at DESC LIMIT ?1;",
            &[SqlParam::Int(lim)],
            row_to_submission,
        )
    }

}
