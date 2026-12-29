//! Package inspection, yanking/revoking, publisher status updates, and audit logging.

use std::collections::BTreeSet;
use std::path::Path;

use dinopkg_core::{DpkArchive, PackageSignatureEnvelope, parse_verifying_key};

use super::HubDb;
use super::pki_ops::decode_hash32;
use crate::error::{AdminError, Result};
use crate::model::{
    GateDiagnostic, GateEvent, PackageInspector, PackageRecord, now_epoch_ms,
};

impl HubDb {
    pub fn inspect_package(&self, pkg: &PackageRecord) -> Result<PackageInspector> {
        let dl_counts = self.load_package_download_counts()?;
        let all_packages = self.load_packages(&dl_counts)?;
        let version_history: Vec<PackageRecord> = all_packages
            .into_iter()
            .filter(|p| p.name == pkg.name && p.arch == pkg.arch)
            .collect();

        let mut delta_stmt = self.conn.prepare(
            "SELECT COUNT(*) FROM deltas
             WHERE package_name = ?1 AND arch = ?2 AND (to_version = ?3 OR from_version = ?3)",
        )?;
        delta_stmt.bind_text(1, &pkg.name)?;
        delta_stmt.bind_text(2, &pkg.arch)?;
        delta_stmt.bind_text(3, &pkg.version)?;
        let delta_count = if delta_stmt.step()? {
            delta_stmt.col_i64(0).max(0) as u64
        } else {
            0
        };

        let envelope: Option<PackageSignatureEnvelope> =
            serde_json::from_str(&pkg.envelope_json).ok();
        let publisher_key_id = envelope
            .as_ref()
            .map(|e| e.publisher.publisher_key_id.clone());
        let registry_key_id = envelope
            .as_ref()
            .and_then(|e| e.registry.as_ref().map(|r| r.registry_key_id.clone()));

        let mut caps = BTreeSet::new();
        let mut loom_targets = BTreeSet::new();

        // 1) Try reading verified Package.toml directly from stored .dpk archive on disk if present.
        if !pkg.dpk_path.is_empty()
            && Path::new(&pkg.dpk_path).is_file()
            && let Ok(bytes) = std::fs::read(&pkg.dpk_path)
            && let Ok(archive) = DpkArchive::from_dpk_bytes(&bytes)
        {
            let m = &archive.manifest;
            if m.permissions.net.allow
                || !m.permissions.net.outbound_ports.is_empty()
                || !m.permissions.net.listen_ports.is_empty()
                || !m.permissions.net.allow_hosts.is_empty()
            {
                caps.insert("CAP_NET".to_owned());
            }
            if !m.permissions.fs.read_paths.is_empty() || !m.permissions.fs.write_paths.is_empty()
            {
                caps.insert("CAP_FS".to_owned());
            }
            for dev in &m.permissions.device.allow_devices {
                caps.insert(format!("DEV:{dev}"));
            }
            for svc in &m.permissions.ipc.requested_services {
                caps.insert(format!("IPC_REQ:{svc}"));
            }
            for svc in &m.permissions.ipc.exposed_services {
                caps.insert(format!("IPC_EXP:{svc}"));
            }
            for shader in &m.loom_shaders {
                caps.insert("CAP_GPU".to_owned());
                loom_targets.insert(format!(
                    "{} ({:?} @ {}:{})",
                    shader.name, shader.stage, shader.source, shader.entry
                ));
            }
        }

        // 2) Augment from submission gate diagnostics/events (elf_audit & loomc).
        let mut sub_stmt = self.conn.prepare(
            "SELECT diagnostics_json, events_json
             FROM submissions
             WHERE package_name = ?1 AND version = ?2 AND arch = ?3
             ORDER BY updated_at DESC LIMIT 1",
        )?;
        sub_stmt.bind_text(1, &pkg.name)?;
        sub_stmt.bind_text(2, &pkg.version)?;
        sub_stmt.bind_text(3, &pkg.arch)?;
        if sub_stmt.step()? {
            let diags: Vec<GateDiagnostic> =
                serde_json::from_str(&sub_stmt.col_text(0)).unwrap_or_default();
            let events: Vec<GateEvent> =
                serde_json::from_str(&sub_stmt.col_text(1)).unwrap_or_default();
            extract_caps_and_loom_from_gate_data(&diags, &events, &mut caps, &mut loom_targets);
        }

        if caps.is_empty() {
            caps.insert("CAP_NONE (sandboxed minimal)".to_owned());
        }
        if loom_targets.is_empty() {
            loom_targets.insert("none declared".to_owned());
        }

        Ok(PackageInspector {
            package: pkg.clone(),
            version_history,
            capabilities: caps.into_iter().collect(),
            loom_targets: loom_targets.into_iter().collect(),
            delta_count,
            publisher_key_id,
            registry_key_id,
        })
    }

    pub fn set_package_yanked(
        &self,
        name: &str,
        version: &str,
        arch: &str,
        yanked: bool,
        reason_action: &str,
        audit_fp: &str,
    ) -> Result<()> {
        let tx = self.conn.begin_immediate()?;
        let mut stmt = self.conn.prepare(
            "UPDATE packages SET yanked = ?1 WHERE name = ?2 AND version = ?3 AND arch = ?4",
        )?;
        stmt.bind_i64(1, if yanked { 1 } else { 0 })?;
        stmt.bind_text(2, name)?;
        stmt.bind_text(3, version)?;
        stmt.bind_text(4, arch)?;
        stmt.exec()?;
        if self.conn.changes() == 0 {
            return Err(AdminError::NotFound(format!(
                "package {name}@{version}:{arch} not found"
            )));
        }

        let target_id = format!("{name}@{version}:{arch}");
        let details = serde_json::json!({
            "name": name,
            "version": version,
            "arch": arch,
            "yanked": yanked,
        })
        .to_string();
        self.insert_audit_log(audit_fp, reason_action, "package", &target_id, &details)?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_publisher_status(
        &self,
        publisher_id: &str,
        new_status: &str,
        audit_fp: &str,
    ) -> Result<()> {
        let action = match new_status {
            "active" => "verify_publisher",
            "suspended" => "suspend_publisher",
            "revoked" => "revoke_publisher",
            other => {
                return Err(AdminError::InvalidInput(format!(
                    "invalid publisher status '{other}'"
                )));
            }
        };

        let tx = self.conn.begin_immediate()?;
        let mut check = self.conn.prepare(
            "SELECT ed25519_pubkey, status FROM publishers WHERE publisher_id = ?1",
        )?;
        check.bind_text(1, publisher_id)?;
        if !check.step()? {
            return Err(AdminError::NotFound(format!(
                "publisher '{publisher_id}' not found"
            )));
        }
        let pubkey_hex = check.col_text(0);
        let prev_status = check.col_text(1);
        drop(check);

        if new_status == "active" {
            let pk = decode_hash32(&pubkey_hex).map_err(|e| {
                AdminError::InvalidInput(format!(
                    "cannot verify publisher '{publisher_id}': invalid Ed25519 pubkey hex ({e})"
                ))
            })?;
            parse_verifying_key(&pk)?;
        }

        let now_ms = now_epoch_ms();
        let mut upd = self.conn.prepare(
            "UPDATE publishers SET status = ?1, updated_at = ?2 WHERE publisher_id = ?3",
        )?;
        upd.bind_text(1, new_status)?;
        upd.bind_i64(2, now_ms)?;
        upd.bind_text(3, publisher_id)?;
        upd.exec()?;

        let details = serde_json::json!({
            "publisher_id": publisher_id,
            "previous_status": prev_status,
            "new_status": new_status,
        })
        .to_string();
        self.insert_audit_log(audit_fp, action, "publisher", publisher_id, &details)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn insert_audit_log(
        &self,
        actor: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        details_json: &str,
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "INSERT INTO admin_audit_log
                (actor, action, target_type, target_id, details_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        stmt.bind_text(1, actor)?;
        stmt.bind_text(2, action)?;
        stmt.bind_text(3, target_type)?;
        stmt.bind_text(4, target_id)?;
        stmt.bind_text(5, details_json)?;
        stmt.bind_i64(6, now_epoch_ms())?;
        stmt.exec()?;
        Ok(())
    }
}

fn extract_caps_and_loom_from_gate_data(
    diags: &[GateDiagnostic],
    events: &[GateEvent],
    caps: &mut BTreeSet<String>,
    loom_targets: &mut BTreeSet<String>,
) {
    let scan_text = |text: &str, caps: &mut BTreeSet<String>, loom: &mut BTreeSet<String>| {
        for cap in [
            "CAP_FS",
            "CAP_NET",
            "CAP_GPU",
            "CAP_IPC",
            "CAP_CAMERA",
            "CAP_MIC",
            "CAP_NFC",
            "CAP_DISPLAY",
            "CAP_INPUT",
            "CAP_SECURITY",
            "CAP_PROC",
            "CAP_DMA",
        ] {
            if text.contains(cap) {
                caps.insert(cap.to_owned());
            }
        }
        for isa in [
            "spirv",
            "agx",
            "rdna3",
            "rdna35",
            "rdna4",
            "adreno",
            "maxwell",
            "xe",
            "metal",
        ] {
            if text.to_ascii_lowercase().contains(isa) {
                loom.insert(isa.to_owned());
            }
        }
    };

    for d in diags {
        if d.gate == 4 || d.code.contains("ELF") || d.file.ends_with(".elf") {
            scan_text(&d.message, caps, loom_targets);
        }
        if d.gate == 2 || d.file.ends_with(".loom") || d.code.contains("LOOM") {
            if d.file.ends_with(".loom") {
                loom_targets.insert(d.file.clone());
            }
            scan_text(&d.message, caps, loom_targets);
        }
    }
    for ev in events {
        match ev {
            GateEvent::Log { gate, message, .. } => {
                if *gate == 2 || *gate == 4 {
                    scan_text(message, caps, loom_targets);
                }
            }
            GateEvent::Passed { gate, summary, .. } => {
                if *gate == 2 || *gate == 4 {
                    scan_text(summary, caps, loom_targets);
                }
            }
            GateEvent::Diagnostic { diagnostic, .. } => {
                scan_text(&diagnostic.message, caps, loom_targets);
            }
            _ => {}
        }
    }
}
