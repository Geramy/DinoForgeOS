use std::fs;
use std::path::PathBuf;

use dinopkg_core::{
    Checkpoint, DeltaPatch, DpkArchive, PackageSignatureEnvelope, PublisherSignature,
    RegistryCounterSignature, compute_log_leaf_hash, key_id_from_pubkey,
    registry_signing_transcript,
};
use semver::Version;

use crate::error::{HubError, Result};
use crate::sqlite_ffi::SqlParam;
use crate::verifier::GateDiagnostic;
use super::RegistryDb;
use super::models::{
    DeltaRecord, PackageRecord, now_ms, row_to_delta, row_to_package, write_atomic,
};

impl RegistryDb {
    pub fn get_latest_prior_package(
        &self,
        name: &str,
        arch: &str,
    ) -> Result<Option<(PackageRecord, Vec<u8>)>> {
        let records = {
            let guard = self.lock()?;
            guard.conn.query_map(
                "SELECT name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                        dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at
                 FROM packages WHERE name = ?1 AND arch = ?2 AND yanked = 0;",
                &[SqlParam::Text(name), SqlParam::Text(arch)],
                row_to_package,
            )?
        };

        let mut best: Option<(Version, PackageRecord)> = None;
        for rec in records {
            if let Ok(ver) = Version::parse(&rec.version) {
                match &best {
                    Some((cur, _)) if &ver <= cur => {}
                    _ => best = Some((ver, rec)),
                }
            }
        }
        let Some((_ver, rec)) = best else {
            return Ok(None);
        };
        let bytes = fs::read(&rec.dpk_path)?;
        Ok(Some((rec, bytes)))
    }

    /// Indexes a verified `.dpk` package, writes artifacts, appends to the Merkle log,
    /// signs a new checkpoint, counter-signs the envelope, optionally stores a zstd delta,
    /// and marks the submission `accepted`.
    pub fn publish_verified_package(
        &self,
        submission_id: &str,
        dpk_bytes: &[u8],
        envelope_opt: Option<PackageSignatureEnvelope>,
        publisher_pubkey: &[u8; 32],
        publisher_signature: &[u8; 64],
        precomputed_delta: Option<Vec<u8>>,
        diagnostics: &[GateDiagnostic],
    ) -> Result<PackageRecord> {
        let archive = DpkArchive::from_dpk_bytes(dpk_bytes)?;
        let dpk_blake3_arr = *blake3::hash(dpk_bytes).as_bytes();
        let dpk_blake3 = hex::encode(dpk_blake3_arr);
        let manifest_blake3 = hex::encode(archive.manifest_blake3);
        let archive_blake3 = hex::encode(archive.archive_blake3);
        let name = archive.manifest.name.clone();
        let version = archive.manifest.version.to_string();
        let arch = archive.manifest.arch.as_str().to_owned();
        let publisher_id = archive.manifest.publisher_id.clone();

        let dpk_file_path = self.packages_dir.join(format!("{dpk_blake3}.dpk"));
        write_atomic(&dpk_file_path, dpk_bytes)?;

        let prior = self.get_latest_prior_package(&name, &arch)?;
        let mut pending_delta: Option<(PackageRecord, Vec<u8>, String, PathBuf)> = None;
        if let Some((prior_rec, prior_bytes)) = prior
            && prior_rec.version != version
        {
            let delta_bytes = match precomputed_delta {
                Some(b) => b,
                None => DeltaPatch::create(&prior_bytes, dpk_bytes)?.to_bytes()?,
            };
            let delta_blake3 = hex::encode(blake3::hash(&delta_bytes).as_bytes());
            let delta_path = self.deltas_dir.join(format!("{delta_blake3}.dpkd"));
            write_atomic(&delta_path, &delta_bytes)?;
            pending_delta = Some((prior_rec, delta_bytes, delta_blake3, delta_path));
        }

        let now = now_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let issued_at_secs = now / 1_000;
        let diags_json = serde_json::to_string(diagnostics)?;

        let mut guard = self.lock()?;
        guard.sync_merkle_from_conn()?;
        let log_index = guard.tree.len();
        let pub_key_id = envelope_opt
            .as_ref()
            .map(|e| e.publisher.publisher_key_id.clone())
            .unwrap_or_else(|| key_id_from_pubkey(publisher_pubkey));

        let leaf_hash = compute_log_leaf_hash(
            &archive.manifest,
            &archive.manifest_blake3,
            &archive.archive_blake3,
            &pub_key_id,
            publisher_pubkey,
        )?;

        let envelope = match envelope_opt {
            Some(mut env)
                if env
                    .verify_publisher(
                        &archive.manifest,
                        &archive.archive_blake3,
                        Some(publisher_pubkey),
                    )
                    .is_ok() =>
            {
                env.countersign_registry(
                    &archive.manifest,
                    &self.registry_key_id,
                    &self.registry_signing_key,
                    log_index,
                    issued_at_secs,
                )?;
                env
            }
            _ => {
                let pub_sig = PublisherSignature {
                    publisher_key_id: pub_key_id,
                    ed25519_pubkey: *publisher_pubkey,
                    sig: *publisher_signature,
                };
                let reg_pubkey = self.registry_signing_key.verifying_key().to_bytes();
                let reg_transcript = registry_signing_transcript(
                    &archive.manifest_blake3,
                    &archive.archive_blake3,
                    &leaf_hash,
                    &pub_sig,
                    &self.registry_key_id,
                    &reg_pubkey,
                    log_index,
                    issued_at_secs,
                );
                let reg_sig = self.registry_signing_key.sign(&reg_transcript).to_bytes();
                PackageSignatureEnvelope {
                    manifest_blake3: archive.manifest_blake3,
                    archive_blake3: archive.archive_blake3,
                    log_leaf_hash: leaf_hash,
                    publisher: pub_sig,
                    registry: Some(RegistryCounterSignature {
                        registry_key_id: self.registry_key_id.clone(),
                        ed25519_pubkey: reg_pubkey,
                        sig: reg_sig,
                        log_index,
                        issued_at: issued_at_secs,
                    }),
                }
            }
        };

        let envelope_json = serde_json::to_string(&envelope)?;
        let dpk_path_str = dpk_file_path.to_string_lossy().into_owned();
        let leaf_hex = hex::encode(leaf_hash);

        let mut next_tree = guard.tree.clone();
        let appended_idx = next_tree.append_leaf_hash(leaf_hash);
        debug_assert_eq!(appended_idx, log_index);
        let new_tree_size = next_tree.len();
        let new_root = next_tree.root();
        let new_root_hex = hex::encode(new_root);

        let checkpoint = Checkpoint::sign(
            &self.origin,
            new_tree_size,
            new_root,
            now / 1_000,
            &self.registry_key_id,
            &self.registry_signing_key,
        )?;
        let ckpt_json = serde_json::to_string(&checkpoint)?;

        guard.conn.with_transaction(|conn| {
            let dup_pkg = conn.query_one_opt(
                "SELECT 1 FROM packages WHERE name = ?1 AND version = ?2 AND arch = ?3;",
                &[
                    SqlParam::Text(&name),
                    SqlParam::Text(&version),
                    SqlParam::Text(&arch),
                ],
                |r| r.get_i64(0),
            )?;
            if dup_pkg.is_some() {
                return Err(HubError::Conflict(format!(
                    "package '{name}@{version}:{arch}' already exists"
                )));
            }

            conn.execute(
                "INSERT INTO merkle_log (log_index, leaf_hash, package_name, version, arch, publisher_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
                &[
                    SqlParam::Int(i64::try_from(log_index).unwrap_or(i64::MAX)),
                    SqlParam::Text(&leaf_hex),
                    SqlParam::Text(&name),
                    SqlParam::Text(&version),
                    SqlParam::Text(&arch),
                    SqlParam::Text(&publisher_id),
                    SqlParam::Int(now_i64),
                ],
            )?;

            conn.execute(
                "INSERT OR REPLACE INTO merkle_checkpoints (tree_size, root_hash, checkpoint_json, created_at)
                 VALUES (?1, ?2, ?3, ?4);",
                &[
                    SqlParam::Int(i64::try_from(new_tree_size).unwrap_or(i64::MAX)),
                    SqlParam::Text(&new_root_hex),
                    SqlParam::Text(&ckpt_json),
                    SqlParam::Int(now_i64),
                ],
            )?;

            conn.execute(
                "INSERT INTO packages (
                    name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                    dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12);",
                &[
                    SqlParam::Text(&name),
                    SqlParam::Text(&version),
                    SqlParam::Text(&arch),
                    SqlParam::Text(&publisher_id),
                    SqlParam::Text(&manifest_blake3),
                    SqlParam::Text(&archive_blake3),
                    SqlParam::Text(&dpk_blake3),
                    SqlParam::Text(&dpk_path_str),
                    SqlParam::Int(i64::try_from(dpk_bytes.len()).unwrap_or(i64::MAX)),
                    SqlParam::Text(&envelope_json),
                    SqlParam::Int(i64::try_from(log_index).unwrap_or(i64::MAX)),
                    SqlParam::Int(now_i64),
                ],
            )?;

            if let Some((prior_rec, delta_bytes, delta_blake3, delta_path)) = &pending_delta {
                let from_key = format!("{}@{}:{}", name, prior_rec.version, arch);
                let to_key = format!("{name}@{version}:{arch}");
                let delta_path_str = delta_path.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO deltas (
                        from_key, to_key, package_name, from_version, to_version, arch,
                        base_blake3, target_blake3, delta_blake3, delta_path, size_bytes, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);",
                    &[
                        SqlParam::Text(&from_key),
                        SqlParam::Text(&to_key),
                        SqlParam::Text(&name),
                        SqlParam::Text(&prior_rec.version),
                        SqlParam::Text(&version),
                        SqlParam::Text(&arch),
                        SqlParam::Text(&prior_rec.dpk_blake3),
                        SqlParam::Text(&dpk_blake3),
                        SqlParam::Text(delta_blake3),
                        SqlParam::Text(&delta_path_str),
                        SqlParam::Int(i64::try_from(delta_bytes.len()).unwrap_or(i64::MAX)),
                        SqlParam::Int(now_i64),
                    ],
                )?;
            }

            conn.execute(
                "UPDATE submissions
                 SET status = 'accepted', current_gate = 6, diagnostics_json = ?1,
                     package_blake3 = ?2, error_message = NULL, updated_at = ?3
                 WHERE submission_id = ?4;",
                &[
                    SqlParam::Text(&diags_json),
                    SqlParam::Text(&dpk_blake3),
                    SqlParam::Int(now_i64),
                    SqlParam::Text(submission_id),
                ],
            )?;

            Ok(())
        })?;

        guard.tree = next_tree;
        guard.leaf_hashes.push(leaf_hash);

        Ok(PackageRecord {
            name: name.clone(),
            version: version.clone(),
            arch: arch.clone(),
            publisher_id,
            manifest_blake3,
            archive_blake3,
            dpk_blake3,
            dpk_path: dpk_path_str,
            size_bytes: dpk_bytes.len() as u64,
            envelope,
            log_index,
            yanked: false,
            created_at: now,
            download_url: format!("/v1/packages/{name}/{version}/{arch}.dpk"),
        })
    }

    pub fn list_packages(
        &self,
        name_filter: Option<&str>,
        arch_filter: Option<&str>,
        include_yanked: bool,
    ) -> Result<Vec<PackageRecord>> {
        let guard = self.lock()?;
        let all = guard.conn.query_map(
            "SELECT name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                    dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at
             FROM packages ORDER BY created_at DESC;",
            &[],
            row_to_package,
        )?;
        Ok(all
            .into_iter()
            .filter(|p| include_yanked || !p.yanked)
            .filter(|p| name_filter.is_none_or(|n| p.name == n))
            .filter(|p| arch_filter.is_none_or(|a| p.arch == a))
            .collect())
    }

    pub fn get_package(&self, name: &str, version: &str, arch: &str) -> Result<Option<PackageRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT name, version, arch, publisher_id, manifest_blake3, archive_blake3,
                    dpk_blake3, dpk_path, size_bytes, envelope_json, log_index, yanked, created_at
             FROM packages WHERE name = ?1 AND version = ?2 AND arch = ?3;",
            &[
                SqlParam::Text(name),
                SqlParam::Text(version),
                SqlParam::Text(arch),
            ],
            row_to_package,
        )
    }

    pub fn get_delta(&self, from_ref: &str, to_ref: &str) -> Result<Option<DeltaRecord>> {
        let guard = self.lock()?;
        guard.conn.query_one_opt(
            "SELECT from_key, to_key, package_name, from_version, to_version, arch,
                    base_blake3, target_blake3, delta_blake3, delta_path, size_bytes, created_at
             FROM deltas
             WHERE (from_key = ?1 AND to_key = ?2)
                OR (base_blake3 = ?1 AND target_blake3 = ?2);",
            &[SqlParam::Text(from_ref), SqlParam::Text(to_ref)],
            row_to_delta,
        )
    }

    pub fn record_download(
        &self,
        artifact_kind: &str,
        package_name: &str,
        version: &str,
        arch: &str,
        artifact_blake3: &str,
        bytes_sent: u64,
    ) -> Result<()> {
        let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        let guard = self.lock()?;
        guard.conn.execute(
            "INSERT INTO downloads (
                artifact_kind, package_name, version, arch, artifact_blake3, bytes_sent, downloaded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            &[
                SqlParam::Text(artifact_kind),
                SqlParam::Text(package_name),
                SqlParam::Text(version),
                SqlParam::Text(arch),
                SqlParam::Text(artifact_blake3),
                SqlParam::Int(i64::try_from(bytes_sent).unwrap_or(i64::MAX)),
                SqlParam::Int(now),
            ],
        )
    }

}
