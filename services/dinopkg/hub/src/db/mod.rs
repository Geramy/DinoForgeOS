use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dinopkg_core::{Checkpoint, MerkleTree, SigningKey, key_id_from_pubkey};

use crate::error::{HubError, Result};
use crate::sqlite_ffi::{SqlParam, SqliteConnection};
use models::now_ms;
use schema::SCHEMA_SQL;

mod merkle_pki;
mod models;
mod packages;
mod schema;
mod submissions;

pub use models::{
    CheckpointResponse, CrlStateRecord, DeltaRecord, MerkleProofResponse, PackageRecord,
    PublisherRecord, SubmissionRecord, X509CertRecord,
};

pub(super) struct RegistryState {
    pub(super) conn: SqliteConnection,
    pub(super) tree: MerkleTree,
    pub(super) leaf_hashes: Vec<[u8; 32]>,
    pub(super) origin: String,
    pub(super) registry_key_id: String,
    pub(super) registry_signing_key: Arc<SigningKey>,
}

impl RegistryState {
    /// Synchronizes any `merkle_log` rows committed externally over SQLite WAL (e.g. by
    /// `dinopkg-sign-oracle`) into the in-memory `MerkleTree` and signs a fresh checkpoint.
    fn sync_merkle_from_conn(&mut self) -> Result<()> {
        let db_len_i64 = self
            .conn
            .query_one_opt(
                "SELECT COALESCE(MAX(log_index) + 1, 0) FROM merkle_log;",
                &[],
                |row| row.get_i64(0),
            )?
            .unwrap_or(0);
        let db_len = usize::try_from(db_len_i64)
            .map_err(|_| HubError::Sqlite(format!("negative merkle_log length {db_len_i64}")))?;

        if db_len <= self.leaf_hashes.len() {
            return Ok(());
        }

        let start_idx = i64::try_from(self.leaf_hashes.len())
            .map_err(|_| HubError::Sqlite("merkle_log index overflow".to_owned()))?;
        let new_rows = self.conn.query_map(
            "SELECT log_index, leaf_hash FROM merkle_log WHERE log_index >= ?1 ORDER BY log_index ASC;",
            &[SqlParam::Int(start_idx)],
            |row| Ok((row.get_u64(0)?, row.get_string(1)?)),
        )?;

        for (log_index, hex_hash) in new_rows {
            let expected = self.leaf_hashes.len() as u64;
            if log_index != expected {
                return Err(HubError::Sqlite(format!(
                    "non-contiguous merkle_log entry: expected log_index {expected}, got {log_index}"
                )));
            }
            let decoded = hex::decode(hex_hash.trim())
                .map_err(|e| HubError::Sqlite(format!("corrupt merkle_log leaf_hash: {e}")))?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                HubError::Sqlite("corrupt merkle_log leaf_hash length".to_owned())
            })?;
            self.leaf_hashes.push(arr);
        }

        self.tree = MerkleTree::from_leaf_hashes(self.leaf_hashes.clone());
        let new_tree_size = self.tree.len();
        let new_root = self.tree.root();
        let new_root_hex = hex::encode(new_root);
        let now = now_ms();
        let ckpt = Checkpoint::sign(
            &self.origin,
            new_tree_size,
            new_root,
            now / 1_000,
            &self.registry_key_id,
            &self.registry_signing_key,
        )?;
        let ckpt_json = serde_json::to_string(&ckpt)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO merkle_checkpoints (tree_size, root_hash, checkpoint_json, created_at)
             VALUES (?1, ?2, ?3, ?4);",
            &[
                SqlParam::Int(i64::try_from(new_tree_size).unwrap_or(i64::MAX)),
                SqlParam::Text(&new_root_hex),
                SqlParam::Text(&ckpt_json),
                SqlParam::Int(i64::try_from(now).unwrap_or(i64::MAX)),
            ],
        )?;
        Ok(())
    }
}

/// Thread-safe SQLite WAL registry, content-addressed artifact store, and Merkle transparency log.

/// Thread-safe SQLite WAL registry, content-addressed artifact store, and Merkle transparency log.
#[derive(Clone)]
pub struct RegistryDb {
    pub(super) inner: Arc<Mutex<RegistryState>>,
    pub(super) packages_dir: PathBuf,
    pub(super) deltas_dir: PathBuf,
    pub(super) origin: String,
    pub(super) registry_key_id: String,
    pub(super) registry_signing_key: Arc<SigningKey>,
}

impl RegistryDb {
    pub fn open(
        data_dir: impl AsRef<Path>,
        origin: impl Into<String>,
        registry_signing_key: SigningKey,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        let packages_dir = data_dir.join("packages");
        let deltas_dir = data_dir.join("deltas");
        fs::create_dir_all(&packages_dir)?;
        fs::create_dir_all(&deltas_dir)?;

        let db_path = data_dir.join("dinopkg-hub.db");
        let conn = SqliteConnection::open(&db_path)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )?;

        conn.execute_batch(SCHEMA_SQL)?;

        let rows = conn.query_map(
            "SELECT leaf_hash FROM merkle_log ORDER BY log_index ASC;",
            &[],
            |row| row.get_string(0),
        )?;

        let mut leaf_hashes = Vec::with_capacity(rows.len());
        for hex_hash in rows {
            let decoded = hex::decode(hex_hash.trim())
                .map_err(|e| HubError::Sqlite(format!("corrupt merkle_log leaf_hash: {e}")))?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                HubError::Sqlite("corrupt merkle_log leaf_hash length".to_owned())
            })?;
            leaf_hashes.push(arr);
        }

        let tree = MerkleTree::from_leaf_hashes(leaf_hashes.clone());
        let registry_signing_key = Arc::new(registry_signing_key);
        let reg_pubkey = registry_signing_key.verifying_key().to_bytes();
        let registry_key_id = key_id_from_pubkey(&reg_pubkey);
        let origin = origin.into();

        // Ensure a signed checkpoint exists for the current tree size.
        let tree_size = tree.len();
        let existing_ckpt = conn.query_one_opt(
            "SELECT checkpoint_json FROM merkle_checkpoints WHERE tree_size = ?1;",
            &[SqlParam::Int(i64::try_from(tree_size).unwrap_or(0))],
            |row| row.get_string(0),
        )?;

        if existing_ckpt.is_none() {
            let root = tree.root();
            let now = now_ms();
            let ckpt = Checkpoint::sign(
                &origin,
                tree_size,
                root,
                now / 1_000,
                &registry_key_id,
                &registry_signing_key,
            )?;
            let ckpt_json = serde_json::to_string(&ckpt)?;
            let root_hex = hex::encode(root);
            conn.execute(
                "INSERT OR REPLACE INTO merkle_checkpoints (tree_size, root_hash, checkpoint_json, created_at)
                 VALUES (?1, ?2, ?3, ?4);",
                &[
                    SqlParam::Int(i64::try_from(tree_size).unwrap_or(0)),
                    SqlParam::Text(&root_hex),
                    SqlParam::Text(&ckpt_json),
                    SqlParam::Int(i64::try_from(now).unwrap_or(0)),
                ],
            )?;
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(RegistryState {
                conn,
                tree,
                leaf_hashes,
                origin: origin.clone(),
                registry_key_id: registry_key_id.clone(),
                registry_signing_key: Arc::clone(&registry_signing_key),
            })),
            packages_dir,
            deltas_dir,
            origin,
            registry_key_id,
            registry_signing_key,
        })
    }

    pub fn registry_pubkey_bytes(&self) -> [u8; 32] {
        self.registry_signing_key.verifying_key().to_bytes()
    }

    pub fn registry_key_id(&self) -> &str {
        &self.registry_key_id
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn journal_mode(&self) -> Result<String> {
        let guard = self.lock()?;
        guard
            .conn
            .query_one_opt("PRAGMA journal_mode;", &[], |row| row.get_string(0))?
            .ok_or_else(|| HubError::Sqlite("failed to query journal_mode".to_owned()))
    }


    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, RegistryState>> {
        self.inner
            .lock()
            .map_err(|_| HubError::Internal("registry database mutex poisoned".to_owned()))
    }
}
