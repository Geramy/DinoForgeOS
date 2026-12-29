//! SQLite WAL schema initialization for `dinopkg-admin`.

use super::HubDb;
use crate::error::Result;

impl HubDb {
    pub fn ensure_schema(&self) -> Result<()> {
        self.conn.exec_batch(
            "CREATE TABLE IF NOT EXISTS publishers (
                publisher_id TEXT PRIMARY KEY,
                key_id TEXT NOT NULL UNIQUE,
                ed25519_pubkey TEXT NOT NULL,
                status TEXT NOT NULL,
                registered_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS submission_nonces (
                publisher_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                seen_at INTEGER NOT NULL,
                PRIMARY KEY (publisher_id, nonce)
            );
            CREATE TABLE IF NOT EXISTS submissions (
                submission_id TEXT PRIMARY KEY,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                arch TEXT NOT NULL,
                publisher_id TEXT NOT NULL,
                status TEXT NOT NULL,
                current_gate INTEGER NOT NULL,
                diagnostics_json TEXT NOT NULL,
                events_json TEXT NOT NULL,
                package_blake3 TEXT,
                error_message TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS packages (
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                arch TEXT NOT NULL,
                publisher_id TEXT NOT NULL,
                manifest_blake3 TEXT NOT NULL,
                archive_blake3 TEXT NOT NULL,
                dpk_blake3 TEXT NOT NULL,
                dpk_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                envelope_json TEXT NOT NULL,
                log_index INTEGER NOT NULL,
                yanked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (name, version, arch)
            );
            CREATE TABLE IF NOT EXISTS deltas (
                from_key TEXT NOT NULL,
                to_key TEXT NOT NULL,
                package_name TEXT NOT NULL,
                from_version TEXT NOT NULL,
                to_version TEXT NOT NULL,
                arch TEXT NOT NULL,
                base_blake3 TEXT NOT NULL,
                target_blake3 TEXT NOT NULL,
                delta_blake3 TEXT NOT NULL,
                delta_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (from_key, to_key)
            );
            CREATE TABLE IF NOT EXISTS downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_kind TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                arch TEXT NOT NULL,
                artifact_blake3 TEXT NOT NULL,
                bytes_sent INTEGER NOT NULL,
                downloaded_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS merkle_log (
                log_index INTEGER PRIMARY KEY,
                leaf_hash TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                arch TEXT NOT NULL,
                publisher_id TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS merkle_checkpoints (
                tree_size INTEGER PRIMARY KEY,
                root_hash TEXT NOT NULL,
                checkpoint_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS x509_certs (
                serial_hex TEXT PRIMARY KEY,
                publisher_id TEXT NOT NULL,
                subject_cn TEXT NOT NULL,
                tier INTEGER NOT NULL,
                policy_oid TEXT NOT NULL,
                spki_sha256 TEXT NOT NULL,
                cert_pem TEXT NOT NULL,
                chain_pem TEXT NOT NULL,
                issued_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER,
                revoke_reason TEXT,
                issued_by_fp TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_x509_certs_publisher ON x509_certs (publisher_id);
            CREATE TABLE IF NOT EXISTS crl_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                crl_number INTEGER NOT NULL,
                crl_pem TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );",
        )
    }
}
