//! `dinopkg-admin` — SSH-native retro ANSI TUI Admin Console for `dinopkg-hub`.
//!
//! Reads and mutates `dinopkg-hub`'s SQLite WAL database directly via `libsqlite3` FFI,
//! enforces confirmation modals, and records every administrative mutation to
//! `admin_audit_log` attributed with the operator's SSH key fingerprint.

pub mod app;
pub mod db;
pub mod error;
pub mod model;
pub mod pki;
pub mod sqlite_ffi;
pub mod sysinfo;
pub mod tty;
pub mod ui;

pub use app::{ActiveTab, App, Drilldown, PendingAction};
pub use db::HubDb;
pub use error::{AdminError, Result};
pub use model::{
    AdminAuditEntry, CrlStateRecord, DashboardStats, DiagnosticSeverity, GateDiagnostic, GateEvent,
    HubSnapshot, MerkleCheckpointRecord, MerkleLogEntry, MerkleVerificationReport,
    PackageInspector, PackageRecord, PublisherRecord, SubmissionRecord, SystemMetrics,
    X509CertRecord, sanitize_terminal_text,
};
pub use pki::{
    IssuedTier3Cert, P384SigningKey, TIER3_CA_CERT_FILE, TIER3_CA_KEY_FILE, generate_tier3_crl,
    issue_tier3_publisher_cert, load_tier3_ca, validate_admin_issuance_tier,
};
pub use tty::{KeyEvent, RawTerminal, TermSize, parse_key_sequence};
pub use ui::{Theme, render_frame};
