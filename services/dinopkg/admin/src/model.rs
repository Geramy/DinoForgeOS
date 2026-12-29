use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl DiagnosticSeverity {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "WARN",
            Self::Error => "ERR ",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDiagnostic {
    pub gate: u8,
    pub file: String,
    pub line: u32,
    #[serde(default)]
    pub column: Option<u32>,
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GateEvent {
    Started {
        submission_id: String,
        gate: u8,
        gate_name: String,
        timestamp_ms: u64,
    },
    Log {
        submission_id: String,
        gate: u8,
        message: String,
        progress_pct: Option<u8>,
        timestamp_ms: u64,
    },
    Diagnostic {
        submission_id: String,
        gate: u8,
        diagnostic: GateDiagnostic,
        timestamp_ms: u64,
    },
    Passed {
        submission_id: String,
        gate: u8,
        gate_name: String,
        duration_ms: u64,
        summary: String,
        timestamp_ms: u64,
    },
    Rejected {
        submission_id: String,
        gate: u8,
        gate_name: String,
        reason: String,
        diagnostics: Vec<GateDiagnostic>,
        timestamp_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherRecord {
    pub publisher_id: String,
    pub key_id: String,
    pub ed25519_pubkey: String,
    pub status: String,
    pub registered_at: i64,
    pub updated_at: i64,
    pub app_count: u64,
    pub version_count: u64,
    pub total_downloads: u64,
}

impl PublisherRecord {
    pub fn trust_tier(&self) -> &'static str {
        match self.status.as_str() {
            "active" => "ED25519-VERIFIED",
            "suspended" => "SUSPENDED",
            "revoked" => "REVOKED",
            _ => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRecord {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub manifest_blake3: String,
    pub archive_blake3: String,
    pub dpk_blake3: String,
    pub dpk_path: String,
    pub size_bytes: i64,
    pub envelope_json: String,
    pub log_index: i64,
    pub yanked: bool,
    pub created_at: i64,
    pub download_count: u64,
}

impl PackageRecord {
    pub fn target_key(&self) -> String {
        format!("{}@{}:{}", self.name, self.version, self.arch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInspector {
    pub package: PackageRecord,
    pub version_history: Vec<PackageRecord>,
    pub capabilities: Vec<String>,
    pub loom_targets: Vec<String>,
    pub delta_count: u64,
    pub publisher_key_id: Option<String>,
    pub registry_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionRecord {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub status: String,
    pub current_gate: u8,
    pub diagnostics: Vec<GateDiagnostic>,
    pub events: Vec<GateEvent>,
    pub package_blake3: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleLogEntry {
    pub log_index: i64,
    pub leaf_hash: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCheckpointRecord {
    pub tree_size: i64,
    pub root_hash: String,
    pub checkpoint_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleVerificationReport {
    pub verified_at_ms: i64,
    pub entry_count: usize,
    pub computed_root_hex: String,
    pub checkpoint_tree_size: Option<i64>,
    pub checkpoint_root_hex: Option<String>,
    pub checkpoint_sig_valid: Option<bool>,
    pub contiguous_indices: bool,
    pub chain_intact: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuditEntry {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertRecord {
    pub serial_hex: String,
    pub publisher_id: String,
    pub subject_cn: String,
    pub tier: i64,
    pub policy_oid: String,
    pub spki_sha256: String,
    pub cert_pem: String,
    pub chain_pem: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    pub revoke_reason: Option<String>,
    pub issued_by_fp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlStateRecord {
    pub id: i64,
    pub crl_number: i64,
    pub crl_pem: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardStats {
    pub total_apps: u64,
    pub total_versions: u64,
    pub yanked_versions: u64,
    pub total_publishers: u64,
    pub active_publishers: u64,
    pub downloads_24h: u64,
    pub downloads_7d: u64,
    pub downloads_all: u64,
    pub bytes_served_all: u64,
    pub sparkline_buckets: Vec<u64>,
    pub active_gate_queue: u64,
    pub submissions_total: u64,
    pub submissions_accepted: u64,
    pub submissions_rejected: u64,
    pub submissions_failed: u64,
    pub merkle_tree_size: u64,
    pub merkle_root_hex: String,
    pub checkpoint_tree_size: Option<i64>,
    pub checkpoint_matches_live: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SystemMetrics {
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub mem_total_kib: u64,
    pub mem_used_kib: u64,
    pub disk_total_bytes: u64,
    pub disk_used_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct HubSnapshot {
    pub loaded_at_ms: i64,
    pub stats: DashboardStats,
    pub packages: Vec<PackageRecord>,
    pub publishers: Vec<PublisherRecord>,
    pub submissions: Vec<SubmissionRecord>,
    pub merkle_entries: Vec<MerkleLogEntry>,
    pub latest_checkpoint: Option<MerkleCheckpointRecord>,
    pub audit_log: Vec<AdminAuditEntry>,
    pub x509_certs: Vec<X509CertRecord>,
    pub crl_state: Option<CrlStateRecord>,
    pub sys: SystemMetrics,
}

/// Strips ANSI escape sequences and non-printable control characters from untrusted DB strings
/// so malicious manifests or error logs cannot inject terminal escapes over SSH.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip CSI / OSC sequences cleanly.
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

pub fn truncate_ellipsis(input: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(input);
    let count = clean.chars().count();
    if count <= max_chars {
        return clean;
    }
    if max_chars <= 1 {
        return clean.chars().take(max_chars).collect();
    }
    let mut out: String = clean.chars().take(max_chars - 1).collect();
    out.push('~');
    out
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_utc_ms(epoch_ms: i64) -> String {
    if epoch_ms <= 0 {
        return "1970-01-01 00:00:00".to_owned();
    }
    let secs = epoch_ms / 1000;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

/// Howard Hinnant's civil-from-days algorithm (UTC, proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

pub fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
