//! IPC broker types, consent queue records, and constant-time key helpers.

use crate::unit::MAX_NAME_LEN;

/// Maximum length of a caller `app_id`.
pub const MAX_APP_ID_LEN: usize = 32;

/// Maximum simultaneous pending user consent prompts.
pub const MAX_PENDING_CONSENTS: usize = 32;

/// Maximum remembered consent decisions (grants and explicit denials).
pub const MAX_CONSENT_RECORDS: usize = 64;

/// Maximum revoked app entries tracked in the broker.
pub const MAX_REVOKED_APPS: usize = 32;

/// Monotonic identifier for a queued user consent prompt.
pub type ConsentId = u64;

/// Verified identity and statically-audited capability bitmask of an IPC caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerIdentity {
    pub app_id: [u8; MAX_APP_ID_LEN],
    pub uid: u32,
    pub publisher_key_sha256: [u8; 32],
    pub audited_caps: u64,
}

impl CallerIdentity {
    pub fn new(
        app_id: &str,
        uid: u32,
        publisher_key_sha256: [u8; 32],
        audited_caps: u64,
    ) -> Self {
        let mut buf = [0u8; MAX_APP_ID_LEN];
        let bytes = app_id.as_bytes();
        let n = bytes.len().min(MAX_APP_ID_LEN);
        buf[..n].copy_from_slice(&bytes[..n]);
        Self {
            app_id: buf,
            uid,
            publisher_key_sha256,
            audited_caps,
        }
    }

    pub fn app_id_str(&self) -> &str {
        cstr_slice(&self.app_id)
    }
}

/// Why a caller triggered a user consent prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptReason {
    CrossPublisher,
    CrossUser,
    CrossUserAndPublisher,
}

impl PromptReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrossPublisher => "cross_publisher",
            Self::CrossUser => "cross_user",
            Self::CrossUserAndPublisher => "cross_user_and_publisher",
        }
    }
}

/// Reason an IPC connection attempt was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    SystemOnly,
    MissingAuditedCaps { required: u64, present: u64 },
    PublisherMismatch,
    UserIsolatedMismatch,
    AppRevoked,
    UserDenied,
    ConsentQueueFull,
}

/// Authorization decision returned by `IpcBroker::check_access`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcAccessDecision {
    /// Automatic zero-prompt fast-path for verified same-publisher callers.
    AllowSamePublisher,
    /// Previously explicitly approved by the user in `ConsentStore`.
    AllowAlreadyConsented,
    /// Queued into `PendingConsentQueue` — NEVER auto-approved!
    PromptUser {
        consent_id: ConsentId,
        reason: PromptReason,
        audited_caps: u64,
    },
    /// Access rejected.
    Deny(DenyReason),
}

/// An awaiting entry in `PendingConsentQueue` presented to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConsent {
    pub consent_id: ConsentId,
    pub caller_app_id: [u8; MAX_APP_ID_LEN],
    pub caller_uid: u32,
    pub target_service: [u8; MAX_NAME_LEN],
    pub target_uid: u32,
    pub required_caps: u64,
    pub caller_audited_caps: u64,
    pub reason: PromptReason,
    pub active: bool,
}

impl PendingConsent {
    pub(crate) const fn empty() -> Self {
        Self {
            consent_id: 0,
            caller_app_id: [0; MAX_APP_ID_LEN],
            caller_uid: 0,
            target_service: [0; MAX_NAME_LEN],
            target_uid: 0,
            required_caps: 0,
            caller_audited_caps: 0,
            reason: PromptReason::CrossPublisher,
            active: false,
        }
    }

    pub fn caller_app_id_str(&self) -> &str {
        cstr_slice(&self.caller_app_id)
    }

    pub fn target_service_str(&self) -> &str {
        cstr_slice(&self.target_service)
    }
}

/// Stored user consent outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    Granted,
    Denied,
}

/// A remembered user consent entry in `ConsentStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentEntry {
    pub caller_app_id: [u8; MAX_APP_ID_LEN],
    pub caller_uid: u32,
    pub target_service: [u8; MAX_NAME_LEN],
    pub target_uid: u32,
    pub required_caps: u64,
    pub decision: ConsentDecision,
    pub active: bool,
}

impl ConsentEntry {
    pub(crate) const fn empty() -> Self {
        Self {
            caller_app_id: [0; MAX_APP_ID_LEN],
            caller_uid: 0,
            target_service: [0; MAX_NAME_LEN],
            target_uid: 0,
            required_caps: 0,
            decision: ConsentDecision::Denied,
            active: false,
        }
    }
}

/// Constant-time equality comparison for 32-byte SHA-256 publisher keys.
pub fn ct_eq_key32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Constant-time check that a 32-byte publisher key is not all-zero.
pub fn is_nonzero_key32(k: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= k[i];
        i += 1;
    }
    acc != 0
}

pub(crate) fn encode_app_id(s: &str) -> [u8; MAX_APP_ID_LEN] {
    let mut out = [0u8; MAX_APP_ID_LEN];
    let b = s.as_bytes();
    let n = b.len().min(MAX_APP_ID_LEN);
    out[..n].copy_from_slice(&b[..n]);
    out
}

pub(crate) fn encode_service_name(s: &str) -> [u8; MAX_NAME_LEN] {
    let mut out = [0u8; MAX_NAME_LEN];
    let b = s.as_bytes();
    let n = b.len().min(MAX_NAME_LEN);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn cstr_slice(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}
