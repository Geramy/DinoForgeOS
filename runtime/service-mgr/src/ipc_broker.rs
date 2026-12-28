//! Same-publisher fast-path and cross-user / cross-publisher static-audit IPC access broker.
//!
//! Security guarantees:
//! - Publisher key comparison uses constant-time 32-byte equality and rejects all-zero keys.
//! - Static-audit capabilities (`caller.audited_caps`) are ALWAYS verified against
//!   `target.required_caps` before granting any access.
//! - `PendingConsentQueue` NEVER auto-approves requests; explicit `grant_consent(id)` is required.

use crate::unit::{MAX_NAME_LEN, ServiceUnit, ServiceVisibility};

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
    const fn empty() -> Self {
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
    const fn empty() -> Self {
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

/// Zero-alloc IPC access broker maintaining `PendingConsentQueue`, `ConsentStore`, and revocations.
pub struct IpcBroker {
    pending: [PendingConsent; MAX_PENDING_CONSENTS],
    consents: [ConsentEntry; MAX_CONSENT_RECORDS],
    revoked: [[u8; MAX_APP_ID_LEN]; MAX_REVOKED_APPS],
    revoked_count: usize,
    next_consent_id: ConsentId,
}

impl IpcBroker {
    pub const fn new() -> Self {
        Self {
            pending: [PendingConsent::empty(); MAX_PENDING_CONSENTS],
            consents: [ConsentEntry::empty(); MAX_CONSENT_RECORDS],
            revoked: [[0; MAX_APP_ID_LEN]; MAX_REVOKED_APPS],
            revoked_count: 0,
            next_consent_id: 1,
        }
    }

    /// Evaluates whether `caller` may connect to `target` service via IPC.
    pub fn check_access(
        &mut self,
        caller: &CallerIdentity,
        target: &ServiceUnit,
    ) -> IpcAccessDecision {
        // 1. Explicit revocation always wins immediately.
        if self.is_revoked_raw(&caller.app_id) {
            return IpcAccessDecision::Deny(DenyReason::AppRevoked);
        }

        // 2. Statically audited capability check (mandatory for all visibility classes).
        if (caller.audited_caps & target.required_caps) != target.required_caps {
            return IpcAccessDecision::Deny(DenyReason::MissingAuditedCaps {
                required: target.required_caps,
                present: caller.audited_caps,
            });
        }

        // 3. Constant-time non-zero publisher key verification.
        let same_pub = is_nonzero_key32(&target.publisher_key_sha256)
            && ct_eq_key32(&caller.publisher_key_sha256, &target.publisher_key_sha256);
        let same_uid = caller.uid == target.owner_uid;

        match target.visibility {
            ServiceVisibility::SystemOnly => {
                if caller.uid == 0 && same_pub {
                    IpcAccessDecision::AllowSamePublisher
                } else {
                    IpcAccessDecision::Deny(DenyReason::SystemOnly)
                }
            }
            ServiceVisibility::SamePublisher => {
                if !same_pub {
                    return IpcAccessDecision::Deny(DenyReason::PublisherMismatch);
                }
                if same_uid {
                    IpcAccessDecision::AllowSamePublisher
                } else {
                    self.check_consent_or_prompt(caller, target, PromptReason::CrossUser)
                }
            }
            ServiceVisibility::UserIsolated => {
                if !same_uid {
                    return IpcAccessDecision::Deny(DenyReason::UserIsolatedMismatch);
                }
                if same_pub {
                    IpcAccessDecision::AllowSamePublisher
                } else {
                    self.check_consent_or_prompt(caller, target, PromptReason::CrossPublisher)
                }
            }
            ServiceVisibility::CrossUserPrompt => {
                if same_pub && same_uid {
                    return IpcAccessDecision::AllowSamePublisher;
                }
                let reason = match (same_pub, same_uid) {
                    (true, false) => PromptReason::CrossUser,
                    (false, true) => PromptReason::CrossPublisher,
                    (false, false) => PromptReason::CrossUserAndPublisher,
                    (true, true) => unreachable!(),
                };
                self.check_consent_or_prompt(caller, target, reason)
            }
        }
    }

    /// Explicitly grants a queued consent request (the ONLY way pending prompts become allowed).
    pub fn grant_consent(&mut self, consent_id: ConsentId) -> bool {
        let Some(p) = self.take_pending(consent_id) else {
            return false;
        };
        self.record_consent(p, ConsentDecision::Granted)
    }

    /// Explicitly denies a queued consent request.
    pub fn deny_consent(&mut self, consent_id: ConsentId) -> bool {
        let Some(p) = self.take_pending(consent_id) else {
            return false;
        };
        self.record_consent(p, ConsentDecision::Denied)
    }

    /// Revokes an app immediately, purging all its pending prompts and remembered consents.
    pub fn revoke_app(&mut self, app_id: &str) -> bool {
        let raw = encode_app_id(app_id);

        for slot in &mut self.pending {
            if slot.active && slot.caller_app_id == raw {
                slot.active = false;
            }
        }
        for slot in &mut self.consents {
            if slot.active && slot.caller_app_id == raw {
                slot.active = false;
            }
        }

        if self.is_revoked_raw(&raw) {
            return true;
        }
        if self.revoked_count >= MAX_REVOKED_APPS {
            return false;
        }
        self.revoked[self.revoked_count] = raw;
        self.revoked_count += 1;
        true
    }

    pub fn is_revoked(&self, app_id: &str) -> bool {
        self.is_revoked_raw(&encode_app_id(app_id))
    }

    pub fn pending_count(&self) -> usize {
        self.pending.iter().filter(|p| p.active).count()
    }

    pub fn pending_entry(&self, consent_id: ConsentId) -> Option<&PendingConsent> {
        self.pending
            .iter()
            .find(|p| p.active && p.consent_id == consent_id)
    }

    pub fn is_consented(
        &self,
        caller_app_id: &str,
        caller_uid: u32,
        target_service: &str,
        target_uid: u32,
    ) -> bool {
        let raw_app = encode_app_id(caller_app_id);
        let raw_svc = encode_service_name(target_service);
        self.consents.iter().any(|c| {
            c.active
                && c.decision == ConsentDecision::Granted
                && c.caller_app_id == raw_app
                && c.caller_uid == caller_uid
                && c.target_service == raw_svc
                && c.target_uid == target_uid
        })
    }

    fn is_revoked_raw(&self, app_id: &[u8; MAX_APP_ID_LEN]) -> bool {
        let mut i = 0;
        while i < self.revoked_count {
            if self.revoked[i] == *app_id {
                return true;
            }
            i += 1;
        }
        false
    }

    fn check_consent_or_prompt(
        &mut self,
        caller: &CallerIdentity,
        target: &ServiceUnit,
        reason: PromptReason,
    ) -> IpcAccessDecision {
        // Check remembered user decision in ConsentStore.
        for c in &self.consents {
            if c.active
                && c.caller_app_id == caller.app_id
                && c.caller_uid == caller.uid
                && c.target_service == target.name
                && c.target_uid == target.owner_uid
                && (c.required_caps & target.required_caps) == target.required_caps
            {
                return match c.decision {
                    ConsentDecision::Granted => IpcAccessDecision::AllowAlreadyConsented,
                    ConsentDecision::Denied => IpcAccessDecision::Deny(DenyReason::UserDenied),
                };
            }
        }

        // Deduplicate already-queued pending prompt for identical request.
        for p in &self.pending {
            if p.active
                && p.caller_app_id == caller.app_id
                && p.caller_uid == caller.uid
                && p.target_service == target.name
                && p.target_uid == target.owner_uid
                && p.required_caps == target.required_caps
            {
                return IpcAccessDecision::PromptUser {
                    consent_id: p.consent_id,
                    reason: p.reason,
                    audited_caps: caller.audited_caps,
                };
            }
        }

        // Queue a new PendingConsent entry (NEVER auto-approves).
        for slot in &mut self.pending {
            if !slot.active {
                let id = self.next_consent_id;
                self.next_consent_id = self.next_consent_id.saturating_add(1);
                *slot = PendingConsent {
                    consent_id: id,
                    caller_app_id: caller.app_id,
                    caller_uid: caller.uid,
                    target_service: target.name,
                    target_uid: target.owner_uid,
                    required_caps: target.required_caps,
                    caller_audited_caps: caller.audited_caps,
                    reason,
                    active: true,
                };
                return IpcAccessDecision::PromptUser {
                    consent_id: id,
                    reason,
                    audited_caps: caller.audited_caps,
                };
            }
        }

        IpcAccessDecision::Deny(DenyReason::ConsentQueueFull)
    }

    fn take_pending(&mut self, consent_id: ConsentId) -> Option<PendingConsent> {
        for slot in &mut self.pending {
            if slot.active && slot.consent_id == consent_id {
                let copy = *slot;
                slot.active = false;
                return Some(copy);
            }
        }
        None
    }

    fn record_consent(&mut self, p: PendingConsent, decision: ConsentDecision) -> bool {
        // Update existing matching record if present.
        for slot in &mut self.consents {
            if slot.active
                && slot.caller_app_id == p.caller_app_id
                && slot.caller_uid == p.caller_uid
                && slot.target_service == p.target_service
                && slot.target_uid == p.target_uid
            {
                slot.required_caps = p.required_caps;
                slot.decision = decision;
                return true;
            }
        }
        // Otherwise insert into first free slot.
        for slot in &mut self.consents {
            if !slot.active {
                *slot = ConsentEntry {
                    caller_app_id: p.caller_app_id,
                    caller_uid: p.caller_uid,
                    target_service: p.target_service,
                    target_uid: p.target_uid,
                    required_caps: p.required_caps,
                    decision,
                    active: true,
                };
                return true;
            }
        }
        false
    }
}

impl Default for IpcBroker {
    fn default() -> Self {
        Self::new()
    }
}

fn encode_app_id(s: &str) -> [u8; MAX_APP_ID_LEN] {
    let mut out = [0u8; MAX_APP_ID_LEN];
    let b = s.as_bytes();
    let n = b.len().min(MAX_APP_ID_LEN);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn encode_service_name(s: &str) -> [u8; MAX_NAME_LEN] {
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
