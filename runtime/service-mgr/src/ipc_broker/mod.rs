//! Same-publisher fast-path and cross-user / cross-publisher static-audit IPC access broker.
//!
//! Security guarantees:
//! - Publisher key comparison uses constant-time 32-byte equality and rejects all-zero keys.
//! - Static-audit capabilities (`caller.audited_caps`) are ALWAYS verified against
//!   `target.required_caps` before granting any access.
//! - `PendingConsentQueue` NEVER auto-approves requests; explicit `grant_consent(id)` is required.

pub mod broker;
pub mod types;

pub use broker::IpcBroker;
pub use types::{
    CallerIdentity, ConsentDecision, ConsentEntry, ConsentId, DenyReason, IpcAccessDecision,
    MAX_APP_ID_LEN, MAX_CONSENT_RECORDS, MAX_PENDING_CONSENTS, MAX_REVOKED_APPS, PendingConsent,
    PromptReason, ct_eq_key32, is_nonzero_key32,
};
