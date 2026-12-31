#![no_std]

//! DinoForgeOS Power-Aware Service Manager & Publisher IPC Broker.
//!
//! Pure `#![no_std]`, zero-`alloc`, static-dispatch core for declarative service units,
//! battery/thermal throttling, topological DAG supervision with exponential crash backoff,
//! and same-publisher + cross-user static-audit IPC access control.

pub mod grants;
pub mod ipc_broker;
pub mod power_policy;
pub mod supervisor;
pub mod unit;

pub use grants::{
    GRANTS_DB_PATH, SSH_GRANT_KEY, SSHD_HOSTKEY_FP_PATH, SSHD_HOSTKEY_PUB_PATH, SSHD_UNIT_ID,
    SshAuthMode, SshConsentRecord, parse_ssh_grant, upsert_ssh_grant,
};
pub use ipc_broker::{
    CallerIdentity, ConsentDecision, ConsentEntry, ConsentId, DenyReason, IpcAccessDecision,
    IpcBroker, MAX_APP_ID_LEN, MAX_CONSENT_RECORDS, MAX_PENDING_CONSENTS, MAX_REVOKED_APPS,
    PendingConsent, PromptReason, ct_eq_key32, is_nonzero_key32,
};
pub use power_policy::{
    PowerMode, PowerState, ThrottleAction, ThrottleDecision, evaluate_power, evaluate_unit_power,
};
pub use supervisor::{
    BACKOFF_INITIAL_MS, BACKOFF_MAX_MS, MAX_SERVICES, ManagedService, ServiceState,
    ServiceSupervisor, StateTransition, SupervisorError, compute_backoff_ms,
};
pub use unit::{
    DEFAULT_SESSIOND_UNIT_TOML, DEFAULT_SSHD_UNIT_TOML, DEFAULT_USERD_UNIT_TOML, MAX_ARG_LEN,
    MAX_ARGS, MAX_DEPS, MAX_EXEC_LEN, MAX_NAME_LEN, MAX_UNIT_ID_LEN, PowerClass, RestartPolicy,
    ServiceUnit, ServiceVisibility, UnitParseError, collect_service_unit_entries,
    default_sessiond_unit, default_sshd_unit, default_userd_unit, parse_hex_sha256,
    parse_unit_toml,
};
