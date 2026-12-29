//! Fixed-capacity DAG service supervisor with exponential crash backoff and live power throttling.

pub mod engine;
pub mod lifecycle;
pub mod types;

pub use engine::ServiceSupervisor;
pub use types::{
    BACKOFF_INITIAL_MS, BACKOFF_MAX_MS, MAX_SERVICES, ManagedService, ServiceState,
    StateTransition, SupervisorError, compute_backoff_ms,
};
