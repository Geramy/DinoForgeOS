//! Core supervisor types, constants, and crash backoff helper.

use crate::power_policy::{ThrottleAction, ThrottleDecision};
use crate::unit::ServiceUnit;

/// Maximum number of services managed concurrently without heap allocation.
pub const MAX_SERVICES: usize = 16;

/// Initial exponential crash backoff delay (1 second).
pub const BACKOFF_INITIAL_MS: u32 = 1_000;

/// Maximum capped crash backoff delay (30 seconds).
pub const BACKOFF_MAX_MS: u32 = 30_000;

/// Lifecycle state of a managed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Disabled,
    Stopped,
    Starting,
    Running(u32),
    Throttled(u32),
    PausedPower,
    CrashBackoff { restart_at_ms: u64, backoff_ms: u32 },
    Failed,
}

impl ServiceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Running(_) => "Running",
            Self::Throttled(_) => "Throttled",
            Self::PausedPower => "PausedPower",
            Self::CrashBackoff { .. } => "CrashBackoff",
            Self::Failed => "Failed",
        }
    }

    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::Running(pid) | Self::Throttled(pid) => Some(pid),
            _ => None,
        }
    }
}

/// Runtime tracking record for one registered service unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedService {
    pub unit: ServiceUnit,
    pub state: ServiceState,
    pub throttle: ThrottleDecision,
    pub crash_count: u32,
    pub last_exit_code: i32,
    pub enabled: bool,
    pub active: bool,
}

impl ManagedService {
    pub(crate) const fn empty() -> Self {
        Self {
            unit: ServiceUnit::empty(),
            state: ServiceState::Stopped,
            throttle: ThrottleDecision {
                run_state: ThrottleAction::RunFull,
                effective_cpu_quota_pct: 100,
                effective_wake_ms: 1_000,
            },
            crash_count: 0,
            last_exit_code: 0,
            enabled: true,
            active: false,
        }
    }
}

/// Errors produced by `ServiceSupervisor` registration or DAG resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorError {
    CapacityFull,
    DuplicateService,
    ServiceNotFound,
    MissingDependency { service_idx: usize, dep_idx: usize },
    DependencyCycle,
}

/// Action/event emitted whenever a service transitions between lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateTransition {
    pub service_idx: usize,
    pub old_state: ServiceState,
    pub new_state: ServiceState,
    pub throttle: ThrottleDecision,
}

impl StateTransition {
    pub const fn empty() -> Self {
        Self {
            service_idx: 0,
            old_state: ServiceState::Stopped,
            new_state: ServiceState::Stopped,
            throttle: ThrottleDecision {
                run_state: ThrottleAction::RunFull,
                effective_cpu_quota_pct: 100,
                effective_wake_ms: 1_000,
            },
        }
    }
}

/// Computes capped exponential crash backoff (`1s -> 2s -> 4s -> 8s -> 16s -> 30s max`).
pub fn compute_backoff_ms(crash_count: u32) -> u32 {
    let shift = crash_count.saturating_sub(1).min(5);
    let raw = BACKOFF_INITIAL_MS.saturating_mul(1u32 << shift);
    if raw > BACKOFF_MAX_MS {
        BACKOFF_MAX_MS
    } else {
        raw
    }
}
