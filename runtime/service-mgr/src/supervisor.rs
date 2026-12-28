//! Fixed-capacity DAG service supervisor with exponential crash backoff and live power throttling.

use crate::power_policy::{PowerState, ThrottleAction, ThrottleDecision, evaluate_unit_power};
use crate::unit::{RestartPolicy, ServiceUnit};

/// Maximum number of services managed concurrently without heap allocation.
pub const MAX_SERVICES: usize = 16;

/// Initial exponential crash backoff delay (1 second).
pub const BACKOFF_INITIAL_MS: u32 = 1_000;

/// Maximum capped crash backoff delay (30 seconds).
pub const BACKOFF_MAX_MS: u32 = 30_000;

/// Lifecycle state of a managed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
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
    pub active: bool,
}

impl ManagedService {
    const fn empty() -> Self {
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

/// Fixed-capacity supervisor managing up to `MAX_SERVICES` declarative service units.
pub struct ServiceSupervisor {
    services: [ManagedService; MAX_SERVICES],
    count: usize,
    power_state: PowerState,
}

impl ServiceSupervisor {
    pub const fn new() -> Self {
        Self {
            services: [ManagedService::empty(); MAX_SERVICES],
            count: 0,
            power_state: PowerState::balanced_ac(),
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn power_state(&self) -> PowerState {
        self.power_state
    }

    pub fn get(&self, idx: usize) -> Option<&ManagedService> {
        if idx < self.count && self.services[idx].active {
            Some(&self.services[idx])
        } else {
            None
        }
    }

    pub fn find_index(&self, name: &str) -> Option<usize> {
        let mut i = 0;
        while i < self.count {
            if self.services[i].active && self.services[i].unit.name_str() == name {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn find(&self, name: &str) -> Option<(usize, &ManagedService)> {
        let idx = self.find_index(name)?;
        Some((idx, &self.services[idx]))
    }

    /// Registers a service unit, evaluating its initial power throttle decision.
    pub fn register(&mut self, unit: ServiceUnit) -> Result<usize, SupervisorError> {
        if self.count >= MAX_SERVICES {
            return Err(SupervisorError::CapacityFull);
        }
        if self.find_index(unit.name_str()).is_some() {
            return Err(SupervisorError::DuplicateService);
        }
        let idx = self.count;
        let throttle = evaluate_unit_power(&unit, self.power_state);
        self.services[idx] = ManagedService {
            unit,
            state: ServiceState::Stopped,
            throttle,
            crash_count: 0,
            last_exit_code: 0,
            active: true,
        };
        self.count += 1;
        Ok(idx)
    }

    /// Computes a deterministic topological startup order across all registered units,
    /// detecting missing dependencies and dependency cycles via Kahn's algorithm.
    pub fn compute_start_order(
        &self,
        out: &mut [usize; MAX_SERVICES],
    ) -> Result<usize, SupervisorError> {
        let n = self.count;
        let mut edges = [[false; MAX_SERVICES]; MAX_SERVICES];
        let mut in_degree = [0u8; MAX_SERVICES];

        let mut i = 0;
        while i < n {
            let unit = &self.services[i].unit;
            let mut d = 0;
            while d < unit.dep_count() {
                let dep_name = unit.dep_str(d).unwrap_or("");
                let Some(dep_idx) = self.find_index(dep_name) else {
                    return Err(SupervisorError::MissingDependency {
                        service_idx: i,
                        dep_idx: d,
                    });
                };
                if dep_idx == i {
                    return Err(SupervisorError::DependencyCycle);
                }
                if !edges[dep_idx][i] {
                    edges[dep_idx][i] = true;
                    in_degree[i] += 1;
                }
                d += 1;
            }
            i += 1;
        }

        let mut visited = [false; MAX_SERVICES];
        let mut emitted = 0usize;

        while emitted < n {
            let mut picked = None;
            let mut idx = 0;
            while idx < n {
                if !visited[idx] && in_degree[idx] == 0 {
                    picked = Some(idx);
                    break;
                }
                idx += 1;
            }
            let Some(u) = picked else {
                return Err(SupervisorError::DependencyCycle);
            };
            visited[u] = true;
            out[emitted] = u;
            emitted += 1;

            let mut v = 0;
            while v < n {
                if edges[u][v] {
                    in_degree[v] = in_degree[v].saturating_sub(1);
                }
                v += 1;
            }
        }

        Ok(emitted)
    }

    /// Marks a service as transitioning into `Starting` (or `PausedPower` if currently paused).
    pub fn mark_starting(&mut self, idx: usize) -> Result<ServiceState, SupervisorError> {
        if idx >= self.count || !self.services[idx].active {
            return Err(SupervisorError::ServiceNotFound);
        }
        let decision = evaluate_unit_power(&self.services[idx].unit, self.power_state);
        self.services[idx].throttle = decision;
        let next = if decision.run_state == ThrottleAction::Paused {
            ServiceState::PausedPower
        } else {
            ServiceState::Starting
        };
        self.services[idx].state = next;
        Ok(next)
    }

    /// Records a spawned child PID and classifies it as `Running(pid)`, `Throttled(pid)`, or `PausedPower`.
    pub fn mark_running(&mut self, idx: usize, pid: u32) -> Result<ServiceState, SupervisorError> {
        if idx >= self.count || !self.services[idx].active {
            return Err(SupervisorError::ServiceNotFound);
        }
        let decision = evaluate_unit_power(&self.services[idx].unit, self.power_state);
        self.services[idx].throttle = decision;
        let next = match decision.run_state {
            ThrottleAction::RunFull => ServiceState::Running(pid),
            ThrottleAction::RunThrottled => ServiceState::Throttled(pid),
            ThrottleAction::Paused => ServiceState::PausedPower,
        };
        self.services[idx].state = next;
        Ok(next)
    }

    /// Resets the exponential crash counter once a service has remained healthy.
    pub fn reset_crash_count(&mut self, idx: usize) -> Result<(), SupervisorError> {
        if idx >= self.count || !self.services[idx].active {
            return Err(SupervisorError::ServiceNotFound);
        }
        self.services[idx].crash_count = 0;
        Ok(())
    }

    /// Handles child process exit, applying `RestartPolicy` and capped exponential crash backoff.
    pub fn on_child_exit(
        &mut self,
        pid: u32,
        exit_code: i32,
        now_ms: u64,
    ) -> Option<StateTransition> {
        let mut target_idx = None;
        let mut i = 0;
        while i < self.count {
            if self.services[i].active && self.services[i].state.pid() == Some(pid) {
                target_idx = Some(i);
                break;
            }
            i += 1;
        }
        let idx = target_idx?;
        let svc = &mut self.services[idx];
        let old_state = svc.state;
        svc.last_exit_code = exit_code;

        let new_state = match svc.unit.restart_policy {
            RestartPolicy::Never => {
                if exit_code == 0 {
                    ServiceState::Stopped
                } else {
                    svc.crash_count = svc.crash_count.saturating_add(1);
                    ServiceState::Failed
                }
            }
            RestartPolicy::OnFailure => {
                if exit_code == 0 {
                    svc.crash_count = 0;
                    ServiceState::Stopped
                } else {
                    svc.crash_count = svc.crash_count.saturating_add(1);
                    let backoff_ms = compute_backoff_ms(svc.crash_count);
                    ServiceState::CrashBackoff {
                        restart_at_ms: now_ms.saturating_add(backoff_ms as u64),
                        backoff_ms,
                    }
                }
            }
            RestartPolicy::Always => {
                svc.crash_count = svc.crash_count.saturating_add(1);
                let backoff_ms = compute_backoff_ms(svc.crash_count);
                ServiceState::CrashBackoff {
                    restart_at_ms: now_ms.saturating_add(backoff_ms as u64),
                    backoff_ms,
                }
            }
        };

        svc.state = new_state;
        Some(StateTransition {
            service_idx: idx,
            old_state,
            new_state,
            throttle: svc.throttle,
        })
    }

    /// Collects indices of services whose exponential crash backoff has elapsed and are allowed to run.
    pub fn due_restarts(&self, now_ms: u64, out: &mut [usize; MAX_SERVICES]) -> usize {
        let mut written = 0;
        let mut i = 0;
        while i < self.count {
            let svc = &self.services[i];
            if svc.active
                && let ServiceState::CrashBackoff { restart_at_ms, .. } = svc.state
                && now_ms >= restart_at_ms
                && svc.throttle.run_state != ThrottleAction::Paused
            {
                out[written] = i;
                written += 1;
            }
            i += 1;
        }
        written
    }

    /// Applies a new `PowerState` across all managed services, transitioning
    /// `Running <-> Throttled <-> PausedPower` (and waking `PausedPower -> Starting` on resume).
    pub fn apply_power_state(
        &mut self,
        power: PowerState,
        out_transitions: &mut [StateTransition; MAX_SERVICES],
    ) -> usize {
        self.power_state = power;
        let mut written = 0;
        let mut i = 0;
        while i < self.count {
            let svc = &mut self.services[i];
            if !svc.active {
                i += 1;
                continue;
            }
            let decision = evaluate_unit_power(&svc.unit, power);
            svc.throttle = decision;
            let old_state = svc.state;
            let new_state = match old_state {
                ServiceState::Running(pid) | ServiceState::Throttled(pid) => {
                    match decision.run_state {
                        ThrottleAction::RunFull => ServiceState::Running(pid),
                        ThrottleAction::RunThrottled => ServiceState::Throttled(pid),
                        ThrottleAction::Paused => ServiceState::PausedPower,
                    }
                }
                ServiceState::PausedPower => match decision.run_state {
                    ThrottleAction::Paused => ServiceState::PausedPower,
                    ThrottleAction::RunFull | ThrottleAction::RunThrottled => {
                        ServiceState::Starting
                    }
                },
                ServiceState::Starting => {
                    if decision.run_state == ThrottleAction::Paused {
                        ServiceState::PausedPower
                    } else {
                        ServiceState::Starting
                    }
                }
                other => other,
            };

            if new_state != old_state {
                svc.state = new_state;
                out_transitions[written] = StateTransition {
                    service_idx: i,
                    old_state,
                    new_state,
                    throttle: decision,
                };
                written += 1;
            }
            i += 1;
        }
        written
    }
}

impl Default for ServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}
