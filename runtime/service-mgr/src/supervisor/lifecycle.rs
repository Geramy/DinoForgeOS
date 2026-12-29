//! Service lifecycle state transitions, crash backoff scheduling, and live power throttling.

use crate::power_policy::{PowerState, ThrottleAction, evaluate_unit_power};
use crate::unit::RestartPolicy;

use super::engine::ServiceSupervisor;
use super::types::{
    MAX_SERVICES, ServiceState, StateTransition, SupervisorError, compute_backoff_ms,
};

impl ServiceSupervisor {
    /// Marks a service as transitioning into `Starting` (or `PausedPower` if currently paused).
    pub fn mark_starting(&mut self, idx: usize) -> Result<ServiceState, SupervisorError> {
        if idx >= self.count || !self.services[idx].active {
            return Err(SupervisorError::ServiceNotFound);
        }
        if !self.services[idx].enabled {
            self.services[idx].state = ServiceState::Disabled;
            return Ok(ServiceState::Disabled);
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
        if !self.services[idx].enabled {
            self.services[idx].state = ServiceState::Disabled;
            return Ok(ServiceState::Disabled);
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

        let new_state = if !svc.enabled {
            ServiceState::Disabled
        } else {
            match svc.unit.restart_policy {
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
                && svc.enabled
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
            let new_state = if !svc.enabled {
                ServiceState::Disabled
            } else {
                match old_state {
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
                }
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
