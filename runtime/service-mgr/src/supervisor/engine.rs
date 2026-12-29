//! Fixed-capacity supervisor registration, queries, enable/disable, and topological DAG ordering.

use crate::power_policy::{PowerState, evaluate_unit_power};
use crate::unit::ServiceUnit;

use super::types::{MAX_SERVICES, ManagedService, ServiceState, SupervisorError};

/// Fixed-capacity supervisor managing up to `MAX_SERVICES` declarative service units.
pub struct ServiceSupervisor {
    pub(super) services: [ManagedService; MAX_SERVICES],
    pub(super) count: usize,
    pub(super) power_state: PowerState,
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

    pub fn find_index_by_name_or_id(&self, query: &str) -> Option<usize> {
        let mut i = 0;
        while i < self.count {
            if self.services[i].active && self.services[i].unit.matches_name_or_id(query) {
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

    pub fn find_by_name_or_id(&self, query: &str) -> Option<(usize, &ManagedService)> {
        let idx = self.find_index_by_name_or_id(query)?;
        Some((idx, &self.services[idx]))
    }

    /// Explicitly enables or disables a registered unit (`sshd` or `org.dinoforge.sshd`).
    pub fn set_enabled(&mut self, query: &str, enabled: bool) -> Result<ServiceState, SupervisorError> {
        let idx = self
            .find_index_by_name_or_id(query)
            .ok_or(SupervisorError::ServiceNotFound)?;
        let svc = &mut self.services[idx];
        svc.enabled = enabled;
        svc.unit.enabled = enabled;
        if !enabled {
            svc.state = ServiceState::Disabled;
            svc.crash_count = 0;
        } else if svc.state == ServiceState::Disabled {
            svc.state = ServiceState::Stopped;
        }
        Ok(svc.state)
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
        let initial_state = if unit.enabled {
            ServiceState::Stopped
        } else {
            ServiceState::Disabled
        };
        self.services[idx] = ManagedService {
            unit,
            state: initial_state,
            throttle,
            crash_count: 0,
            last_exit_code: 0,
            enabled: unit.enabled,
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
}

impl Default for ServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}
