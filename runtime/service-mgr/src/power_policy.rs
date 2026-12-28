//! Power, battery, and thermal throttling policy engine for managed services.

use crate::unit::{PowerClass, ServiceUnit, eq_ignore_ascii_case};

/// System-wide power management profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    UltraSaver,
    BatterySaver,
    Balanced,
    Performance,
    Turbo,
}

impl PowerMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UltraSaver => "ultra",
            Self::BatterySaver => "saver",
            Self::Balanced => "balanced",
            Self::Performance => "perf",
            Self::Turbo => "turbo",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if eq_ignore_ascii_case(t, "ultra")
            || eq_ignore_ascii_case(t, "ultrasaver")
            || eq_ignore_ascii_case(t, "ultra_saver")
            || eq_ignore_ascii_case(t, "ultra-saver")
        {
            Some(Self::UltraSaver)
        } else if eq_ignore_ascii_case(t, "saver")
            || eq_ignore_ascii_case(t, "batterysaver")
            || eq_ignore_ascii_case(t, "battery_saver")
            || eq_ignore_ascii_case(t, "battery-saver")
        {
            Some(Self::BatterySaver)
        } else if eq_ignore_ascii_case(t, "balanced") {
            Some(Self::Balanced)
        } else if eq_ignore_ascii_case(t, "perf") || eq_ignore_ascii_case(t, "performance") {
            Some(Self::Performance)
        } else if eq_ignore_ascii_case(t, "turbo") {
            Some(Self::Turbo)
        } else {
            None
        }
    }
}

/// Snapshot of system battery, power profile, and thermal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerState {
    pub mode: PowerMode,
    pub battery_pct: u8,
    pub charging: bool,
    pub thermal_throttled: bool,
}

impl PowerState {
    /// Default plugged-in balanced state (100% battery, AC connected, cool).
    pub const fn balanced_ac() -> Self {
        Self {
            mode: PowerMode::Balanced,
            battery_pct: 100,
            charging: true,
            thermal_throttled: false,
        }
    }
}

/// Resulting execution state from evaluating a service against `PowerState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleAction {
    RunFull,
    RunThrottled,
    Paused,
}

impl ThrottleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunFull => "RunFull",
            Self::RunThrottled => "RunThrottled",
            Self::Paused => "Paused",
        }
    }
}

/// Deterministic CPU quota and wake-interval throttling decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottleDecision {
    pub run_state: ThrottleAction,
    pub effective_cpu_quota_pct: u8,
    pub effective_wake_ms: u32,
}

/// Computes the deterministic throttle decision for a `(PowerClass, base_quota, base_wake)` under `state`.
pub fn evaluate_power(
    power_class: PowerClass,
    base_quota_pct: u8,
    base_wake_ms: u32,
    state: PowerState,
) -> ThrottleDecision {
    let clamped_base = if base_quota_pct == 0 {
        1
    } else if base_quota_pct > 100 {
        100
    } else {
        base_quota_pct
    };

    match power_class {
        PowerClass::Critical => ThrottleDecision {
            run_state: ThrottleAction::RunFull,
            effective_cpu_quota_pct: clamped_base,
            effective_wake_ms: base_wake_ms,
        },
        PowerClass::Interactive => {
            let (scale_pct, wake_mult, throttled_by_mode) = match state.mode {
                PowerMode::Balanced | PowerMode::Performance | PowerMode::Turbo => (100u16, 1u32, false),
                PowerMode::BatterySaver => (60, 2, true),
                PowerMode::UltraSaver => (30, 4, true),
            };
            finalize_running(
                clamped_base,
                base_wake_ms,
                scale_pct,
                wake_mult,
                throttled_by_mode,
                state.thermal_throttled,
            )
        }
        PowerClass::Background => {
            if state.mode == PowerMode::UltraSaver || (!state.charging && state.battery_pct < 15) {
                return ThrottleDecision {
                    run_state: ThrottleAction::Paused,
                    effective_cpu_quota_pct: 0,
                    effective_wake_ms: 0,
                };
            }
            let (scale_pct, wake_mult, throttled_by_mode) = match state.mode {
                PowerMode::Turbo => (100u16, 1u32, false),
                PowerMode::Performance => (80, 1, true),
                PowerMode::Balanced => (50, 2, true),
                PowerMode::BatterySaver => (15, 4, true),
                PowerMode::UltraSaver => unreachable!(),
            };
            finalize_running(
                clamped_base,
                base_wake_ms,
                scale_pct,
                wake_mult,
                throttled_by_mode,
                state.thermal_throttled,
            )
        }
        PowerClass::Opportunistic => {
            if !state.charging {
                return ThrottleDecision {
                    run_state: ThrottleAction::Paused,
                    effective_cpu_quota_pct: 0,
                    effective_wake_ms: 0,
                };
            }
            let (scale_pct, wake_mult, throttled_by_mode) = match state.mode {
                PowerMode::Balanced | PowerMode::Performance | PowerMode::Turbo => (100u16, 1u32, false),
                PowerMode::BatterySaver => (50, 2, true),
                PowerMode::UltraSaver => (25, 4, true),
            };
            finalize_running(
                clamped_base,
                base_wake_ms,
                scale_pct,
                wake_mult,
                throttled_by_mode,
                state.thermal_throttled,
            )
        }
    }
}

/// Evaluates throttling for a `ServiceUnit` against `state`.
pub fn evaluate_unit_power(unit: &ServiceUnit, state: PowerState) -> ThrottleDecision {
    evaluate_power(
        unit.power_class,
        unit.cpu_quota_pct,
        unit.wake_interval_ms,
        state,
    )
}

fn finalize_running(
    base_quota_pct: u8,
    base_wake_ms: u32,
    scale_pct: u16,
    wake_mult: u32,
    throttled_by_mode: bool,
    thermal_throttled: bool,
) -> ThrottleDecision {
    let mut quota = ((base_quota_pct as u16) * scale_pct / 100) as u8;
    if quota == 0 {
        quota = 1;
    }
    let mut wake = base_wake_ms.saturating_mul(wake_mult);

    if thermal_throttled {
        quota = (quota / 2).max(1);
        wake = wake.saturating_mul(2);
    }

    let run_state = if throttled_by_mode || thermal_throttled {
        ThrottleAction::RunThrottled
    } else {
        ThrottleAction::RunFull
    };

    ThrottleDecision {
        run_state,
        effective_cpu_quota_pct: quota,
        effective_wake_ms: wake,
    }
}
