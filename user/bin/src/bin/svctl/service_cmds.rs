use core::fmt::Write;
use runtime_service_mgr::{
    CallerIdentity, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerMode, PowerState,
    ServiceSupervisor, StateTransition, parse_hex_sha256,
};
use runtime_syslib::Console;

use crate::util::SmallBuf;

const SYSTEM_PUBLISHER_HEX: &str =
    "d10f0a9e00000000000000000000000000000000000000000000000000000001";
const THIRDPARTY_PUBLISHER_HEX: &str =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn parse_u64_arg(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn cmd_list(sup: &ServiceSupervisor, out: &mut Console) -> i32 {
    let mut order = [0usize; MAX_SERVICES];
    let count = match sup.compute_start_order(&mut order) {
        Ok(c) => c,
        Err(_) => {
            let n = sup.len().min(MAX_SERVICES);
            for (i, slot) in order[..n].iter_mut().enumerate() {
                *slot = i;
            }
            n
        }
    };
    let _ = writeln!(
        out,
        "{:<4} {:<12} {:<14} {:<18} {:<11} {:<6} {:<8} {}",
        "ORD", "SERVICE", "POWER_CLASS", "VISIBILITY", "RESTART", "QUOTA", "WAKE_MS", "AFTER"
    );
    for (pos, &idx) in order[..count].iter().enumerate() {
        let Some(svc) = sup.get(idx) else {
            continue;
        };
        let mut deps = SmallBuf::<64>::new();
        for d in 0..svc.unit.dep_count() {
            if d > 0 {
                let _ = deps.write_str(",");
            }
            if let Some(name) = svc.unit.dep_str(d) {
                let _ = deps.write_str(name);
            }
        }
        let dep_str = if deps.as_str().is_empty() { "-" } else { deps.as_str() };
        let _ = writeln!(
            out,
            "{:<4} {:<12} {:<14} {:<18} {:<11} {:>3}%   {:<8} {}",
            pos + 1,
            svc.unit.name_str(),
            svc.unit.power_class.as_str(),
            svc.unit.visibility.as_str(),
            svc.unit.restart_policy.as_str(),
            svc.throttle.effective_cpu_quota_pct,
            svc.throttle.effective_wake_ms,
            dep_str
        );
    }
    0
}

pub fn cmd_status(sup: &ServiceSupervisor, name: &str, out: &mut Console) -> i32 {
    let Some((_, svc)) = sup.find(name) else {
        let _ = writeln!(out, "svctl: service '{}' not found", name);
        return 1;
    };
    let u = &svc.unit;
    let _ = writeln!(out, "Service:        {}", u.name_str());
    let _ = writeln!(out, "Exec:           {}", u.exec_str());
    let _ = writeln!(out, "Owner UID:      {}", u.owner_uid);
    let _ = writeln!(out, "Power Class:    {}", u.power_class.as_str());
    let _ = writeln!(out, "Restart Policy: {}", u.restart_policy.as_str());
    let _ = writeln!(out, "Visibility:     {}", u.visibility.as_str());
    let _ = writeln!(out, "Required Caps:  0x{:x}", u.required_caps);
    let _ = writeln!(out, "Base Quota:     {}% (wake {} ms)", u.cpu_quota_pct, u.wake_interval_ms);
    let _ = writeln!(
        out,
        "Effective:      {} ({}%, wake {} ms)",
        svc.throttle.run_state.as_str(),
        svc.throttle.effective_cpu_quota_pct,
        svc.throttle.effective_wake_ms
    );
    let _ = write!(out, "Publisher Key:  ");
    for b in &u.publisher_key_sha256[..8] {
        let _ = write!(out, "{:02x}", b);
    }
    let _ = writeln!(out, "...");
    let _ = write!(out, "Dependencies:   ");
    if u.dep_count() == 0 {
        let _ = writeln!(out, "(none)");
    } else {
        for d in 0..u.dep_count() {
            if d > 0 {
                let _ = write!(out, ", ");
            }
            if let Some(dep) = u.dep_str(d) {
                let _ = write!(out, "{}", dep);
            }
        }
        let _ = writeln!(out);
    }
    0
}

pub fn cmd_power(
    sup: &mut ServiceSupervisor,
    mode_arg: &str,
    batt_arg: Option<&str>,
    chg_arg: Option<&str>,
    therm_arg: Option<&str>,
    out: &mut Console,
) -> i32 {
    let Some(mode) = PowerMode::parse(mode_arg) else {
        let _ = writeln!(
            out,
            "svctl: invalid power mode '{}' (expected ultra|saver|balanced|perf|turbo)",
            mode_arg
        );
        return 1;
    };
    let battery_pct = batt_arg.and_then(|s| s.parse::<u8>().ok()).unwrap_or(50).min(100);
    let charging = match chg_arg {
        Some(s) => matches!(s, "1" | "true" | "charging" | "ac" | "yes"),
        None => matches!(mode, PowerMode::Performance | PowerMode::Turbo),
    };
    let thermal_throttled =
        matches!(therm_arg, Some("1" | "true" | "thermal" | "throttled" | "hot"));
    let state = PowerState { mode, battery_pct, charging, thermal_throttled };

    let mut order = [0usize; MAX_SERVICES];
    let count = match sup.compute_start_order(&mut order) {
        Ok(c) => c,
        Err(_) => {
            let n = sup.len().min(MAX_SERVICES);
            for (i, slot) in order[..n].iter_mut().enumerate() {
                *slot = i;
            }
            n
        }
    };
    for (i, &idx) in order[..count].iter().enumerate() {
        let _ = sup.mark_running(idx, 100 + i as u32);
    }
    let mut trans = [StateTransition::empty(); MAX_SERVICES];
    let _ = sup.apply_power_state(state, &mut trans);

    let _ = writeln!(
        out,
        "Power Throttle Table (mode={}, battery={}%, charging={}, thermal={})",
        state.mode.as_str(),
        state.battery_pct,
        state.charging,
        state.thermal_throttled
    );
    let _ = writeln!(
        out,
        "{:<12} {:<14} {:<13} {:<12} {:<8} {}",
        "SERVICE", "POWER_CLASS", "ACTION", "STATE", "QUOTA", "WAKE_MS"
    );
    for &idx in &order[..count] {
        let Some(svc) = sup.get(idx) else {
            continue;
        };
        let _ = writeln!(
            out,
            "{:<12} {:<14} {:<13} {:<12} {:>3}%     {}",
            svc.unit.name_str(),
            svc.unit.power_class.as_str(),
            svc.throttle.run_state.as_str(),
            svc.state.as_str(),
            svc.throttle.effective_cpu_quota_pct,
            svc.throttle.effective_wake_ms
        );
    }
    0
}

pub fn cmd_policy(
    sup: &ServiceSupervisor,
    caller_name: &str,
    service_name: &str,
    uid_arg: Option<&str>,
    caps_arg: Option<&str>,
    pub_arg: Option<&str>,
    out: &mut Console,
) -> i32 {
    let Some((_, svc)) = sup.find(service_name) else {
        let _ = writeln!(out, "svctl: service '{}' not found", service_name);
        return 1;
    };

    let is_system_alias = matches!(caller_name, "system" | "userd" | "sessiond" | "serviced");
    let default_uid = if is_system_alias { 0 } else { 1000 };
    let uid = uid_arg.and_then(|s| s.parse::<u32>().ok()).unwrap_or(default_uid);
    let audited_caps = caps_arg.and_then(parse_u64_arg).unwrap_or(0xFF);
    let pub_hex = match pub_arg {
        Some("system") => SYSTEM_PUBLISHER_HEX,
        Some("thirdparty") => THIRDPARTY_PUBLISHER_HEX,
        Some(raw) => raw,
        None => {
            if is_system_alias || caller_name.starts_with("dinoforge.") {
                SYSTEM_PUBLISHER_HEX
            } else {
                THIRDPARTY_PUBLISHER_HEX
            }
        }
    };
    let Ok(pub_key) = parse_hex_sha256(pub_hex) else {
        let _ = writeln!(out, "svctl: invalid 64-char hex publisher SHA-256");
        return 1;
    };

    let caller = CallerIdentity::new(caller_name, uid, pub_key, audited_caps);
    let mut broker = IpcBroker::new();
    let decision = broker.check_access(&caller, &svc.unit);

    let _ = writeln!(
        out,
        "IPC Policy Evaluation: caller='{}' (uid={}, caps=0x{:x}) -> service='{}' (uid={}, vis={}, req_caps=0x{:x})",
        caller.app_id_str(),
        caller.uid,
        caller.audited_caps,
        svc.unit.name_str(),
        svc.unit.owner_uid,
        svc.unit.visibility.as_str(),
        svc.unit.required_caps
    );
    match decision {
        IpcAccessDecision::AllowSamePublisher => {
            let _ = writeln!(out, "Decision: ALLOW (SamePublisher constant-time fast-path)");
        }
        IpcAccessDecision::AllowAlreadyConsented => {
            let _ = writeln!(out, "Decision: ALLOW (AlreadyConsented)");
        }
        IpcAccessDecision::PromptUser { consent_id, reason, audited_caps } => {
            let _ = writeln!(
                out,
                "Decision: PROMPT_USER (consent_id={}, reason={}, audited_caps=0x{:x}, pending_queue={})",
                consent_id,
                reason.as_str(),
                audited_caps,
                broker.pending_count()
            );
        }
        IpcAccessDecision::Deny(reason) => {
            let _ = writeln!(out, "Decision: DENY ({:?})", reason);
        }
    }
    0
}
