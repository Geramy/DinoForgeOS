#![no_std]
#![no_main]

//! `/bin/svctl` — DinoForgeOS Service Manager & IPC Policy Control Utility.
//!
//! Commands:
//!   svctl list
//!   svctl status <name>
//!   svctl power <ultra|saver|balanced|perf|turbo> [battery_pct] [charging|battery] [thermal]
//!   svctl policy <caller> <service> [uid] [caps_hex] [pub_hex]

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use runtime_service_mgr::{
    CallerIdentity, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerMode, PowerState,
    ServiceSupervisor, StateTransition, parse_hex_sha256, parse_unit_toml,
};
use runtime_syslib::{Console, File, exit, fs, proc};

const SYSTEM_PUBLISHER_HEX: &str =
    "d10f0a9e00000000000000000000000000000000000000000000000000000001";
const THIRDPARTY_PUBLISHER_HEX: &str =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct SmallBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> SmallBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for SmallBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn print_usage(out: &mut Console) {
    let _ = writeln!(out, "DinoForgeOS Service Control (/bin/svctl)");
    let _ = writeln!(out, "usage:");
    let _ = writeln!(out, "  svctl list");
    let _ = writeln!(out, "  svctl status <name>");
    let _ = writeln!(
        out,
        "  svctl power <ultra|saver|balanced|perf|turbo> [battery_pct] [charging|battery] [thermal]"
    );
    let _ = writeln!(
        out,
        "  svctl policy <caller> <service> [caller_uid] [caps_hex] [pub_key_hex]"
    );
}

fn load_units(sup: &mut ServiceSupervisor) -> usize {
    let mut list_buf = [0u8; 2048];
    let Ok(n) = fs::list(&mut list_buf) else {
        return 0;
    };
    let listing = core::str::from_utf8(&list_buf[..n]).unwrap_or("");
    let mut loaded = 0usize;
    let mut raw = [0u8; 1024];

    for line in listing.lines() {
        let path = line.trim().trim_start_matches('/');
        if !path.starts_with("config/services/") || !path.ends_with(".toml") {
            continue;
        }
        let Ok(file) = File::open(path) else {
            continue;
        };
        let Ok(rn) = file.read(&mut raw, 0) else {
            continue;
        };
        let text = core::str::from_utf8(&raw[..rn]).unwrap_or("");
        if let Ok(unit) = parse_unit_toml(text)
            && sup.register(unit).is_ok()
        {
            loaded += 1;
        }
    }
    loaded
}

fn parse_u64_arg(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn cmd_list(sup: &ServiceSupervisor, out: &mut Console) -> i32 {
    let mut order = [0usize; MAX_SERVICES];
    let count = match sup.compute_start_order(&mut order) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "svctl: DAG error: {:?}", e);
            return 1;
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
        let dep_str = if deps.as_str().is_empty() {
            "-"
        } else {
            deps.as_str()
        };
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

fn cmd_status(sup: &ServiceSupervisor, name: &str, out: &mut Console) -> i32 {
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
    let _ = writeln!(
        out,
        "Base Quota:     {}% (wake {} ms)",
        u.cpu_quota_pct, u.wake_interval_ms
    );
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

fn cmd_power(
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
    let battery_pct = batt_arg
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(50)
        .min(100);
    let charging = match chg_arg {
        Some(s) => matches!(s, "1" | "true" | "charging" | "ac" | "yes"),
        None => matches!(mode, PowerMode::Performance | PowerMode::Turbo),
    };
    let thermal_throttled = matches!(
        therm_arg,
        Some("1" | "true" | "thermal" | "throttled" | "hot")
    );

    let state = PowerState {
        mode,
        battery_pct,
        charging,
        thermal_throttled,
    };

    let mut order = [0usize; MAX_SERVICES];
    let count = sup.compute_start_order(&mut order).unwrap_or(sup.len());
    // Seed active PIDs so transitions show Running <-> Throttled <-> PausedPower cleanly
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

fn cmd_policy(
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
    let uid = uid_arg
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(default_uid);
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
        IpcAccessDecision::PromptUser {
            consent_id,
            reason,
            audited_caps,
        } => {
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

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 256];
    let alen = proc::get_args(&mut arg_buf);
    let raw_args = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();

    let mut args = [""; 8];
    let mut argc = 0usize;
    for tok in raw_args.split_whitespace() {
        if argc < args.len() {
            args[argc] = tok;
            argc += 1;
        }
    }

    if argc == 0 || args[0] == "-h" || args[0] == "--help" {
        print_usage(&mut out);
        exit(0);
    }

    let mut sup = ServiceSupervisor::new();
    let loaded = load_units(&mut sup);
    if loaded == 0 {
        let _ = writeln!(out, "svctl: no service units found in /config/services/");
        exit(1);
    }

    let code = match args[0] {
        "list" => cmd_list(&sup, &mut out),
        "status" => {
            if argc < 2 {
                let _ = writeln!(out, "svctl: usage: svctl status <name>");
                1
            } else {
                cmd_status(&sup, args[1], &mut out)
            }
        }
        "power" => {
            if argc < 2 {
                let _ = writeln!(
                    out,
                    "svctl: usage: svctl power <ultra|saver|balanced|perf|turbo> [battery_pct] [charging|battery] [thermal]"
                );
                1
            } else {
                let batt = if argc > 2 { Some(args[2]) } else { None };
                let chg = if argc > 3 { Some(args[3]) } else { None };
                let therm = if argc > 4 { Some(args[4]) } else { None };
                cmd_power(&mut sup, args[1], batt, chg, therm, &mut out)
            }
        }
        "policy" => {
            if argc < 3 {
                let _ = writeln!(
                    out,
                    "svctl: usage: svctl policy <caller> <service> [uid] [caps_hex] [pub_hex]"
                );
                1
            } else {
                let uid = if argc > 3 { Some(args[3]) } else { None };
                let caps = if argc > 4 { Some(args[4]) } else { None };
                let pub_hex = if argc > 5 { Some(args[5]) } else { None };
                cmd_policy(&sup, args[1], args[2], uid, caps, pub_hex, &mut out)
            }
        }
        other => {
            let _ = writeln!(out, "svctl: unknown subcommand '{}'", other);
            print_usage(&mut out);
            1
        }
    };

    exit(code)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
