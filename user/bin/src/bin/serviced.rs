#![no_std]
#![no_main]

//! `/services/serviced` — DinoForgeOS Power-Aware Service Manager & IPC Broker Daemon.
//!
//! Loads declarative `/config/services/*.toml` unit files from DinoFS, resolves the
//! topological startup DAG via `ServiceSupervisor`, enforces battery/thermal throttling
//! policies, tracks crash backoff, and optionally serves live supervision + IPC access
//! control commands over an IPC `Channel` (`--daemon` or `--ticks <N>`).

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use runtime_abi::syscall::CapId;
use runtime_service_mgr::{
    CallerIdentity, DenyReason, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerMode, PowerState,
    ServiceSupervisor, StateTransition, ThrottleAction, parse_hex_sha256, parse_unit_toml,
};
use runtime_syslib::{Channel, Console, File, clock_now_ns, exit, fs, proc, task};

const SYSTEM_PUBLISHER_HEX: &str =
    "d10f0a9e00000000000000000000000000000000000000000000000000000001";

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

fn load_units_from_dinofs(sup: &mut ServiceSupervisor, out: &mut Console) -> usize {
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
        match parse_unit_toml(text) {
            Ok(unit) => {
                if sup.register(unit).is_ok() {
                    loaded += 1;
                }
            }
            Err(e) => {
                let _ = writeln!(out, "[/services/serviced] parse error in {}: {:?}", path, e);
            }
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

fn parse_bool_charging(s: &str) -> bool {
    matches!(s, "1" | "true" | "ac" | "charging" | "yes")
}

fn print_status_table(
    sup: &ServiceSupervisor,
    order: &[usize],
    out: &mut Console,
) {
    let p = sup.power_state();
    let _ = writeln!(
        out,
        "[/services/serviced] units={} power={} battery={}% charging={} thermal={}",
        sup.len(),
        p.mode.as_str(),
        p.battery_pct,
        p.charging,
        p.thermal_throttled
    );
    let _ = writeln!(
        out,
        "  {:<12} {:<14} {:<18} {:<12} {:<6} {:<8} {}",
        "SERVICE", "POWER_CLASS", "VISIBILITY", "STATE", "QUOTA", "WAKE_MS", "AFTER"
    );
    for &idx in order {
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
            "  {:<12} {:<14} {:<18} {:<12} {:>3}%   {:<8} {}",
            svc.unit.name_str(),
            svc.unit.power_class.as_str(),
            svc.unit.visibility.as_str(),
            svc.state.as_str(),
            svc.throttle.effective_cpu_quota_pct,
            svc.throttle.effective_wake_ms,
            dep_str
        );
    }
}

fn handle_ipc_request(
    req: &str,
    sup: &mut ServiceSupervisor,
    broker: &mut IpcBroker,
    resp: &mut SmallBuf<256>,
) -> bool {
    let mut parts = req.trim().split_whitespace();
    match parts.next().unwrap_or("") {
        "LIST" => {
            let mut order = [0usize; MAX_SERVICES];
            let count = sup.compute_start_order(&mut order).unwrap_or(0);
            let _ = write!(resp, "OK count={}", count);
            for &idx in &order[..count] {
                if let Some(svc) = sup.get(idx) {
                    let _ = write!(
                        resp,
                        " {}:{}:{}%",
                        svc.unit.name_str(),
                        svc.state.as_str(),
                        svc.throttle.effective_cpu_quota_pct
                    );
                }
            }
        }
        "STATUS" => {
            let name = parts.next().unwrap_or("");
            if let Some((_, svc)) = sup.find(name) {
                let _ = write!(
                    resp,
                    "OK name={} state={} class={} vis={} quota={}% wake_ms={} crashes={}",
                    svc.unit.name_str(),
                    svc.state.as_str(),
                    svc.unit.power_class.as_str(),
                    svc.unit.visibility.as_str(),
                    svc.throttle.effective_cpu_quota_pct,
                    svc.throttle.effective_wake_ms,
                    svc.crash_count
                );
            } else {
                let _ = write!(resp, "ERR NOT_FOUND");
            }
        }
        "POWER" => {
            let mode = parts
                .next()
                .and_then(PowerMode::parse)
                .unwrap_or(PowerMode::Balanced);
            let battery_pct = parts
                .next()
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(100)
                .min(100);
            let charging = parts.next().map(parse_bool_charging).unwrap_or(true);
            let thermal_throttled = parts
                .next()
                .map(|s| matches!(s, "1" | "true" | "thermal" | "hot"))
                .unwrap_or(false);
            let mut trans = [StateTransition::empty(); MAX_SERVICES];
            let changed = sup.apply_power_state(
                PowerState {
                    mode,
                    battery_pct,
                    charging,
                    thermal_throttled,
                },
                &mut trans,
            );
            let _ = write!(
                resp,
                "OK mode={} battery={}% charging={} thermal={} transitions={}",
                mode.as_str(),
                battery_pct,
                charging,
                thermal_throttled,
                changed
            );
        }
        "POLICY" => {
            let caller_app = parts.next().unwrap_or("");
            let service_name = parts.next().unwrap_or("");
            let caller_uid = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1000);
            let caps = parts.next().and_then(parse_u64_arg).unwrap_or(0xFF);
            let pub_hex = parts.next().unwrap_or(SYSTEM_PUBLISHER_HEX);
            let pub_key = parse_hex_sha256(pub_hex).unwrap_or([0u8; 32]);

            let Some((_, svc)) = sup.find(service_name) else {
                let _ = write!(resp, "ERR SERVICE_NOT_FOUND");
                return false;
            };
            let caller = CallerIdentity::new(caller_app, caller_uid, pub_key, caps);
            match broker.check_access(&caller, &svc.unit) {
                IpcAccessDecision::AllowSamePublisher => {
                    let _ = write!(resp, "OK ALLOW_SAME_PUBLISHER");
                }
                IpcAccessDecision::AllowAlreadyConsented => {
                    let _ = write!(resp, "OK ALLOW_CONSENTED");
                }
                IpcAccessDecision::PromptUser {
                    consent_id,
                    reason,
                    audited_caps,
                } => {
                    let _ = write!(
                        resp,
                        "PROMPT id={} reason={} audited_caps=0x{:x}",
                        consent_id,
                        reason.as_str(),
                        audited_caps
                    );
                }
                IpcAccessDecision::Deny(reason) => {
                    let _ = write!(resp, "DENY {:?}", reason);
                }
            }
        }
        "GRANT" => {
            let id = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if broker.grant_consent(id) {
                let _ = write!(resp, "OK GRANTED {}", id);
            } else {
                let _ = write!(resp, "ERR CONSENT_NOT_FOUND");
            }
        }
        "DENY" => {
            let id = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if broker.deny_consent(id) {
                let _ = write!(resp, "OK DENIED {}", id);
            } else {
                let _ = write!(resp, "ERR CONSENT_NOT_FOUND");
            }
        }
        "REVOKE" => {
            let app = parts.next().unwrap_or("");
            if !app.is_empty() && broker.revoke_app(app) {
                let _ = write!(resp, "OK REVOKED {}", app);
            } else {
                let _ = write!(resp, "ERR REVOKE_FAILED");
            }
        }
        "QUIT" => {
            let _ = write!(resp, "OK BYE");
            return true;
        }
        _ => {
            let _ = write!(resp, "ERR UNKNOWN_CMD");
        }
    }
    false
}

fn run_daemon_loop(
    sup: &mut ServiceSupervisor,
    broker: &mut IpcBroker,
    max_ticks: Option<u32>,
    out: &mut Console,
) -> ! {
    let ch = match Channel::create() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "[/services/serviced] Channel::create err: {}", e);
            exit(1);
        }
    };
    let _ = writeln!(
        out,
        "[/services/serviced] daemon listening on ipc_cap={} managed_units={}",
        ch.cap().0,
        sup.len()
    );

    let mut req_buf = [0u8; 256];
    let mut caps_buf = [CapId(0); 4];
    let mut due = [0usize; MAX_SERVICES];
    let mut ticks = 0u32;

    loop {
        if let Ok(n) = ch.recv(&mut req_buf, &mut caps_buf)
            && n > 0
        {
            let req = core::str::from_utf8(&req_buf[..n]).unwrap_or("");
            let mut resp = SmallBuf::<256>::new();
            let should_quit = handle_ipc_request(req, sup, broker, &mut resp);
            let _ = ch.send(resp.as_str().as_bytes(), &[]);
            if should_quit {
                let _ = ch.close();
                exit(0);
            }
        }

        let now_ms = clock_now_ns() / 1_000_000;
        let restart_count = sup.due_restarts(now_ms, &mut due);
        for &idx in &due[..restart_count] {
            let _ = sup.mark_starting(idx);
        }

        ticks = ticks.saturating_add(1);
        if let Some(limit) = max_ticks
            && ticks >= limit
        {
            let _ = ch.close();
            exit(0);
        }

        let _ = task::sleep_ns(10_000_000);
        let _ = task::yield_now();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 256];
    let alen = proc::get_args(&mut arg_buf);
    let raw_args = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();

    let mut daemon_mode = false;
    let mut spawn_units = false;
    let mut max_ticks: Option<u32> = None;
    let mut power = PowerState::balanced_ac();

    let mut iter = raw_args.split_whitespace();
    while let Some(tok) = iter.next() {
        match tok {
            "--daemon" => daemon_mode = true,
            "--spawn" => spawn_units = true,
            "--ticks" => {
                if let Some(v) = iter.next().and_then(|s| s.parse::<u32>().ok()) {
                    daemon_mode = true;
                    max_ticks = Some(v);
                }
            }
            "--power" => {
                if let Some(m) = iter.next().and_then(PowerMode::parse) {
                    power.mode = m;
                }
            }
            "--battery" => {
                if let Some(b) = iter.next().and_then(|s| s.parse::<u8>().ok()) {
                    power.battery_pct = b.min(100);
                }
            }
            "--on-battery" => power.charging = false,
            "--thermal" => power.thermal_throttled = true,
            _ => {}
        }
    }

    let mut sup = ServiceSupervisor::new();
    let loaded = load_units_from_dinofs(&mut sup, &mut out);
    if loaded == 0 {
        let _ = writeln!(out, "[/services/serviced] no units found in /config/services/");
        exit(0);
    }

    let mut order = [0usize; MAX_SERVICES];
    let count = match sup.compute_start_order(&mut order) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "[/services/serviced] DAG error: {:?}", e);
            exit(1);
        }
    };

    let mut trans = [StateTransition::empty(); MAX_SERVICES];
    let _ = sup.apply_power_state(power, &mut trans);

    // Initialize ordered unit states (and optionally spawn children if `--spawn` was given)
    let mut next_synthetic_pid = 100u32;
    for &idx in &order[..count] {
        let Some(svc) = sup.get(idx) else {
            continue;
        };
        let decision = svc.throttle;
        if decision.run_state == ThrottleAction::Paused {
            let _ = sup.mark_starting(idx);
            continue;
        }
        if spawn_units {
            let exec_path = svc.unit.exec_str();
            let mut path_copy = SmallBuf::<64>::new();
            let _ = path_copy.write_str(exec_path.trim_start_matches('/'));
            let _ = sup.mark_starting(idx);
            match proc::spawn(path_copy.as_str(), "--daemon") {
                Ok(pid) if pid >= 0 => {
                    let _ = sup.mark_running(idx, pid as u32);
                }
                _ => {
                    let _ = sup.mark_running(idx, next_synthetic_pid);
                    let _ = sup.on_child_exit(next_synthetic_pid, -1, clock_now_ns() / 1_000_000);
                    next_synthetic_pid += 1;
                }
            }
        } else {
            let _ = sup.mark_running(idx, next_synthetic_pid);
            next_synthetic_pid += 1;
        }
    }

    print_status_table(&sup, &order[..count], &mut out);

    let mut broker = IpcBroker::new();
    // Demonstrate fail-closed zero-trust IPC check summary on boot
    if let Some((_, svc)) = sup.find("userd") {
        let probe = CallerIdentity::new("untrusted.app", 1000, [0xAA; 32], 0xFF);
        let denied_ok = matches!(
            broker.check_access(&probe, &svc.unit),
            IpcAccessDecision::Deny(DenyReason::SystemOnly)
        );
        let _ = writeln!(
            out,
            "[/services/serviced] dag_order_ok=true ipc_broker_active=true system_only_enforced={}",
            denied_ok
        );
    }

    if daemon_mode {
        run_daemon_loop(&mut sup, &mut broker, max_ticks, &mut out);
    }

    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
