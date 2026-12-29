use core::fmt::Write;
use runtime_abi::syscall::{
    AF_UNIX, CapId, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SyscallNr,
};
use runtime_service_mgr::{
    CallerIdentity, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerMode, PowerState,
    ServiceSupervisor, StateTransition, parse_hex_sha256,
};
use runtime_syslib::{Channel, Console, clock_now_ns, exit, fs, net, proc, syscall6, task};

use crate::ssh_mgr::{
    check_sshd_consent_granted, persist_sshd_unit_enabled, read_sshd_fingerprint,
};
use crate::units::spawn_unit_process;
use crate::util::{SmallBuf, parse_bool_charging, parse_u64_arg};

const SERVICED_SOCKET_PATH: &str = "/run/serviced.sock";
const SYSTEM_PUBLISHER_HEX: &str =
    "d10f0a9e00000000000000000000000000000000000000000000000000000001";

fn unix_socket_create(flags: u32) -> Result<CapId, isize> {
    let r = unsafe { syscall6(SyscallNr::NetSocket, AF_UNIX as u64, flags as u64, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

fn close_cap(cap: CapId) {
    unsafe {
        let _ = syscall6(SyscallNr::FsClose, cap.0 as u64, 0, 0, 0, 0, 0);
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
            if let Some((_, svc)) = sup.find_by_name_or_id(name) {
                let is_ssh = svc.unit.name_str() == "sshd";
                let (consent, mode) =
                    if is_ssh { check_sshd_consent_granted() } else { (true, "-") };
                let mut fp = SmallBuf::<64>::new();
                if is_ssh {
                    read_sshd_fingerprint(&mut fp);
                } else {
                    let _ = fp.write_str("-");
                }
                let _ = write!(
                    resp,
                    "OK name={} unit={} enabled={} state={} pid={} class={} vis={} quota={}% wake_ms={} crashes={} consent={} mode={} fp={}",
                    svc.unit.name_str(),
                    svc.unit.service_id_str(),
                    svc.enabled,
                    svc.state.as_str(),
                    svc.state.pid().unwrap_or(0),
                    svc.unit.power_class.as_str(),
                    svc.unit.visibility.as_str(),
                    svc.throttle.effective_cpu_quota_pct,
                    svc.throttle.effective_wake_ms,
                    svc.crash_count,
                    if consent { "granted" } else { "denied" },
                    mode,
                    fp.as_str()
                );
            } else {
                let _ = write!(resp, "ERR NOT_FOUND");
            }
        }
        "ENABLE" => {
            let name = parts.next().unwrap_or("");
            let Some((idx, svc)) = sup.find_by_name_or_id(name) else {
                let _ = write!(resp, "ERR NOT_FOUND");
                return false;
            };
            let is_ssh = svc.unit.name_str() == "sshd";
            if is_ssh && !check_sshd_consent_granted().0 {
                let _ = write!(resp, "ERR CONSENT_REQUIRED");
                return false;
            }
            let already_pid = svc.state.pid();
            let _ = sup.set_enabled(name, true);
            if is_ssh {
                persist_sshd_unit_enabled(true);
            }
            let pid = if let Some(p) = already_pid {
                let _ = sup.mark_running(idx, p);
                p
            } else {
                spawn_unit_process(sup, idx).unwrap_or(0)
            };
            let mut fp = SmallBuf::<64>::new();
            if is_ssh {
                read_sshd_fingerprint(&mut fp);
            } else {
                let _ = fp.write_str("-");
            }
            let _ = write!(resp, "OK ENABLED {} pid={} fp={}", name, pid, fp.as_str());
        }
        "DISABLE" => {
            let name = parts.next().unwrap_or("");
            let Some((_, svc)) = sup.find_by_name_or_id(name) else {
                let _ = write!(resp, "ERR NOT_FOUND");
                return false;
            };
            let is_ssh = svc.unit.name_str() == "sshd";
            if let Some(pid) = svc.state.pid() {
                let _ = proc::kill_signal(pid, 0, 15);
            }
            let _ = sup.set_enabled(name, false);
            if is_ssh {
                persist_sshd_unit_enabled(false);
            }
            let _ = write!(resp, "OK DISABLED {}", name);
        }
        "POWER" => {
            let mode = parts.next().and_then(PowerMode::parse).unwrap_or(PowerMode::Balanced);
            let battery_pct =
                parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(100).min(100);
            let charging = parts.next().map(parse_bool_charging).unwrap_or(true);
            let thermal_throttled =
                parts.next().map(|s| matches!(s, "1" | "true" | "thermal" | "hot")).unwrap_or(false);
            let mut trans = [StateTransition::empty(); MAX_SERVICES];
            let changed = sup.apply_power_state(
                PowerState { mode, battery_pct, charging, thermal_throttled },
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
            let caller_uid = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(1000);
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
                IpcAccessDecision::PromptUser { consent_id, reason, audited_caps } => {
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

pub fn run_daemon_loop(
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
    let _ = fs::mkdir("run");
    let sock_srv = unix_socket_create(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC).ok();
    let sock_bound = if let Some(srv) = sock_srv {
        if net::bind(srv, SERVICED_SOCKET_PATH.as_bytes()).is_ok() && net::listen(srv, 16).is_ok() {
            true
        } else {
            close_cap(srv);
            false
        }
    } else {
        false
    };
    let _ = writeln!(
        out,
        "[/services/serviced] daemon listening on ipc_cap={} sock={}({}) managed_units={}",
        ch.cap().0,
        SERVICED_SOCKET_PATH,
        sock_bound,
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
                if sock_bound && let Some(srv) = sock_srv {
                    close_cap(srv);
                }
                let _ = ch.close();
                exit(0);
            }
        }

        if sock_bound && let Some(srv) = sock_srv {
            while let Ok(cli_cap) = net::accept(srv, None, None, SOCK_NONBLOCK | SOCK_CLOEXEC) {
                let cli = net::Socket::from_raw(cli_cap);
                let mut sbuf = [0u8; 256];
                let mut got = 0usize;
                for attempt in 0..100 {
                    match cli.recv(&mut sbuf) {
                        Ok(n) if n > 0 => {
                            got = n;
                            break;
                        }
                        Err(-11) => {
                            if attempt >= 4 {
                                let _ = task::sleep_ns(1_000_000);
                            }
                            let _ = task::yield_now();
                        }
                        _ => break,
                    }
                }
                if got > 0 {
                    let req_all = core::str::from_utf8(&sbuf[..got]).unwrap_or("");
                    for line in req_all.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let mut resp = SmallBuf::<256>::new();
                        let should_quit = handle_ipc_request(line, sup, broker, &mut resp);
                        let _ = resp.write_str("\n");
                        for _ in 0..50 {
                            match cli.send(resp.as_str().as_bytes()) {
                                Err(-11) => {
                                    let _ = task::sleep_ns(1_000_000);
                                    let _ = task::yield_now();
                                }
                                _ => break,
                            }
                        }
                        if should_quit {
                            let _ = cli.close();
                            close_cap(srv);
                            let _ = ch.close();
                            exit(0);
                        }
                    }
                }
                let _ = cli.close();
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
            if sock_bound && let Some(srv) = sock_srv {
                close_cap(srv);
            }
            let _ = ch.close();
            exit(0);
        }

        let _ = task::sleep_ns(10_000_000);
        let _ = task::yield_now();
    }
}
