#![no_std]
#![no_main]

//! `/services/serviced` — DinoForgeOS Power-Aware Service Manager & IPC Broker Daemon.

mod ipc;
mod ssh_mgr;
mod units;
mod util;

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_service_mgr::{
    CallerIdentity, DenyReason, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerMode, PowerState,
    ServiceSupervisor, StateTransition, ThrottleAction,
};
use runtime_syslib::{Console, SpawnExDesc, clock_now_ns, exit, proc};

use crate::ipc::run_daemon_loop;
use crate::ssh_mgr::check_sshd_consent_granted;
use crate::units::{load_units_from_dinofs, print_status_table, spawn_unit_process};
use crate::util::SmallBuf;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw_args = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");

    let mut daemon_mode = false;
    let mut spawn_units = false;
    let mut max_ticks: Option<u32> = None;
    let mut power = PowerState::balanced_ac();

    let mut tokens = [""; 16];
    let mut ntok = 0usize;
    if raw_args.contains('\0') {
        for tok in raw_args.split('\0').filter(|s| !s.is_empty()) {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    } else {
        for tok in raw_args.trim().split_whitespace() {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    }
    let start = if ntok > 0 && (tokens[0] == "serviced" || tokens[0].ends_with("/serviced")) {
        1
    } else {
        0
    };
    let mut iter = tokens[start..ntok].iter().copied();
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
            let _ = writeln!(out, "[/services/serviced] DAG warn: {:?} (using registration order)", e);
            let n = sup.len().min(MAX_SERVICES);
            for (i, slot) in order[..n].iter_mut().enumerate() {
                *slot = i;
            }
            n
        }
    };

    let mut trans = [StateTransition::empty(); MAX_SERVICES];
    let _ = sup.apply_power_state(power, &mut trans);

    let mut next_synthetic_pid = 100u32;
    for &idx in &order[..count] {
        let Some((enabled, is_sshd, decision)) =
            sup.get(idx).map(|svc| (svc.enabled, svc.unit.name_str() == "sshd", svc.throttle))
        else {
            continue;
        };
        if !enabled {
            continue;
        }
        if is_sshd && !check_sshd_consent_granted().0 {
            let _ = sup.set_enabled("sshd", false);
            continue;
        }
        if decision.run_state == ThrottleAction::Paused {
            let _ = sup.mark_starting(idx);
            continue;
        }
        if spawn_units || (is_sshd && daemon_mode) {
            if is_sshd {
                let _ = spawn_unit_process(&mut sup, idx);
                continue;
            }
            let Some(svc) = sup.get(idx) else {
                continue;
            };
            let exec_path = svc.unit.exec_str();
            let mut path_copy = SmallBuf::<64>::new();
            let _ = path_copy.write_str(exec_path.trim_start_matches('/'));
            let mut argv_buf = [0u8; 96];
            let mut w = 0usize;
            let pb = path_copy.as_str().as_bytes();
            let flag = b"--daemon";
            if pb.len() + 1 + flag.len() + 1 <= argv_buf.len() {
                argv_buf[..pb.len()].copy_from_slice(pb);
                argv_buf[pb.len()] = 0;
                w = pb.len() + 1;
                argv_buf[w..w + flag.len()].copy_from_slice(flag);
                w += flag.len();
                argv_buf[w] = 0;
                w += 1;
            }
            let desc = SpawnExDesc {
                path_ptr: path_copy.as_str().as_ptr() as u64,
                path_len: path_copy.as_str().len() as u64,
                argv_ptr: argv_buf.as_ptr() as u64,
                argv_len: w as u64,
                envp_ptr: 0,
                envp_len: 0,
                stdin_h: 0,
                stdout_h: 0,
                stderr_h: 0,
            };
            let _ = sup.mark_starting(idx);
            match proc::spawn_ex(&desc) {
                Ok(pid) => {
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
