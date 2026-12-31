use core::fmt::Write;
use runtime_abi::syscall::SyscallNr;
use runtime_service_mgr::{
    ServiceSupervisor, default_sessiond_unit, default_sshd_unit, default_userd_unit,
    parse_unit_toml,
};
use runtime_syslib::{Console, File, SpawnExDesc, fs, proc, syscall6};

use crate::ssh_mgr::check_sshd_consent_granted;
use crate::util::SmallBuf;

fn list_services_dir(out_buf: &mut [u8; 4096]) -> usize {
    let dir = "/config/services";
    let r = unsafe {
        syscall6(
            SyscallNr::FsList,
            out_buf.as_mut_ptr() as u64,
            out_buf.len() as u64,
            dir.as_ptr() as u64,
            dir.len() as u64,
            0,
            0,
        )
    };
    if r > 0 {
        return (r as usize).min(out_buf.len());
    }
    fs::list(out_buf).unwrap_or(0)
}

fn try_register_unit_file(sup: &mut ServiceSupervisor, path: &str, out: &mut Console) -> bool {
    let mut raw = [0u8; 1024];
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(rn) = file.read(&mut raw, 0) else {
        return false;
    };
    let text = core::str::from_utf8(&raw[..rn]).unwrap_or("");
    match parse_unit_toml(text) {
        Ok(unit) => {
            if sup.find(unit.name_str()).is_some() {
                return false;
            }
            sup.register(unit).is_ok()
        }
        Err(e) => {
            let _ = writeln!(out, "[/services/serviced] parse error in {}: {:?}", path, e);
            false
        }
    }
}

pub fn load_units_from_dinofs(sup: &mut ServiceSupervisor, out: &mut Console) -> usize {
    let mut list_buf = [0u8; 4096];
    let n = list_services_dir(&mut list_buf);
    let listing = core::str::from_utf8(&list_buf[..n]).unwrap_or("");
    let mut loaded = 0usize;

    for line in listing.lines() {
        let entry = line.trim().trim_start_matches('/').trim_end_matches('/');
        if !entry.ends_with(".toml") {
            continue;
        }
        let mut path_buf = SmallBuf::<96>::new();
        if entry.starts_with("config/services/") {
            let _ = path_buf.write_str(entry);
        } else if !entry.contains('/') {
            let _ = write!(path_buf, "config/services/{}", entry);
        } else {
            continue;
        }
        if try_register_unit_file(sup, path_buf.as_str(), out) {
            loaded += 1;
        }
    }
    for fallback in [
        "config/services/userd.toml",
        "config/services/sessiond.toml",
        "config/services/indexer.toml",
        "config/services/cloudsync.toml",
        "config/services/sshd.toml",
    ] {
        if try_register_unit_file(sup, fallback, out) {
            loaded += 1;
        }
    }
    if sup.find("userd").is_none() && sup.register(default_userd_unit()).is_ok() {
        loaded += 1;
    }
    if sup.find("sessiond").is_none() && sup.register(default_sessiond_unit()).is_ok() {
        loaded += 1;
    }
    if sup.find_by_name_or_id("sshd").is_none() && sup.register(default_sshd_unit()).is_ok() {
        loaded += 1;
    }
    loaded
}

pub fn spawn_unit_process(sup: &mut ServiceSupervisor, idx: usize) -> Result<u32, isize> {
    let Some(svc) = sup.get(idx) else {
        return Err(-2);
    };
    if !svc.enabled {
        return Err(-1);
    }
    if svc.unit.name_str() == "sshd" && !check_sshd_consent_granted().0 {
        return Err(-13);
    }
    let exec_str = svc.unit.exec_str();
    let mut path_copy = SmallBuf::<64>::new();
    let _ = path_copy.write_str(exec_str);
    let mut argv_buf = [0u8; 256];
    let pb = exec_str.as_bytes();
    if pb.len() + 1 > argv_buf.len() {
        return Err(-22);
    }
    argv_buf[..pb.len()].copy_from_slice(pb);
    argv_buf[pb.len()] = 0;
    let mut w = pb.len() + 1;
    for a in 0..svc.unit.arg_count() {
        if let Some(arg) = svc.unit.arg_str(a) {
            let ab = arg.as_bytes();
            if w + ab.len() + 1 > argv_buf.len() {
                break;
            }
            argv_buf[w..w + ab.len()].copy_from_slice(ab);
            w += ab.len();
            argv_buf[w] = 0;
            w += 1;
        }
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
    let pid = proc::spawn_ex(&desc).map_err(|e| e as isize)? as u32;
    let _ = sup.mark_running(idx, pid);
    Ok(pid)
}

pub fn print_status_table(sup: &ServiceSupervisor, order: &[usize], out: &mut Console) {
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
        let dep_str = if deps.as_str().is_empty() { "-" } else { deps.as_str() };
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
