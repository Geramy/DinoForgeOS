use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::path::Path;

use crate::model::SystemMetrics;

pub fn collect_system_metrics(db_path: &Path) -> SystemMetrics {
    let (load_1m, load_5m, load_15m) = read_loadavg();
    let (mem_total_kib, mem_used_kib) = read_meminfo();
    let disk_target = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists())
        .unwrap_or_else(|| Path::new("/"));
    let (disk_total_bytes, disk_used_bytes) = read_statvfs(disk_target);

    SystemMetrics {
        load_1m,
        load_5m,
        load_15m,
        mem_total_kib,
        mem_used_kib,
        disk_total_bytes,
        disk_used_bytes,
    }
}

fn read_loadavg() -> (f64, f64, f64) {
    if let Ok(text) = fs::read_to_string("/proc/loadavg") {
        let mut parts = text.split_whitespace();
        let l1 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let l5 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let l15 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        return (l1, l5, l15);
    }

    let mut loads = [0.0f64; 3];
    let count = unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) };
    if count == 3 {
        (loads[0], loads[1], loads[2])
    } else {
        (0.0, 0.0, 0.0)
    }
}

fn read_meminfo() -> (u64, u64) {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        let mut total = None;
        let mut avail = None;
        let mut free = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail = parse_kib(rest);
            } else if let Some(rest) = line.strip_prefix("MemFree:") {
                free = parse_kib(rest);
            }
        }
        if let Some(tot) = total {
            let av = avail.or(free).unwrap_or(0).min(tot);
            return (tot, tot.saturating_sub(av));
        }
    }
    (0, 0)
}

fn parse_kib(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

fn read_statvfs(path: &Path) -> (u64, u64) {
    let Some(path_str) = path.to_str() else {
        return (0, 0);
    };
    let Ok(c_path) = CString::new(path_str) else {
        return (0, 0);
    };
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return (0, 0);
    }
    let stat = unsafe { stat.assume_init() };
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let avail = (stat.f_bavail as u64).saturating_mul(frsize);
    (total, total.saturating_sub(avail))
}
