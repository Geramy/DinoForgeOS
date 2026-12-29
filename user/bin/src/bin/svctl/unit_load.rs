use core::fmt::Write;
use runtime_abi::syscall::{AF_UNIX, CapId, SOCK_CLOEXEC, SOCK_STREAM, SyscallNr};
use runtime_service_mgr::{
    ServiceSupervisor, default_sshd_unit, default_userd_unit, parse_unit_toml,
};
use runtime_syslib::{File, fs, net, syscall6, task};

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

fn try_register_unit_file(sup: &mut ServiceSupervisor, path: &str) -> bool {
    let mut raw = [0u8; 1024];
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(rn) = file.read(&mut raw, 0) else {
        return false;
    };
    let text = core::str::from_utf8(&raw[..rn]).unwrap_or("");
    if let Ok(unit) = parse_unit_toml(text)
        && sup.find(unit.name_str()).is_none()
    {
        return sup.register(unit).is_ok();
    }
    false
}

pub fn load_units(sup: &mut ServiceSupervisor) -> usize {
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
        if try_register_unit_file(sup, path_buf.as_str()) {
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
        if try_register_unit_file(sup, fallback) {
            loaded += 1;
        }
    }
    if sup.find("userd").is_none() && sup.register(default_userd_unit()).is_ok() {
        loaded += 1;
    }
    if sup.find_by_name_or_id("sshd").is_none() && sup.register(default_sshd_unit()).is_ok() {
        loaded += 1;
    }
    loaded
}

pub fn unix_roundtrip(sock_path: &str, req: &str, out_buf: &mut [u8; 256]) -> Option<usize> {
    let r = unsafe {
        syscall6(
            SyscallNr::NetSocket,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_CLOEXEC) as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 {
        return None;
    }
    let sock = net::Socket::from_raw(CapId(r as u32));
    let rc = unsafe {
        syscall6(
            SyscallNr::NetConnect,
            sock.cap().0 as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0,
        )
    };
    if rc < 0 {
        let _ = sock.close();
        return None;
    }
    let mut sent = 0usize;
    for _ in 0..100 {
        match sock.send(req.as_bytes()) {
            Ok(n) => {
                sent = n;
                break;
            }
            Err(-11) => {
                let _ = task::sleep_ns(1_000_000);
                let _ = task::yield_now();
            }
            Err(_) => break,
        }
    }
    if sent == 0 {
        let _ = sock.close();
        return None;
    }
    let mut n_out = None;
    for _ in 0..300 {
        match sock.recv(out_buf) {
            Ok(n) => {
                n_out = Some(n);
                break;
            }
            Err(-11) => {
                let _ = task::sleep_ns(1_000_000);
                let _ = task::yield_now();
            }
            Err(_) => break,
        }
    }
    let _ = sock.close();
    n_out
}
