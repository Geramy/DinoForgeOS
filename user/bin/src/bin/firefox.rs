#![no_std]
#![no_main]

//! `/bin/firefox` — Minimal Launcher for the Packaged `/apps/firefox` Browser Application.

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, File, SpawnExDesc, exit, proc};

fn launch_packaged_firefox(path: &str, args: &str) -> Result<u64, i64> {
    let mut argv_buf = [0u8; 192];
    let mut argv_len = 0usize;
    let pb = path.as_bytes();
    let pn = pb.len().min(96);
    argv_buf[..pn].copy_from_slice(&pb[..pn]);
    argv_len += pn;
    let trimmed = args.trim();
    if !trimmed.is_empty() && argv_len + 1 < argv_buf.len() {
        argv_buf[argv_len] = 0;
        argv_len += 1;
        let ab = trimmed.as_bytes();
        let an = ab.len().min(argv_buf.len() - argv_len);
        argv_buf[argv_len..argv_len + an].copy_from_slice(&ab[..an]);
        argv_len += an;
    }
    let env_str = b"DINO_COMPOSITOR_SOCK=/run/loom-compositor.sock\0";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: argv_buf.as_ptr() as u64,
        argv_len: argv_len as u64,
        envp_ptr: env_str.as_ptr() as u64,
        envp_len: env_str.len() as u64,
        stdin_h: u32::MAX,
        stdout_h: u32::MAX,
        stderr_h: u32::MAX,
    };
    proc::spawn_ex(&desc)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let args = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();

    for candidate in ["/apps/firefox/app", "/apps/firefox/firefox"] {
        let rel = candidate.trim_start_matches('/');
        if File::open(rel).is_ok() {
            match launch_packaged_firefox(candidate, args) {
                Ok(pid) => {
                    let _ = writeln!(out, "[/bin/firefox] Launched {} (pid={})", candidate, pid);
                    let rc = proc::wait(pid).unwrap_or(0);
                    exit(rc);
                }
                Err(e) => {
                    let _ = writeln!(out, "[/bin/firefox] Failed to launch {}: err={}", candidate, e);
                    exit(1);
                }
            }
        }
    }

    let _ = writeln!(
        out,
        "[/bin/firefox] /apps/firefox is not installed yet (connects to /run/loom-compositor.sock)"
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
