use core::fmt::Write;
use runtime_abi::syscall::DeviceRecord;
use runtime_loom_rt::{LoomBuffer, LoomRuntime};
use runtime_syslib::{Console, CoreLease, File, accel, clock_now_ns, dev, fs, net};

use crate::shell_state::{SHELL_PATH, ShellState, split_first_token, strip_quotes};

pub fn exec_builtin(state: &mut ShellState, cmd: &str, rest: &str) -> Option<bool> {
    let mut out = Console;
    match cmd {
        "help" => {
            let path_val = state.get_env("PATH").unwrap_or(SHELL_PATH);
            let _ = writeln!(out, "DinoForgeOS Ring-3/EL0 Shell (PATH={}):", path_val);
            let _ = writeln!(
                out,
                "  Built-ins : help | echo | export K=V | env | cd [dir] | pwd | ps | uptime | path | write <f> <txt> | stat <f> | vpp | pin | accel | bootdiag | dmesg | uname | exit"
            );
            let _ = writeln!(
                out,
                "  /bin/*    : ls | cat <f> | dhcp | netstat | ping [ip] | curl [host] [port] | dma-gpu <f> | gpu-test | desktop"
            );
        }
        "echo" => {
            let _ = writeln!(out, "{}", strip_quotes(rest));
        }
        "path" => {
            let _ = writeln!(out, "PATH={}", state.get_env("PATH").unwrap_or(SHELL_PATH));
        }
        "pwd" => {
            let _ = writeln!(out, "{}", state.pwd_str());
        }
        "cd" => {
            let (dir_tok, _) = split_first_token(rest);
            state.change_dir(dir_tok);
        }
        "export" => {
            if let Some((k, v)) = rest.split_once('=') {
                let val = strip_quotes(v);
                if !state.set_env(k, val) {
                    let _ = writeln!(out, "export failed: env table full or invalid key");
                }
            } else {
                let _ = writeln!(out, "usage: export KEY=VALUE");
            }
        }
        "env" => {
            for e in &state.env {
                if e.used {
                    let _ = writeln!(out, "{}={}", e.key_str(), e.val_str());
                }
            }
        }
        "uptime" => {
            let now = clock_now_ns();
            let elapsed_ns = now.saturating_sub(state.boot_ns);
            let secs = now / 1_000_000_000;
            let ms = (now / 1_000_000) % 1000;
            let _ = writeln!(
                out,
                "up {}.{:03}s (clock_ns={} shell_elapsed_ns={} cmds={})",
                secs, ms, now, elapsed_ns, state.commands_run
            );
        }
        "ps" => {
            let now_ms = clock_now_ns() / 1_000_000;
            let mut devs = [DeviceRecord::empty(); 16];
            let dev_cnt = dev::list(&mut devs).unwrap_or(0);
            let _ = writeln!(out, "PID  STATE   TIME(ms)  CMD");
            let _ = writeln!(out, "  1  RUN     {:>8}  /init (pwd={})", now_ms, state.pwd_str());
            let _ = writeln!(out, "  2  SVC     {:>8}  /services/userd", now_ms);
            let _ = writeln!(out, "  3  SVC     {:>8}  /services/sessiond", now_ms);
            if let Ok(desc) = accel::query() {
                let ilen = desc
                    .isa_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(desc.isa_name.len());
                let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("unknown");
                let _ = writeln!(
                    out,
                    "     HW      devices={} accel={} ({} CU)",
                    dev_cnt, isa, desc.compute_units
                );
            }
        }
        "write" => {
            let (name, body_raw) = split_first_token(rest);
            let body = strip_quotes(body_raw);
            if name.is_empty() || body.is_empty() {
                let _ = writeln!(out, "usage: write <file> <text>");
            } else {
                match File::create(name).and_then(|f| f.write(body.as_bytes())) {
                    Ok(n) => {
                        let _ = writeln!(out, "wrote {} bytes to {}", n, name);
                    }
                    Err(e) => {
                        let _ = writeln!(out, "write {} failed: {}", name, e);
                    }
                }
            }
        }
        "stat" => {
            let (target, _) = split_first_token(rest);
            if target.is_empty() {
                let _ = writeln!(out, "usage: stat <file>");
            } else {
                match fs::stat(target) {
                    Ok(st) => {
                        let _ = writeln!(
                            out,
                            "{}: size={}B crc32c=0x{:08x} kind={}",
                            target, st.size_bytes, st.crc32c, st.kind
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "stat {}: err {}", target, e);
                    }
                }
            }
        }
        "pin" => match CoreLease::acquire_exclusive(1) {
            Ok(lease) => {
                let _ = writeln!(out, "exclusive P-core lease acquired (cap={})", lease.cap().0);
                let _ = lease.release();
            }
            Err(e) => {
                let _ = writeln!(out, "pin failed: {}", e);
            }
        },
        "accel" => {
            let res = LoomRuntime::init().and_then(|rt| {
                let buf = LoomBuffer::alloc(4096, true)?;
                let fence = rt.dispatch_1d(0, 0x2000_0000, &buf, 1024, 64)?;
                Ok((rt, buf.dev_iova, fence))
            });
            match res {
                Ok((rt, iova, fence)) => {
                    let _ = writeln!(
                        out,
                        "loom-rt: isa={} cu={} iova=0x{:x} aql_fence={}",
                        rt.isa_name(),
                        rt.desc.compute_units,
                        iova,
                        fence
                    );
                }
                Err(e) => {
                    let _ = writeln!(out, "accel err: {}", e);
                }
            }
        }
        "vpp" => match net::vpp_stats() {
            Ok(v) => {
                let _ = writeln!(
                    out,
                    "vpp+ps: total={} routed={} dropped_l7={} rate_limited={} short={} rewritten={}",
                    v.total_packets,
                    v.routed_pool,
                    v.dropped_l7,
                    v.rate_limited,
                    v.short_messages,
                    v.rewritten_fields
                );
            }
            Err(e) => {
                let _ = writeln!(out, "vpp err: {}", e);
            }
        },
        "bootdiag" => {
            print_proc_file("/proc/bootdiag", &mut out);
        }
        "dmesg" => {
            print_proc_file("/proc/bootlog", &mut out);
        }
        "uname" => {
            let _ = writeln!(
                out,
                "DinoForgeOS v2.2 Ring-3/EL0 Shell (PATH={}, clock_ns={})",
                state.get_env("PATH").unwrap_or(SHELL_PATH),
                clock_now_ns()
            );
        }
        "sysconfig-e2e" => {
            if !crate::sysconfig_e2e::run_sysconfig_e2e() {
                let _ = writeln!(out, "sysconfig-e2e FAILED");
            }
        }
        "exit" => return Some(true),
        _ => return None,
    }
    Some(false)
}

pub fn print_proc_file(path: &str, out: &mut Console) {
    let Ok(f) = File::open(path) else {
        return;
    };
    let mut buf = [0u8; 512];
    let mut off = 0u64;
    loop {
        match f.read(&mut buf, off) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                off = off.saturating_add(n as u64);
                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                    let _ = write!(out, "{}", s);
                }
            }
        }
    }
}
