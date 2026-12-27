#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_abi::syscall::DeviceRecord;
use runtime_loom_rt::{LoomBuffer, LoomRuntime};
use runtime_syslib::{
    Console, CoreLease, File, accel, clock_now_ns, debug_read, dev, exit, fs, net, proc,
};

const SHELL_PATH: &str = "/bin";
const MAX_LINE_LEN: usize = 512;
const MAX_ENV_VARS: usize = 16;
const MAX_ENV_KEY: usize = 32;
const MAX_ENV_VAL: usize = 96;

#[derive(Clone, Copy)]
struct EnvEntry {
    used: bool,
    key: [u8; MAX_ENV_KEY],
    key_len: usize,
    val: [u8; MAX_ENV_VAL],
    val_len: usize,
}

impl EnvEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            key: [0; MAX_ENV_KEY],
            key_len: 0,
            val: [0; MAX_ENV_VAL],
            val_len: 0,
        }
    }

    fn key_str(&self) -> &str {
        core::str::from_utf8(&self.key[..self.key_len]).unwrap_or("")
    }

    fn val_str(&self) -> &str {
        core::str::from_utf8(&self.val[..self.val_len]).unwrap_or("")
    }
}

struct ShellState {
    env: [EnvEntry; MAX_ENV_VARS],
    pwd: [u8; 128],
    pwd_len: usize,
    boot_ns: u64,
    commands_run: u32,
}

impl ShellState {
    fn new() -> Self {
        let mut st = Self {
            env: [EnvEntry::empty(); MAX_ENV_VARS],
            pwd: [0; 128],
            pwd_len: 1,
            boot_ns: clock_now_ns(),
            commands_run: 0,
        };
        st.pwd[0] = b'/';
        st.set_env("PATH", SHELL_PATH);
        st.set_env("SHELL", "/init");
        st.set_env("PWD", "/");
        st.set_env("HOME", "/users/admin");
        st
    }

    fn pwd_str(&self) -> &str {
        core::str::from_utf8(&self.pwd[..self.pwd_len]).unwrap_or("/")
    }

    fn get_env(&self, key: &str) -> Option<&str> {
        for e in &self.env {
            if e.used && e.key_str() == key {
                return Some(e.val_str());
            }
        }
        None
    }

    fn set_env(&mut self, key: &str, val: &str) -> bool {
        let k = key.trim();
        if k.is_empty() || k.len() > MAX_ENV_KEY {
            return false;
        }
        // Update existing key if present
        for e in &mut self.env {
            if e.used && e.key_str() == k {
                let vlen = val.len().min(MAX_ENV_VAL);
                e.val[..vlen].copy_from_slice(&val.as_bytes()[..vlen]);
                e.val_len = vlen;
                return true;
            }
        }
        // Allocate new slot
        for e in &mut self.env {
            if !e.used {
                e.used = true;
                e.key[..k.len()].copy_from_slice(k.as_bytes());
                e.key_len = k.len();
                let vlen = val.len().min(MAX_ENV_VAL);
                e.val[..vlen].copy_from_slice(&val.as_bytes()[..vlen]);
                e.val_len = vlen;
                return true;
            }
        }
        false
    }

    fn change_dir(&mut self, target: &str) {
        let t = target.trim();
        if t.is_empty() || t == "/" || t == "~" {
            if t == "~"
                && let Some(home) = self.get_env("HOME")
            {
                let mut tmp = [0u8; 128];
                let n = home.len().min(tmp.len());
                tmp[..n].copy_from_slice(&home.as_bytes()[..n]);
                self.pwd[..n].copy_from_slice(&tmp[..n]);
                self.pwd_len = n;
                self.set_env("PWD", core::str::from_utf8(&tmp[..n]).unwrap_or("/"));
                return;
            }
            self.pwd[0] = b'/';
            self.pwd_len = 1;
            self.set_env("PWD", "/");
            return;
        }

        let mut parts: [&str; 16] = [""; 16];
        let mut depth = 0usize;

        let mut base_buf = [0u8; 128];
        let base_len = self.pwd_len;
        base_buf[..base_len].copy_from_slice(&self.pwd[..base_len]);
        let base_str = core::str::from_utf8(&base_buf[..base_len]).unwrap_or("/");

        if !t.starts_with('/') {
            for seg in base_str.split('/') {
                if !seg.is_empty() && depth < parts.len() {
                    parts[depth] = seg;
                    depth += 1;
                }
            }
        }
        for seg in t.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            } else if seg == ".." {
                if depth > 0 {
                    depth -= 1;
                }
            } else if depth < parts.len() {
                parts[depth] = seg;
                depth += 1;
            }
        }

        let mut out_buf = [0u8; 128];
        let mut out_len = 0usize;
        if depth == 0 {
            out_buf[0] = b'/';
            out_len = 1;
        } else {
            for seg in &parts[..depth] {
                if out_len + 1 + seg.len() > out_buf.len() {
                    break;
                }
                out_buf[out_len] = b'/';
                out_len += 1;
                out_buf[out_len..out_len + seg.len()].copy_from_slice(seg.as_bytes());
                out_len += seg.len();
            }
        }

        self.pwd[..out_len].copy_from_slice(&out_buf[..out_len]);
        self.pwd_len = out_len;
        let pwd_s = core::str::from_utf8(&out_buf[..out_len]).unwrap_or("/");
        self.set_env("PWD", pwd_s);
    }
}

/// Strips a single outer pair of double quotes if present (`"hello world"` -> `hello world`).
fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Splits the first token (respecting `"..."` double-quoted strings) from the remainder.
fn split_first_token(s: &str) -> (&str, &str) {
    let s = s.trim();
    if s.is_empty() {
        return ("", "");
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'"' {
        for i in 1..bytes.len() {
            if bytes[i] == b'"' {
                return (&s[1..i], s[i + 1..].trim());
            }
        }
        return (&s[1..], "");
    }
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            return (&s[..i], s[i + 1..].trim());
        }
    }
    (s, "")
}

/// Expands `$VAR` references into `out` while preserving quoted substrings.
fn expand_env<'a>(state: &ShellState, input: &str, out: &'a mut [u8; MAX_LINE_LEN]) -> &'a str {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut w = 0usize;
    while i < bytes.len() && w < out.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
            {
                end += 1;
            }
            if end > start {
                let name = core::str::from_utf8(&bytes[start..end]).unwrap_or("");
                if let Some(val) = state.get_env(name) {
                    let vb = val.as_bytes();
                    let n = vb.len().min(out.len() - w);
                    out[w..w + n].copy_from_slice(&vb[..n]);
                    w += n;
                }
                i = end;
                continue;
            }
        }
        out[w] = bytes[i];
        w += 1;
        i += 1;
    }
    core::str::from_utf8(&out[..w]).unwrap_or("")
}

/// Resolves `<cmd>` via `PATH` on DinoFS and spawns the standalone ELF64 binary in its
/// own hardware-isolated Ring-3/EL0 address space.
fn spawn_from_path(state: &ShellState, cmd: &str, args: &str) -> Result<i32, isize> {
    let clean = cmd.trim_start_matches('/');
    if clean.contains('/') {
        return proc::spawn(clean, args);
    }
    let path_env = state.get_env("PATH").unwrap_or(SHELL_PATH);
    let prefix = path_env.trim_start_matches('/').trim_end_matches('/');
    let mut path_buf = [0u8; 48];
    let needed = prefix.len() + 1 + clean.len();
    if needed > path_buf.len() {
        return Err(-22);
    }
    path_buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
    path_buf[prefix.len()] = b'/';
    path_buf[prefix.len() + 1..needed].copy_from_slice(clean.as_bytes());
    let path_str = core::str::from_utf8(&path_buf[..needed]).unwrap_or("");
    proc::spawn(path_str, args)
}

fn exec_single_cmd(state: &mut ShellState, raw_cmd: &str) -> bool {
    let mut out = Console;
    let mut expanded_buf = [0u8; MAX_LINE_LEN];
    let expanded = expand_env(state, raw_cmd, &mut expanded_buf);
    let (cmd, rest) = split_first_token(expanded);
    if cmd.is_empty() {
        return false;
    }
    state.commands_run = state.commands_run.saturating_add(1);

    match cmd {
        "help" => {
            let path_val = state.get_env("PATH").unwrap_or(SHELL_PATH);
            let _ = writeln!(out, "DinoForgeOS Ring-3/EL0 Shell (PATH={}):", path_val);
            let _ = writeln!(
                out,
                "  Built-ins : help | echo | export K=V | env | cd [dir] | pwd | ps | uptime | path | write <f> <txt> | stat <f> | vpp | pin | accel | uname | exit"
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
        "uname" => {
            let _ = writeln!(
                out,
                "DinoForgeOS v2.2 Ring-3/EL0 Shell (PATH={}, clock_ns={})",
                state.get_env("PATH").unwrap_or(SHELL_PATH),
                clock_now_ns()
            );
        }
        "exit" => return true,
        _ => {
            let clean_args = strip_quotes(rest);
            match spawn_from_path(state, cmd, clean_args) {
                Ok(_code) => {}
                Err(-2) => {
                    let _ = writeln!(
                        out,
                        "{}: command not found in PATH={}",
                        cmd,
                        state.get_env("PATH").unwrap_or(SHELL_PATH)
                    );
                }
                Err(e) => {
                    let _ = writeln!(out, "spawn {} failed: {}", cmd, e);
                }
            }
        }
    }
    false
}

/// Executes a command line supporting unquoted `;` command chaining and `"..."` quoting.
fn exec_line(state: &mut ShellState, line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b';' && !in_quotes {
            let seg = line[start..i].trim();
            if !seg.is_empty() && exec_single_cmd(state, seg) {
                return true;
            }
            start = i + 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() && exec_single_cmd(state, tail) {
        return true;
    }
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut state = ShellState::new();
    let _ = writeln!(out, "[shell/r3] DinoForgeOS Shell ready (PATH={}).", SHELL_PATH);

    // Exercise standalone `/bin/*` ELF64 binaries resolved via PATH=/bin + built-ins
    for script_line in [
        "write hello.txt Created from Ring-3 shell!",
        "ls",
        "stat hello.txt",
        "cat hello.txt",
        "dma-gpu hello.txt",
        "hello-cpp",
        "/services/userd",
        "/services/sessiond",
        "/apps/demo/app",
        "/apps/auto/app",
        "gpu-test",
        "dhcp",
        "netstat",
        "ping 10.0.2.2",
        "curl 10.0.2.100 80",
        "vpp",
        "pin",
        "accel",
    ] {
        let _ = writeln!(out, "dinoforge> {}", script_line);
        let _ = exec_line(&mut state, script_line);
    }

    let mut line_buf = [0u8; MAX_LINE_LEN];
    let mut pos = 0usize;
    let _ = write!(out, "dinoforge> ");
    loop {
        let mut ch = [0u8; 1];
        if debug_read(&mut ch, true) == 1 {
            let b = ch[0];
            if b == b'\r' || b == b'\n' {
                let _ = writeln!(out);
                let line = core::str::from_utf8(&line_buf[..pos]).unwrap_or("");
                let should_exit = exec_line(&mut state, line);
                pos = 0;
                if should_exit {
                    exit(0);
                }
                let _ = write!(out, "dinoforge> ");
            } else if (b == 0x08 || b == 0x7F) && pos > 0 {
                pos -= 1;
                let _ = write!(out, "\x08 \x08");
            } else if b >= 0x20 && b < 0x7F && pos < line_buf.len() {
                line_buf[pos] = b;
                pos += 1;
                let s = [b];
                if let Ok(ch_str) = core::str::from_utf8(&s) {
                    let _ = write!(out, "{}", ch_str);
                }
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let mut out = Console;
    let _ = writeln!(out, "[shell/r3] PANIC!");
    exit(1)
}
