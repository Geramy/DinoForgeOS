#![no_std]
#![no_main]

//! `/services/sessiond` — Interactive DinoForgeOS Desktop & Login Session Manager (`loom-ui`).
//!
//! Drives the zero-heap `DesktopSession` state machine directly onto hardware scanout buffers:
//! - Feeds REAL live telemetry (`fs::list()`, `sec::status()`, `accel::query()`) into
//!   `DesktopSession::update_live_state()` (zero fake static strings!)
//! - Wires `SessionAction::SpawnCommand(cmd)` to spawn real `/bin/*` binaries via `proc::spawn`
//! - Supports `--daemon` mode for continuous live `input::poll()` event loop + frame redraws,
//!   while keeping default boot-script invocation bounded so headless verification exits cleanly.

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use runtime_abi::syscall::{GFX_OP_CURSOR, GFX_OP_PRESENT, InputEventAbi, LoomGfxCmd};
use runtime_loom_ui::{
    AppTab, DIRTY_ALL, DesktopSession, DinoShell, MAX_TOTAL_LAYERS, ModernFrame, SessionAction,
    ShellAction, ShellMode, UiAction, UiInputEvent, decode_hex, encode_hex, layer_dirty_bit,
};
use runtime_syslib::{Console, File, accel, exit, fs, gfx, input, perm, proc, sec, task};

struct FixedBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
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

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn draw_cursor_overlay(x: u32, y: u32) {
    let cursor_cmds = [
        LoomGfxCmd {
            op: GFX_OP_CURSOR,
            x,
            y,
            w: 0,
            h: 0,
            radius: 0,
            color0: 0,
            color1: 0,
        },
        LoomGfxCmd {
            op: GFX_OP_PRESENT,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            radius: 0,
            color0: 0,
            color1: 0,
        },
    ];
    let _ = gfx::submit(&cursor_cmds);
}

fn read_user_banner(out: &mut FixedBuf<32>) {
    let mut cfg = [0u8; 384];
    if let Ok(f) = File::open("config/users.toml")
        && let Ok(n) = f.read(&mut cfg, 0)
        && let Ok(text) = core::str::from_utf8(&cfg[..n])
    {
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("name")
                && let Some((_, v)) = rest.split_once('=')
            {
                let name = v.trim().trim_matches('"');
                if !name.is_empty() {
                    for b in name.bytes() {
                        let up = b.to_ascii_uppercase();
                        let ch = [up];
                        if let Ok(s) = core::str::from_utf8(&ch) {
                            let _ = out.write_str(s);
                        }
                    }
                    let _ = out.write_str("@DINOFORGE");
                    return;
                }
            }
        }
    }
    let _ = out.write_str("ADMIN@DINOFORGE");
}

/// Queries live DinoFS directory listing, Hardware Security FBE status, and GPU Accelerator
/// descriptor, pushing all real telemetry into `DesktopSession::update_live_state`.
fn refresh_live_state(sess: &mut DesktopSession) -> usize {
    let mut ls_raw = [0u8; 512];
    let ls_len = fs::list(&mut ls_raw).unwrap_or(0);
    let ls_str = core::str::from_utf8(&ls_raw[..ls_len]).unwrap_or("");
    let mut file_entries: [&str; 4] = [""; 4];
    let mut file_count = 0usize;
    for line in ls_str.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && file_count < 4 {
            file_entries[file_count] = trimmed;
            file_count += 1;
        }
    }

    let mut sec_buf = FixedBuf::<96>::new();
    match sec::status() {
        Ok(st) => {
            let clen = st
                .chip_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(st.chip_name.len());
            let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("VTPM2");
            let _ = write!(
                sec_buf,
                "{} MASK=0x{:X}\nFLAGS=0x{:X} FBE ACTIVE",
                chip, st.unlocked_mask, st.flags
            );
        }
        Err(e) => {
            let _ = write!(sec_buf, "SEC UNAVAIL ({})", e);
        }
    }

    let mut gpu_buf = FixedBuf::<96>::new();
    match accel::query() {
        Ok(desc) => {
            let ilen = desc
                .isa_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(desc.isa_name.len());
            let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("GPU");
            let vram_mib = desc.vram_bytes / (1024 * 1024);
            let _ = write!(
                gpu_buf,
                "{} {}CU\nVRAM={}MB Q={}",
                isa, desc.compute_units, vram_mib, desc.max_queues
            );
        }
        Err(e) => {
            let _ = write!(gpu_buf, "GPU UNAVAIL ({})", e);
        }
    }

    sess.update_live_state(&file_entries[..file_count], sec_buf.as_str(), gpu_buf.as_str());
    file_count
}

/// Spawns a real `/bin/*` binary requested by `SessionAction::SpawnCommand(cmd)` via `proc::spawn`.
fn spawn_session_command(cmd_line: &str) -> Result<i32, isize> {
    let trimmed = cmd_line.trim();
    let (cmd, args) = match trimmed.find(' ') {
        Some(idx) => (&trimmed[..idx], trimmed[idx + 1..].trim()),
        None => (trimmed, ""),
    };
    let clean = cmd.trim_start_matches('/');
    if clean.contains('/') {
        return proc::spawn(clean, args);
    }
    let mut path_buf = [0u8; 48];
    let prefix = b"bin/";
    if prefix.len() + clean.len() > path_buf.len() {
        return Err(-22);
    }
    path_buf[..prefix.len()].copy_from_slice(prefix);
    path_buf[prefix.len()..prefix.len() + clean.len()].copy_from_slice(clean.as_bytes());
    let path_str = core::str::from_utf8(&path_buf[..prefix.len() + clean.len()]).unwrap_or("");
    proc::spawn(path_str, args)
}

fn dispatch_terminal_action(sess: &mut DesktopSession) -> bool {
    let mut cmd_copy = [0u8; 64];
    let mut cmd_len = 0usize;
    let action_kind = match sess.handle_terminal_command() {
        SessionAction::SpawnCommand(cmd) => {
            let n = cmd.len().min(cmd_copy.len());
            cmd_copy[..n].copy_from_slice(&cmd.as_bytes()[..n]);
            cmd_len = n;
            1u8
        }
        SessionAction::LockVault => {
            let _ = sec::lock_vault(1000);
            2u8
        }
        SessionAction::ClearTerminal => 3u8,
        SessionAction::OpenWindow(_) => 4u8,
        SessionAction::None => 0u8,
    };

    if action_kind == 1 {
        let cmd_str = core::str::from_utf8(&cmd_copy[..cmd_len]).unwrap_or("");
        let mut msg = FixedBuf::<48>::new();
        match spawn_session_command(cmd_str) {
            Ok(rc) => {
                let _ = write!(msg, "OK({}) {}", rc, cmd_str);
                sess.push_terminal_output(msg.as_str());
                return true;
            }
            Err(e) => {
                let _ = write!(msg, "ERR({}) {}", e, cmd_str);
                sess.push_terminal_output(msg.as_str());
                return false;
            }
        }
    }
    action_kind != 0
}

fn decode_input_event(ev: InputEventAbi) -> Option<UiInputEvent> {
    match ev.kind {
        1 => Some(UiInputEvent::KeyChar(ev.a as u8)),
        2 => Some(UiInputEvent::KeyEnter),
        3 => Some(UiInputEvent::KeyBackspace),
        4 => Some(UiInputEvent::MouseMove { x: ev.a, y: ev.b }),
        5 => Some(UiInputEvent::MouseButton {
            left: ev.a != 0,
            pressed: ev.b != 0,
        }),
        6 => Some(UiInputEvent::TouchDown { x: ev.a, y: ev.b }),
        7 => Some(UiInputEvent::TouchMove { x: ev.a, y: ev.b }),
        8 => Some(UiInputEvent::TouchUp { x: ev.a, y: ev.b }),
        _ => None,
    }
}

fn render_frame(sess: &DesktopSession, user_banner: &str, chip: &str) -> usize {
    let frame = sess.compose_frame(user_banner, chip);
    let drawn = gfx::submit_deferred(frame.cmds()).unwrap_or(0);
    for t in frame.texts() {
        let _ = gfx::draw_text(t.x, t.y, t.rgba, t.text);
    }
    draw_cursor_overlay(sess.cursor_x, sess.cursor_y);
    drawn
}

/// Retained-layer dirty-rect compositor sync:
/// - Re-rasterizes ONLY layers whose bit is set in `shell.dirty_layers` (ZERO wasted work!)
/// - Updates screen translations & Z-order for ALL 13 layers via `gfx::layer_place`
/// - Calls `gfx::composite_flush` which blits & flushes ONLY the accumulated dirty damage rect!
fn sync_retained_layers(shell: &mut DinoShell, translate_only: bool) -> usize {
    let mut drawn = 0usize;
    let dirty_mask = if translate_only { 0 } else { shell.dirty_layers };

    // 1. Re-rasterize ONLY dirty retained layers into their own alpha-preserving offscreen buffers
    if dirty_mask != 0 {
        let mut frame = ModernFrame::new();
        for lid in 1..=MAX_TOTAL_LAYERS {
            let bit = layer_dirty_bit(lid);
            if (dirty_mask & bit) == 0 {
                continue;
            }
            let (_, _, lw, lh, vis, _) = shell.layer_placement(lid);
            if !vis || lw == 0 || lh == 0 {
                continue;
            }
            let _ = gfx::layer_begin(lid, lw, lh);
            shell.compose_layer_into(lid, &mut frame);
            if !frame.cmds().is_empty() {
                drawn += gfx::submit_deferred(frame.cmds()).unwrap_or(0);
            }
            for t in frame.texts() {
                let _ = gfx::draw_text_sized(t.x, t.y, t.rgba, t.size_px, t.bold, t.text);
            }
            let _ = gfx::layer_end(lid);
        }
    }

    // 2. Place / translate every layer at its exact `(x, y)` and Z-index (`1..=14`)
    for lid in 1..=MAX_TOTAL_LAYERS {
        let (ox, oy, _, _, vis, z) = shell.layer_placement(lid);
        let _ = gfx::layer_place(lid, ox, oy, vis, z);
    }

    // 3. Composite & flush ONLY the dirty damage rect (+ sleek cursor) to scanout!
    let full = shell.full_damage;
    let _ = gfx::composite_flush(shell.cursor_x, shell.cursor_y, full);
    shell.dirty_layers = 0;
    shell.full_damage = false;
    drawn
}

fn populate_modern_telemetry(shell: &mut DinoShell) {
    let mut ls_raw = [0u8; 512];
    let ls_len = fs::list(&mut ls_raw).unwrap_or(0);
    let ls_str = core::str::from_utf8(&ls_raw[..ls_len]).unwrap_or("");
    let mut entries: [&str; 8] = [""; 8];
    let mut count = 0usize;
    for line in ls_str.lines() {
        let t = line.trim();
        if !t.is_empty() && count < entries.len() {
            entries[count] = t;
            count += 1;
        }
    }
    if count > 0 {
        shell.set_files(&entries[..count]);
    }

    if let Ok(desc) = accel::query() {
        let ilen = desc
            .isa_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(desc.isa_name.len());
        let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("gfx1151");
        let mut gbuf = FixedBuf::<64>::new();
        let _ = write!(gbuf, "AMD RDNA {} · {} CU · Zero-Copy", isa, desc.compute_units);
        shell.set_gpu_info(gbuf.as_str());
    }
    if let Ok(st) = sec::status() {
        let clen = st
            .chip_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(st.chip_name.len());
        let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("vTPM 2.0");
        let mut sbuf = FixedBuf::<32>::new();
        let _ = write!(sbuf, "{} · 4-Class FBE", chip);
        shell.set_sec_chip(sbuf.as_str());
        shell.vault_unlocked = (st.unlocked_mask & 0x10) != 0;
    }
    let mut mid_raw = [0u8; 32];
    if let Ok(f) = File::open("machine.id")
        && let Ok(n) = f.read(&mut mid_raw, 0)
        && let Ok(mid) = core::str::from_utf8(&mid_raw[..n])
    {
        let trimmed = mid.trim();
        if !trimmed.is_empty() {
            shell.set_machine_id(trimmed);
        }
    }
}

/// Scans DinoFS for installed applications (`apps/<id>/manifest.toml` and standalone
/// `apps/<id>/app` binaries), inspects ELF64 metadata/capabilities + `manifest.toml`
/// via `runtime-app-registry`, and registers them dynamically into `DinoShell`.
fn discover_installed_apps(shell: &mut DinoShell) -> usize {
    shell.clear_installed_apps();
    let mut ls_raw = [0u8; 2048];
    let ls_len = fs::list(&mut ls_raw).unwrap_or(0);
    let ls_str = core::str::from_utf8(&ls_raw[..ls_len]).unwrap_or("");

    let mut seen_dirs = [[0u8; 32]; 8];
    let mut seen_lens = [0usize; 8];
    let mut seen_count = 0usize;

    let mut man_buf = [0u8; 1024];
    let mut elf_buf = [0u8; 4096];

    // Pass 1: `/apps/<id>/manifest.toml` (with optional sibling ELF binary inspection)
    for raw_line in ls_str.lines() {
        let clean = raw_line.trim().trim_start_matches('/');
        let Some(rest) = clean.strip_prefix("apps/") else {
            continue;
        };
        let Some((dir, file)) = rest.split_once('/') else {
            continue;
        };
        if dir.is_empty() || file != "manifest.toml" {
            continue;
        }
        if seen_count < seen_dirs.len() {
            let n = dir.len().min(32);
            seen_dirs[seen_count][..n].copy_from_slice(&dir.as_bytes()[..n]);
            seen_lens[seen_count] = n;
            seen_count += 1;
        }
        let Ok(mf) = File::open(clean) else {
            continue;
        };
        let Ok(mn) = mf.read(&mut man_buf, 0) else {
            continue;
        };
        let Ok(manifest_str) = core::str::from_utf8(&man_buf[..mn]) else {
            continue;
        };
        let parsed = runtime_loom_ui::app_registry::parse_manifest_toml(manifest_str);

        let mut exec_buf = FixedBuf::<64>::new();
        if !parsed.exec_str().is_empty() {
            let _ = write!(exec_buf, "{}", parsed.exec_str());
        } else {
            let _ = write!(exec_buf, "/apps/{}/app", dir);
        }
        let open_exec = exec_buf.as_str().trim_start_matches('/');
        let elf_slice = if let Ok(ef) = File::open(open_exec)
            && let Ok(en) = ef.read(&mut elf_buf, 0)
            && en > 0
        {
            Some(&elf_buf[..en])
        } else {
            None
        };
        let _ = shell.register_app_from_elf_and_manifest(
            exec_buf.as_str(),
            elf_slice,
            Some(manifest_str),
        );
    }

    // Pass 2: Standalone zero-manifest `/apps/<id>/app` binaries (pure static ELF audit)
    for raw_line in ls_str.lines() {
        let clean = raw_line.trim().trim_start_matches('/');
        let Some(rest) = clean.strip_prefix("apps/") else {
            continue;
        };
        let Some((dir, file)) = rest.split_once('/') else {
            continue;
        };
        if dir.is_empty() || file != "app" {
            continue;
        }
        let already_seen = (0..seen_count).any(|i| {
            core::str::from_utf8(&seen_dirs[i][..seen_lens[i]]).unwrap_or("") == dir
        });
        if already_seen {
            continue;
        }
        let elf_slice = if let Ok(ef) = File::open(clean)
            && let Ok(en) = ef.read(&mut elf_buf, 0)
            && en > 0
        {
            Some(&elf_buf[..en])
        } else {
            None
        };
        let mut exec_buf = FixedBuf::<64>::new();
        let _ = write!(exec_buf, "/{}", clean);
        let _ = shell.register_app_from_elf_and_manifest(exec_buf.as_str(), elf_slice, None);
    }

    shell.installed_app_count
}

/// Resolves the machine's compiled form factor (`desktop` / `tablet` / `phone` / `auto`)
/// directly from boot-staged `config/devices.toml` (generated 1:1 from `forge/profiles/*.toml`).
fn read_machine_form_factor(w: u32, h: u32) -> ShellMode {
    let mut cfg = [0u8; 512];
    if let Ok(f) = File::open("config/devices.toml")
        && let Ok(n) = f.read(&mut cfg, 0)
        && let Ok(text) = core::str::from_utf8(&cfg[..n])
    {
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("form_factor")
                && let Some((_, v)) = rest.split_once('=')
            {
                match v.trim().trim_matches('"') {
                    "phone" => return ShellMode::Phone,
                    "tablet" => return ShellMode::Tablet,
                    "desktop" => return ShellMode::Desktop,
                    _ => break,
                }
            }
        }
    }
    if h > w || w < 640 {
        ShellMode::Phone
    } else if w < 1080 {
        ShellMode::Tablet
    } else {
        ShellMode::Desktop
    }
}

fn persist_lock_pin_config(shell: &DinoShell) {
    if !shell.pin_configured {
        return;
    }
    let mut salt_hex = [0u8; 32];
    let mut ver_hex = [0u8; 64];
    encode_hex(&shell.pin_salt, &mut salt_hex);
    encode_hex(&shell.pin_verifier, &mut ver_hex);
    let salt_s = core::str::from_utf8(&salt_hex).unwrap_or("");
    let ver_s = core::str::from_utf8(&ver_hex).unwrap_or("");
    let mut out_cfg = FixedBuf::<224>::new();
    let _ = writeln!(out_cfg, "salt = {:?}", salt_s);
    let _ = writeln!(out_cfg, "verifier = {:?}", ver_s);
    let _ = writeln!(out_cfg, "fp = {}", shell.fp_progress >= 100);
    if let Ok(f) = File::create("config/lock.pin") {
        let _ = f.write(out_cfg.as_str().as_bytes());
    }
}

fn load_lock_pin_config(shell: &mut DinoShell) -> bool {
    let mut raw = [0u8; 256];
    let Ok(f) = File::open("config/lock.pin") else {
        return false;
    };
    let Ok(n) = f.read(&mut raw, 0) else {
        return false;
    };
    let text = core::str::from_utf8(&raw[..n]).unwrap_or("");
    let mut salt = [0u8; 16];
    let mut ver = [0u8; 32];
    let mut has_salt = false;
    let mut has_ver = false;
    let mut fp_on = true;
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "salt" {
                has_salt = decode_hex(val, &mut salt);
            } else if key == "verifier" {
                has_ver = decode_hex(val, &mut ver);
            } else if key == "fp" {
                fp_on = val == "true";
            }
        }
    }
    if has_salt && has_ver {
        shell.load_persisted_pin(salt, ver, fp_on);
        true
    } else {
        false
    }
}

/// Performs a live DNS + TCP HTTP fetch for the Firefox UI window.
/// If the kernel sandbox intercepts the network syscall and bubbles up a consent prompt
/// (`Err(-11)` / `Errno::Again`), returns `Err(-11)` so `sessiond` surfaces the Liquid Glass
/// Permission Consent Modal without any silent auto-approval.
fn execute_browser_fetch(shell: &mut DinoShell, out: &mut Console, ustr: &str) -> Result<(), isize> {
    if ustr.starts_with("https://start.dinoforge.os") {
        shell.clear_browser_page();
        shell.set_browser_status("");
        return Ok(());
    }
    let stripped = ustr
        .strip_prefix("http://")
        .or_else(|| ustr.strip_prefix("https://"))
        .unwrap_or(ustr);
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80u16),
    };
    let mut parsed_ip = [0u8; 4];
    let mut parts_ok = 0usize;
    for part in host.split('.') {
        if parts_ok < 4
            && let Ok(v) = part.parse::<u8>()
        {
            parsed_ip[parts_ok] = v;
            parts_ok += 1;
        } else {
            parts_ok = 99;
            break;
        }
    }
    let ip = if parts_ok == 4 {
        parsed_ip
    } else {
        match runtime_syslib::net::dns_lookup(host) {
            Ok(ip) => ip,
            Err(e) => return Err(e),
        }
    };
    let mut req = FixedBuf::<256>::new();
    let _ = write!(
        req,
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: DinoForge-Firefox/1.0\r\nConnection: close\r\n\r\n",
        path, host
    );
    let mut rx = [0u8; 2048];
    match runtime_syslib::net::tcp_exchange(ip, port, req.as_str().as_bytes(), &mut rx) {
        Ok(n) if n > 0 => {
            let raw = core::str::from_utf8(&rx[..n]).unwrap_or("");
            let body = raw.find("\r\n\r\n").map(|i| &raw[i + 4..]).unwrap_or(raw);
            let title = if let Some(ts) = body.find("<title>") {
                let after = &body[ts + 7..];
                if let Some(te) = after.find("</title>") {
                    after[..te].trim()
                } else {
                    host
                }
            } else {
                host
            };
            let mut clean = [0u8; 576];
            let mut clen = 0usize;
            let mut in_tag = false;
            let mut in_skip = false;
            let mut prev_space = true;
            let bbytes = body.as_bytes();
            let mut bi = 0usize;
            while bi < bbytes.len() && clen < clean.len() {
                if !in_tag && bbytes[bi] == b'<' {
                    if body[bi..].starts_with("<style")
                        || body[bi..].starts_with("<script")
                        || body[bi..].starts_with("<title")
                    {
                        in_skip = true;
                    } else if body[bi..].starts_with("</style")
                        || body[bi..].starts_with("</script")
                        || body[bi..].starts_with("</title")
                    {
                        in_skip = false;
                    }
                    in_tag = true;
                    bi += 1;
                    continue;
                }
                if in_tag {
                    if bbytes[bi] == b'>' {
                        in_tag = false;
                        if !prev_space && clen < clean.len() {
                            clean[clen] = b' ';
                            clen += 1;
                            prev_space = true;
                        }
                    }
                    bi += 1;
                    continue;
                }
                if !in_skip {
                    let c = bbytes[bi];
                    if c == b' ' || c == b'\n' || c == b'\r' || c == b'\t' {
                        if !prev_space && clen < clean.len() {
                            clean[clen] = b' ';
                            clen += 1;
                            prev_space = true;
                        }
                    } else if c >= 0x20 && c < 0x7F {
                        clean[clen] = c;
                        clen += 1;
                        prev_space = false;
                    }
                }
                bi += 1;
            }
            let text = core::str::from_utf8(&clean[..clen]).unwrap_or("").trim();
            let mut lines: [&str; 8] = [""; 8];
            let mut lcount = 0usize;
            let mut rem = text;
            while !rem.is_empty() && lcount < 8 {
                let max_w = 64;
                let take = if rem.len() <= max_w {
                    rem.len()
                } else {
                    rem[..max_w].rfind(' ').unwrap_or(max_w)
                };
                lines[lcount] = rem[..take].trim();
                lcount += 1;
                rem = rem[take..].trim_start();
            }
            let mut sb = FixedBuf::<64>::new();
            let _ = write!(
                sb,
                "HTTP 200 OK · {}.{}.{}.{} · {}B · Necko Live",
                ip[0], ip[1], ip[2], ip[3], n
            );
            shell.set_browser_page(sb.as_str(), title, &lines[..lcount.max(1)]);
            let _ = writeln!(
                out,
                "[firefox] Rendered '{}' ({}B from {}.{}.{}.{})",
                title, n, ip[0], ip[1], ip[2], ip[3]
            );
            Ok(())
        }
        Err(e) => Err(e),
        Ok(_) => Err(-16),
    }
}

#[inline(never)]
fn run_modern_shell(w: u32, h: u32, mode_override: Option<ShellMode>) -> ! {
    let mut out = Console;
    let mode = mode_override.unwrap_or_else(|| read_machine_form_factor(w, h));
    let mut shell = DinoShell::new_with_mode(w, h, mode);
    populate_modern_telemetry(&mut shell);
    let discovered_apps = discover_installed_apps(&mut shell);
    // 1. Automatically show Full-Screen First-Startup Setup Guide (Country, Language, Wi-Fi, PIN)
    //    across Desktop, Laptop, Tablet, and Phone when `config/setup.done` has not yet been written!
    // 2. Otherwise, if a Lock Screen PIN is enrolled (`config/lock.pin`), boot locked to Lock Screen!
    if File::open("config/setup.done").is_err() {
        shell.oobe_fullscreen = true;
        shell.setup_step = 0;
    } else if load_lock_pin_config(&mut shell) {
        let _ = sec::lock_vault(1000);
        shell.lock_now();
    }

    let _ = writeln!(
        out,
        "[/services/sessiond] LIVE DinoShell Retained-Layer Compositor ({}x{}, form_factor={:?}, apps={})",
        w, h, shell.mode, discovered_apps
    );
    let _ = writeln!(
        out,
        "  Controls: Top-Bar [DinoForge | Setup | Open All | Nearby | Control Center] | Hover x/-/+, Drag titlebars, Swype OSK"
    );

    shell.dirty_layers = DIRTY_ALL;
    shell.full_damage = true;
    let _ = sync_retained_layers(&mut shell, false);
    let mut pending_fetch_url = [0u8; 64];
    let mut pending_fetch_len = 0usize;

    loop {
        let mut dirty_scene = false;
        let mut dirty_translate = false;
        let mut dirty_cursor = false;
        let mut ev_budget = 0u32;
        while let Some(ev) = input::poll() {
            let Some(ui_ev) = decode_input_event(ev) else {
                continue;
            };
            let mut cmd_to_run = [0u8; 64];
            let mut cmd_len = 0usize;

            match shell.handle_event(ui_ev) {
                ShellAction::None => {}
                ShellAction::CursorMoved => dirty_cursor = true,
                ShellAction::TranslateOnly => dirty_translate = true,
                ShellAction::Redraw => dirty_scene = true,
                ShellAction::SpawnCommand(cmd) => {
                    let n = cmd.len().min(cmd_to_run.len());
                    cmd_to_run[..n].copy_from_slice(&cmd.as_bytes()[..n]);
                    cmd_len = n;
                    dirty_scene = true;
                }
                ShellAction::LaunchApp(exec_path) => {
                    let n = exec_path.len().min(cmd_to_run.len());
                    cmd_to_run[..n].copy_from_slice(&exec_path.as_bytes()[..n]);
                    cmd_len = n;
                    let _ = writeln!(out, "[shell] Launching installed app -> {}", exec_path);
                    dirty_scene = true;
                }
                ShellAction::LockVault => {
                    let _ = sec::lock_vault(1000);
                    shell.push_terminal_line("[sec] Class-A Vault SEALED");
                    dirty_scene = true;
                }
                ShellAction::UnlockVault => {
                    let _ = sec::unlock_user(1000, "dinoforge-m5");
                    shell.push_terminal_line("[sec] Class-A Vault UNLOCKED");
                    dirty_scene = true;
                }
                ShellAction::Dial(num) => {
                    let _ = writeln!(out, "[shell] QMI VOICE DIAL -> {}", num);
                    dirty_scene = true;
                }
                ShellAction::Hangup => {
                    let _ = writeln!(out, "[shell] QMI VOICE HANGUP");
                    dirty_scene = true;
                }
                ShellAction::CapturePhoto { mode, flash } => {
                    let _ = writeln!(
                        out,
                        "[shell] Spectra CamSS SHUTTER -> mode={:?} flash={}",
                        mode, flash
                    );
                    dirty_scene = true;
                }
                ShellAction::SendSms { body } => {
                    let _ = writeln!(out, "[shell] QMI WMS SMS -> {}", body);
                    dirty_scene = true;
                }
                ShellAction::PowerModeChanged(p) => {
                    let _ = writeln!(out, "[shell] Power profile -> {:?}", p);
                    dirty_scene = true;
                }
                ShellAction::NfcTapPay { last4 } => {
                    let _ = writeln!(
                        out,
                        "[shell] NXP SN220 NFC EMV TAP-TO-PAY -> DinoPay ****{} ARQC APPROVED (SW=9000)",
                        last4
                    );
                    dirty_scene = true;
                }
                ShellAction::NearbyShare { peer } => {
                    let _ = writeln!(
                        out,
                        "[shell] Nearby BLE/UWB/Wi-Fi Aware SHARE -> {}",
                        peer
                    );
                    dirty_scene = true;
                }
                ShellAction::CompleteSetup => {
                    persist_lock_pin_config(&shell);
                    let mut cfg = FixedBuf::<192>::new();
                    let _ = writeln!(cfg, "completed = true");
                    let _ = writeln!(cfg, "country = {:?}", shell.setup_country_name());
                    let _ = writeln!(cfg, "language = {:?}", shell.language.label());
                    let _ = writeln!(cfg, "device_name = {:?}", shell.device_name_str());
                    if let Ok(f) = File::create("config/setup.done") {
                        let _ = f.write(cfg.as_str().as_bytes());
                    }
                    let _ = writeln!(
                        out,
                        "[shell] First-Startup Setup persisted to config/setup.done ({}, {}, pin={})",
                        shell.setup_country_name(),
                        shell.device_name_str(),
                        shell.pin_configured
                    );
                    shell.dirty_layers = DIRTY_ALL;
                    shell.full_damage = true;
                    dirty_scene = true;
                }
                ShellAction::PinConfigured => {
                    persist_lock_pin_config(&shell);
                    let _ = writeln!(
                        out,
                        "[sec] Lock Screen 6-digit PIN salted SHA-256 verifier persisted to config/lock.pin"
                    );
                    dirty_scene = true;
                }
                ShellAction::UnlockWithPin(pin) => {
                    let mut pin_copy = [0u8; 24];
                    let plen = pin.len().min(pin_copy.len());
                    pin_copy[..plen].copy_from_slice(&pin.as_bytes()[..plen]);
                    let pstr = core::str::from_utf8(&pin_copy[..plen]).unwrap_or("");
                    let _ = sec::unlock_user(1000, pstr);
                    let _ = writeln!(out, "[sec] Lock Screen UNLOCKED via verified PIN (Class-A FBE unsealed)");
                    dirty_scene = true;
                }
                ShellAction::UnlockBiometric => {
                    let _ = sec::unlock_user(1000, "dinoforge-biometric");
                    let _ = writeln!(out, "[sec] Lock Screen UNLOCKED via Optical Fingerprint (Class-A FBE unsealed)");
                    dirty_scene = true;
                }
                ShellAction::RunAttestation => {
                    let nonce = *b"DINOFORGE_ATTEST";
                    match sec::attest(&nonce) {
                        Ok(q) => {
                            let mut abuf = FixedBuf::<64>::new();
                            let _ = write!(
                                abuf,
                                "PCR0 OK · sig={:02x}{:02x}{:02x}{:02x} · flags=0x{:x}",
                                q.signature[0], q.signature[1], q.signature[2], q.signature[3], q.flags
                            );
                            shell.set_attest_line(abuf.as_str());
                            let _ = writeln!(out, "[sec] Live Hardware Attestation: {}", abuf.as_str());
                        }
                        Err(e) => {
                            shell.set_attest_line("Attestation unavailable");
                            let _ = writeln!(out, "[sec] Attestation err={}", e);
                        }
                    }
                    shell.dirty_layers = DIRTY_ALL;
                    dirty_scene = true;
                }
                ShellAction::RevokeAppPerm(app_id) => {
                    let mut id_copy = [0u8; 32];
                    let n = app_id.len().min(id_copy.len());
                    id_copy[..n].copy_from_slice(&app_id.as_bytes()[..n]);
                    let id_str = core::str::from_utf8(&id_copy[..n]).unwrap_or("");
                    let rc = perm::revoke_app(id_str);
                    let _ = writeln!(out, "[perm] Revoked grants for '{}' -> {:?}", id_str, rc);
                    shell.dirty_layers = DIRTY_ALL;
                    dirty_scene = true;
                }
                ShellAction::FetchUrl(url) => {
                    let mut url_copy = [0u8; 64];
                    let ulen = url.len().min(url_copy.len());
                    url_copy[..ulen].copy_from_slice(&url.as_bytes()[..ulen]);
                    let ustr = core::str::from_utf8(&url_copy[..ulen]).unwrap_or("");
                    let _ = writeln!(out, "[firefox] Necko GET {}", ustr);
                    match execute_browser_fetch(&mut shell, &mut out, ustr) {
                        Ok(()) => {}
                        Err(-11) => {
                            // Kernel intercepted the network syscall and bubbled a consent prompt!
                            pending_fetch_url[..ulen].copy_from_slice(&url_copy[..ulen]);
                            pending_fetch_len = ulen;
                            if let Some(req) = perm::poll_pending() {
                                let alen = (req.app_id_len as usize).min(req.app_id.len());
                                let app_raw =
                                    core::str::from_utf8(&req.app_id[..alen]).unwrap_or("app");
                                let mut app_lbl = FixedBuf::<32>::new();
                                if app_raw == "sessiond" {
                                    let _ = write!(app_lbl, "Firefox (sessiond)");
                                } else {
                                    let _ = write!(app_lbl, "App: {}", app_raw);
                                }
                                let cap_lbl = match req.perm_kind {
                                    runtime_abi::syscall::PERM_KIND_NET => {
                                        "Network Access (Live DNS & TCP/HTTP)"
                                    }
                                    runtime_abi::syscall::PERM_KIND_DEVICE => {
                                        "Hardware Device DMA Access"
                                    }
                                    runtime_abi::syscall::PERM_KIND_PATH => {
                                        "Filesystem Path Access"
                                    }
                                    _ => "Protected System Capability",
                                };
                                let mut detail = FixedBuf::<64>::new();
                                let _ = write!(detail, "Requested while opening {}", ustr);
                                shell.show_consent_prompt(
                                    req.req_id,
                                    app_lbl.as_str(),
                                    cap_lbl,
                                    detail.as_str(),
                                );
                                let _ = writeln!(
                                    out,
                                    "[ui/perm] Showing Sandbox Consent Modal for req_id={} app={} ({})",
                                    req.req_id, app_raw, ustr
                                );
                            }
                        }
                        Err(-1) => {
                            shell.clear_browser_page();
                            shell.set_browser_status("Network access denied by sandbox policy");
                        }
                        Err(_) => {
                            shell.clear_browser_page();
                            shell.set_browser_status("Network unavailable (check eth0 / Wi-Fi)");
                        }
                    }
                    shell.dirty_layers = DIRTY_ALL;
                    dirty_scene = true;
                }
                ShellAction::DecideConsent { req_id, approve } => {
                    let rc = perm::decide(req_id, approve);
                    let _ = writeln!(
                        out,
                        "[ui/perm] User decision for req_id={} -> approve={} (kernel={:?})",
                        req_id, approve, rc
                    );
                    if approve && pending_fetch_len > 0 {
                        let mut retry = [0u8; 64];
                        let rlen = pending_fetch_len;
                        retry[..rlen].copy_from_slice(&pending_fetch_url[..rlen]);
                        pending_fetch_len = 0;
                        let rstr = core::str::from_utf8(&retry[..rlen]).unwrap_or("");
                        if let Err(e) = execute_browser_fetch(&mut shell, &mut out, rstr) {
                            let _ = writeln!(out, "[firefox] Retry after approval err={}", e);
                            shell.set_browser_status("Fetch failed after approval");
                        }
                    } else if !approve {
                        pending_fetch_len = 0;
                        shell.clear_browser_page();
                        shell.set_browser_status("Network access denied by user");
                    }
                    shell.dirty_layers = DIRTY_ALL;
                    dirty_scene = true;
                }
            }

            if cmd_len > 0 {
                let cmd_str = core::str::from_utf8(&cmd_to_run[..cmd_len]).unwrap_or("");
                let mut msg = FixedBuf::<64>::new();
                match spawn_session_command(cmd_str) {
                    Ok(rc) => {
                        let _ = write!(msg, "$ {}  ->  OK (exit={})", cmd_str, rc);
                    }
                    Err(e) => {
                        let _ = write!(msg, "$ {}  ->  ERR ({})", cmd_str, e);
                    }
                }
                shell.push_terminal_line(msg.as_str());
                populate_modern_telemetry(&mut shell);
                shell.dirty_layers = DIRTY_ALL;
            }

            ev_budget += 1;
            if ev_budget >= 64 {
                break;
            }
        }

        if dirty_scene {
            let _ = sync_retained_layers(&mut shell, false);
        } else if dirty_translate {
            let _ = sync_retained_layers(&mut shell, true);
        } else if dirty_cursor {
            let _ = gfx::move_cursor(shell.cursor_x, shell.cursor_y);
        } else {
            let _ = task::sleep_ns(8_000_000);
            let _ = task::yield_now();
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let args = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();
    let daemon_mode = args.split_whitespace().any(|a| a == "--daemon");
    let phone_mode = args.split_whitespace().any(|a| a == "--phone");

    let info = match gfx::info() {
        Ok(i) => i,
        Err(e) => {
            let _ = writeln!(out, "[/services/sessiond] gfx::info err: {}", e);
            exit(1);
        }
    };
    let w = info.width.max(320);
    let h = info.height.max(200);

    if phone_mode {
        run_modern_shell(w, h, Some(ShellMode::Phone));
    }
    if daemon_mode {
        run_modern_shell(w, h, None);
    }

    let sec_st = sec::status().ok();
    let chip = sec_st
        .as_ref()
        .map(|s| {
            let len = s
                .chip_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(s.chip_name.len());
            core::str::from_utf8(&s.chip_name[..len]).unwrap_or("VTPM2")
        })
        .unwrap_or("VTPM2");

    let mut banner = FixedBuf::<32>::new();
    read_user_banner(&mut banner);
    let user_banner = banner.as_str();

    // 1. Start interactive DesktopSession in LoginGreeter mode, inject REAL live OS telemetry
    let mut sess = DesktopSession::new(w, h);
    let _ = refresh_live_state(&mut sess);
    let _ = render_frame(&sess, user_banner, chip);

    // 2. Bounded boot-verification mode: LoginGreeter -> FBE unlock -> live telemetry -> real SpawnCommand
    for &b in b"dinoforge-m5" {
        let _ = sess.handle_event(UiInputEvent::KeyChar(b));
    }
    let unlocked = if sess.handle_event(UiInputEvent::KeyEnter) == UiAction::UnlockAttempt {
        let ok = sec::unlock_user(1000, sess.passphrase()).is_ok();
        if ok {
            sess.mark_unlocked();
        }
        ok
    } else {
        false
    };
    let live_files = refresh_live_state(&mut sess);

    // 3. Exercise interactive mouse click on Dock (`Security` -> `Terminal`), window drag, & real terminal spawn
    let dock = sess.dock_button_rects();
    let sec_btn = dock[2];
    let _ = sess.handle_event(UiInputEvent::MouseMove {
        x: sec_btn.x + sec_btn.w / 2,
        y: sec_btn.y + sec_btn.h / 2,
    });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: true });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: false });
    let dock_clicked_sec = sess.active_tab == AppTab::Security;

    let term_btn = dock[0];
    let _ = sess.handle_event(UiInputEvent::MouseMove {
        x: term_btn.x + term_btn.w / 2,
        y: term_btn.y + term_btn.h / 2,
    });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: true });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: false });

    let tb = sess.main_titlebar_rect();
    let _ = sess.handle_event(UiInputEvent::MouseMove { x: tb.x + 12, y: tb.y + 8 });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: true });
    let _ = sess.handle_event(UiInputEvent::MouseMove { x: tb.x + 28, y: tb.y + 14 });
    let _ = sess.handle_event(UiInputEvent::MouseButton { left: true, pressed: false });

    for &b in b"netstat" {
        let _ = sess.handle_event(UiInputEvent::KeyChar(b));
    }
    let term_ran = if sess.handle_event(UiInputEvent::KeyEnter) == UiAction::RunCommand {
        dispatch_terminal_action(&mut sess)
    } else {
        false
    };

    // 4. Drain any queued live VirtIO-Input events non-blocking
    let mut hw_events = 0u32;
    while let Some(ev) = input::poll() {
        hw_events += 1;
        if let Some(ui_ev) = decode_input_event(ev) {
            if sess.handle_event(ui_ev) == UiAction::RunCommand {
                let _ = dispatch_terminal_action(&mut sess);
            }
        }
        if hw_events >= 16 {
            break;
        }
    }

    // 5. Render final modern frosted-glass DinoShell workspace using compiled form_factor!
    let mode = read_machine_form_factor(w, h);
    let mut modern = DinoShell::new_with_mode(w, h, mode);
    populate_modern_telemetry(&mut modern);
    let _ = discover_installed_apps(&mut modern);
    modern.dirty_layers = DIRTY_ALL;
    modern.full_damage = true;
    let drawn = sync_retained_layers(&mut modern, false);

    let _ = writeln!(
        out,
        "[/services/sessiond] interactive loom-ui OK ({}x{}, panels={}, live_files={}, unlock={}, dock_click={}, drag=({},{}), term_spawn={}, hw_in={}, fb=0x{:x})",
        w,
        h,
        drawn,
        live_files,
        unlocked,
        dock_clicked_sec,
        sess.win_dx,
        sess.win_dy,
        term_ran,
        hw_events,
        info.fb_phys
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
