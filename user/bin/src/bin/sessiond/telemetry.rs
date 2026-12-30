use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};
use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::{
    GFX_OP_CURSOR, GFX_OP_PRESENT, LoomGfxCmd, SEC_STATUS_FLAG_DEV_MODE_ACTIVE,
    SEC_STATUS_FLAG_VERIFIED_BOOT,
};
use runtime_loom_ui::{
    DesktopSession, DinoShell, MAX_TOTAL_LAYERS, ModernFrame, ShellMode, StyledTextSpan,
    layer_dirty_bit,
};
use runtime_syslib::proc::{MAP_ANON, MAP_PRIVATE, PROT_R, PROT_W};
use runtime_syslib::{File, accel, fs, gfx, perm, power, proc, sec};

static RETAINED_FRAME_VA: AtomicUsize = AtomicUsize::new(0);

fn retained_frame_ptr<'a>() -> Option<*mut ModernFrame<'a>> {
    let cur = RETAINED_FRAME_VA.load(Ordering::Acquire);
    if cur != 0 {
        return Some(cur as *mut ModernFrame<'a>);
    }
    let bytes = ((core::mem::size_of::<ModernFrame<'static>>() + 4095) & !4095) as u64;
    let va = proc::mmap_anon(0, bytes, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON, 0, 0).ok()?;
    let ptr = va as usize as *mut ModernFrame<'a>;
    unsafe {
        let cmds_ptr = core::ptr::addr_of_mut!((*ptr).cmds) as *mut LoomGfxCmd;
        let texts_ptr = core::ptr::addr_of_mut!((*ptr).texts) as *mut StyledTextSpan<'a>;
        for i in 0..runtime_loom_ui::MAX_MODERN_CMDS {
            cmds_ptr.add(i).write(LoomGfxCmd::empty());
        }
        core::ptr::addr_of_mut!((*ptr).cmd_len).write(0);
        for i in 0..runtime_loom_ui::MAX_MODERN_TEXTS {
            texts_ptr.add(i).write(StyledTextSpan::empty());
        }
        core::ptr::addr_of_mut!((*ptr).text_len).write(0);
    }
    RETAINED_FRAME_VA.store(va as usize, Ordering::Release);
    Some(ptr)
}

use crate::util::FixedBuf;

fn draw_cursor_overlay(x: u32, y: u32) {
    let cursor_cmds = [
        LoomGfxCmd { op: GFX_OP_CURSOR, x, y, w: 0, h: 0, radius: 0, color0: 0, color1: 0 },
        LoomGfxCmd { op: GFX_OP_PRESENT, x: 0, y: 0, w: 0, h: 0, radius: 0, color0: 0, color1: 0 },
    ];
    let _ = gfx::submit(&cursor_cmds);
}

pub fn read_user_banner(out: &mut FixedBuf<32>) {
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

pub fn refresh_live_state(sess: &mut DesktopSession) -> usize {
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
            let clen = st.chip_name.iter().position(|&b| b == 0).unwrap_or(st.chip_name.len());
            let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("VTPM2");
            let _ = write!(sec_buf, "{} MASK=0x{:X}\nFLAGS=0x{:X} FBE ACTIVE", chip, st.unlocked_mask, st.flags);
        }
        Err(e) => {
            let _ = write!(sec_buf, "SEC UNAVAIL ({})", e);
        }
    }

    let mut gpu_buf = FixedBuf::<96>::new();
    match accel::query() {
        Ok(desc) => {
            let ilen = desc.isa_name.iter().position(|&b| b == 0).unwrap_or(desc.isa_name.len());
            let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("GPU");
            let vram_mib = desc.vram_bytes / (1024 * 1024);
            let _ = write!(gpu_buf, "{} {}CU\nVRAM={}MB Q={}", isa, desc.compute_units, vram_mib, desc.max_queues);
        }
        Err(e) => {
            let _ = write!(gpu_buf, "GPU UNAVAIL ({})", e);
        }
    }

    sess.update_live_state(&file_entries[..file_count], sec_buf.as_str(), gpu_buf.as_str());
    file_count
}

pub fn render_frame(sess: &DesktopSession, user_banner: &str, chip: &str) -> usize {
    let frame = sess.compose_frame(user_banner, chip);
    let drawn = gfx::submit_deferred(frame.cmds()).unwrap_or(0);
    for t in frame.texts() {
        let _ = gfx::draw_text(t.x, t.y, t.rgba, t.text);
    }
    draw_cursor_overlay(sess.cursor_x, sess.cursor_y);
    drawn
}

pub fn sync_retained_layers(shell: &mut DinoShell, translate_only: bool) -> usize {
    let mut drawn = 0usize;
    let dirty_mask = if translate_only { 0 } else { shell.dirty_layers };

    if dirty_mask != 0
        && let Some(frame_ptr) = retained_frame_ptr()
    {
        for lid in 1..=MAX_TOTAL_LAYERS {
            if shell.is_external_content_layer(lid) {
                continue;
            }
            let bit = layer_dirty_bit(lid);
            if (dirty_mask & bit) == 0 {
                continue;
            }
            let (_, _, lw, lh, vis, _) = shell.layer_placement(lid);
            if !vis || lw == 0 || lh == 0 {
                continue;
            }
            let _ = gfx::layer_begin(lid, lw, lh);
            let frame = unsafe { &mut *frame_ptr };
            shell.compose_layer_into(lid, frame);
            if !frame.cmds().is_empty() {
                drawn += gfx::submit_deferred(frame.cmds()).unwrap_or(0);
            }
            for t in frame.texts() {
                let _ = gfx::draw_text_sized(t.x, t.y, t.rgba, t.size_px, t.bold, t.text);
            }
            frame.clear();
            let _ = gfx::layer_end(lid);
        }
    }

    for lid in 1..=MAX_TOTAL_LAYERS {
        if let Some((bx, by, _, _, vis, z)) = shell.external_content_layer_placement(lid) {
            let _ = gfx::set_layer_props(lid, bx as i32, by as i32, z * 2 + 1, vis);
        } else {
            let (ox, oy, _, _, vis, z) = shell.layer_placement(lid);
            let _ = gfx::layer_place(lid, ox, oy, vis, z * 2);
        }
    }

    let full = shell.full_damage;
    let _ = gfx::composite_flush(shell.cursor_x, shell.cursor_y, full);
    shell.dirty_layers = 0;
    shell.full_damage = false;
    drawn
}

pub fn populate_modern_telemetry(shell: &mut DinoShell) {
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
        let ilen = desc.isa_name.iter().position(|&b| b == 0).unwrap_or(desc.isa_name.len());
        let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("Loom GPU");
        let mut gbuf = FixedBuf::<64>::new();
        if isa.contains(' ') {
            let _ = write!(gbuf, "{} · {} CU · Zero-Copy", isa, desc.compute_units);
        } else {
            let _ = write!(gbuf, "Loom {} · {} CU · Zero-Copy", isa, desc.compute_units);
        }
        shell.set_gpu_info(gbuf.as_str());
    }
    refresh_system_studio_telemetry(shell);
    if let Ok(st) = sec::status() {
        let clen = st.chip_name.iter().position(|&b| b == 0).unwrap_or(st.chip_name.len());
        let chip = core::str::from_utf8(&st.chip_name[..clen]).unwrap_or("vTPM 2.0");
        let mut sbuf = FixedBuf::<32>::new();
        let _ = write!(sbuf, "{} · 4-Class FBE", chip);
        shell.set_sec_chip(sbuf.as_str());
        shell.vault_unlocked = (st.unlocked_mask & 0x10) != 0;
        let attest_flags = sec::attest(b"DINOFORGE_ATTEST").ok().map(|q| q.flags);
        refresh_trust_telemetry(shell, Some(st.flags), attest_flags);
    } else {
        refresh_trust_telemetry(shell, None, None);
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
    refresh_live_grants_db(shell);
}

pub fn refresh_system_studio_telemetry(shell: &mut DinoShell) -> bool {
    if let Ok(st) = power::get_power_state() {
        shell.sync_system_studio(&st);
        true
    } else {
        false
    }
}

pub fn refresh_live_grants_db(shell: &mut DinoShell) {
    let mut gbuf = [0u8; 2048];
    if let Ok(n) = perm::list_grants(&mut gbuf)
        && let Ok(text) = core::str::from_utf8(&gbuf[..n])
    {
        shell.sync_live_grants_db(text);
    }
}

pub fn refresh_trust_telemetry(
    shell: &mut DinoShell,
    sec_flags_opt: Option<u32>,
    attest_flags_opt: Option<u32>,
) {
    let sec_flags = match sec_flags_opt {
        Some(f) => f,
        None => sec::status().map(|st| st.flags).unwrap_or(0),
    };
    let verified_boot = (sec_flags & SEC_STATUS_FLAG_VERIFIED_BOOT) != 0
        && (sec_flags & SEC_STATUS_FLAG_DEV_MODE_ACTIVE) == 0;
    let active_tier = if verified_boot {
        TrustTier::Tier2System
    } else {
        TrustTier::UnlockedDevSandbox
    };
    shell.sync_trust_status(sec_flags, attest_flags_opt, 0, 5, active_tier);
}

pub fn read_machine_form_factor(w: u32, h: u32) -> ShellMode {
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
