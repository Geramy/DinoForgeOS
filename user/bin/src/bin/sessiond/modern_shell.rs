use core::fmt::Write;
use runtime_abi::syscall::InputEventAbi;
use runtime_loom_ui::{
    DIRTY_ALL, DinoShell, LAYER_DOCK, LAYER_MENU, LAYER_OSK, LAYER_TOPBAR, SecuritySubTab,
    SettingsCategory, ShellApp, ShellMode, UiInputEvent,
};
use runtime_syslib::proc::{MAP_ANON, MAP_PRIVATE, PROT_R, PROT_W};
use runtime_syslib::{Console, File, exit, gfx, input, perm, proc, sec, task};

use crate::app_discovery::{discover_installed_apps, spawn_app_async};
use crate::shell_actions::{LoopDirtyFlags, handle_shell_ui_event};
use crate::ssh_ui::{load_lock_pin_config, refresh_ssh_status_from_daemons};
use crate::telemetry::{
    populate_modern_telemetry, read_machine_form_factor, refresh_system_studio_telemetry,
    sync_retained_layers,
};
use crate::util::FixedBuf;
use crate::window_server::WindowServer;

pub fn decode_input_event(ev: InputEventAbi) -> Option<UiInputEvent> {
    match ev.kind {
        1 => Some(UiInputEvent::KeyChar(ev.a as u8)),
        2 => Some(UiInputEvent::KeyEnter),
        3 => Some(UiInputEvent::KeyBackspace),
        4 => Some(UiInputEvent::MouseMove { x: ev.a, y: ev.b }),
        5 => Some(UiInputEvent::MouseButton { left: ev.a != 0, pressed: ev.b != 0 }),
        6 => Some(UiInputEvent::TouchDown { x: ev.a, y: ev.b }),
        7 => Some(UiInputEvent::TouchMove { x: ev.a, y: ev.b }),
        8 => Some(UiInputEvent::TouchUp { x: ev.a, y: ev.b }),
        10 => Some(UiInputEvent::HwButton { key: ev.a as u8, pressed: ev.b == 1 }),
        _ => None,
    }
}

fn poll_kernel_consent_modal(shell: &mut DinoShell, out: &mut Console, dirty_scene: &mut bool) {
    if shell.pending_consent.is_some() {
        return;
    }
    if let Some(req) = perm::poll_pending() {
        let alen = (req.app_id_len as usize).min(req.app_id.len());
        let app_raw = core::str::from_utf8(&req.app_id[..alen]).unwrap_or("app");
        let mut app_lbl = FixedBuf::<32>::new();
        let _ = write!(app_lbl, "App: {}", app_raw);
        let cap_lbl = match req.perm_kind {
            runtime_abi::syscall::PERM_KIND_NET => "Network Access (Live DNS & TCP/HTTP)",
            runtime_abi::syscall::PERM_KIND_DEVICE => "Hardware Device DMA Access",
            runtime_abi::syscall::PERM_KIND_PATH => "Filesystem Path Access",
            runtime_abi::syscall::PERM_KIND_CAMERA => "Camera Sensor Access",
            runtime_abi::syscall::PERM_KIND_AUDIO => "Audio Microphone & PCM Access",
            runtime_abi::syscall::PERM_KIND_LISTEN => "Listen Port / Server Bind Access",
            _ => "Protected System Capability",
        };
        shell.show_consent_prompt(
            req.req_id,
            app_lbl.as_str(),
            cap_lbl,
            "Explicit user consent required by kernel sandbox",
        );
        let _ = writeln!(
            out,
            "[ui/perm] Showing Sandbox Consent Modal for req_id={} app={}",
            req.req_id, app_raw
        );
        *dirty_scene = true;
    }
}

#[inline(never)]
pub fn run_modern_shell(
    w: u32,
    h: u32,
    mode_override: Option<ShellMode>,
    launch_exec: Option<&str>,
    skip_oobe: bool,
) -> ! {
    let mut out = Console;
    let my_pid = proc::getpid() as u32;
    {
        let mut pid_buf = [0u8; 32];
        if let Ok(f) = File::open("run/sessiond.pid")
            && let Ok(n) = f.read(&mut pid_buf, 0)
            && let Ok(s) = core::str::from_utf8(&pid_buf[..n])
            && let Ok(old_pid) = s.trim().parse::<u32>()
            && old_pid != 0
            && old_pid != my_pid
        {
            let _ = proc::kill_signal(old_pid, 0, 15);
        }
        let mut cur_pid = FixedBuf::<24>::new();
        let _ = writeln!(cur_pid, "{}", my_pid);
        let _ = runtime_syslib::fs::mkdir("run");
        if let Ok(f) = File::create("run/sessiond.pid") {
            let _ = f.write(cur_pid.as_str().as_bytes());
        }
    }
    let mode = mode_override.unwrap_or_else(|| read_machine_form_factor(w, h));
    let shell_sz = ((core::mem::size_of::<DinoShell>() + 4095) & !4095) as u64;
    let ws_sz = ((core::mem::size_of::<WindowServer>() + 4095) & !4095) as u64;
    let Ok(shell_va) = proc::mmap_anon(0, shell_sz, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON, 0, 0)
    else {
        let _ = writeln!(out, "[/services/sessiond] mmap_anon(DinoShell) failed");
        exit(1);
    };
    let Ok(ws_va) = proc::mmap_anon(0, ws_sz, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON, 0, 0)
    else {
        let _ = writeln!(out, "[/services/sessiond] mmap_anon(WindowServer) failed");
        exit(1);
    };
    let shell: &mut DinoShell = unsafe {
        let ptr = shell_va as usize as *mut DinoShell;
        core::ptr::write(ptr, DinoShell::new_with_mode(w, h, mode));
        &mut *ptr
    };
    let ws: &mut WindowServer = unsafe {
        let ptr = ws_va as usize as *mut WindowServer;
        core::ptr::write(ptr, WindowServer::new());
        &mut *ptr
    };
    populate_modern_telemetry(shell);
    refresh_ssh_status_from_daemons(shell);
    let discovered_apps = discover_installed_apps(shell);
    if !skip_oobe && launch_exec.is_none() {
        if File::open("config/setup.done").is_err() {
            shell.oobe_fullscreen = true;
            shell.setup_step = 0;
        } else if load_lock_pin_config(shell) {
            let _ = sec::lock_vault(1000);
            shell.lock_now();
        }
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

    for reserved_lid in [LAYER_TOPBAR, LAYER_DOCK, LAYER_OSK, LAYER_MENU] {
        let _ = gfx::layer_begin(reserved_lid, 1, 1);
        let _ = gfx::layer_end(reserved_lid);
        let _ = gfx::layer_place(reserved_lid, 0, 0, false, (reserved_lid + 1) * 2);
    }

    shell.dirty_layers = DIRTY_ALL;
    shell.full_damage = true;
    let _ = sync_retained_layers(shell, false);

    ws.init(&mut out);

    if let Some(exec_path) = launch_exec {
        match spawn_app_async(exec_path, None) {
            Ok(pid) => {
                let _ = writeln!(out, "[window-server] Spawned client {} (pid={})", exec_path, pid);
            }
            Err(e) => {
                let _ = writeln!(out, "[window-server] Failed spawning {}: err={}", exec_path, e);
            }
        }
    }

    let mut last_trust_paint: Option<(u32, u32)> = None;
    let mut last_studio_ns: u64 = proc::clock_now_ns();
    loop {
        let mut dirty = LoopDirtyFlags {
            scene: false,
            translate: false,
            present: false,
            cursor: false,
        };
        let mut ev_budget = 0u32;
        while let Some(ev) = input::poll() {
            let Some(ui_ev) = decode_input_event(ev) else { continue; };
            handle_shell_ui_event(ui_ev, shell, ws, &mut out, &mut dirty);
            ev_budget += 1;
            if ev_budget >= 64 {
                break;
            }
        }

        let now_ns = proc::clock_now_ns();
        if now_ns.saturating_sub(last_studio_ns) >= 400_000_000 {
            last_studio_ns = now_ns;
            if refresh_system_studio_telemetry(shell) && shell.dirty_layers != 0 {
                dirty.scene = true;
            }
        }

        ws.poll_ipc(shell, &mut out, &mut dirty.scene, &mut dirty.present, 0);
        ws.flush_all_events(shell);
        poll_kernel_consent_modal(shell, &mut out, &mut dirty.scene);

        let did_scene = dirty.scene;
        if dirty.scene {
            let _ = sync_retained_layers(shell, false);
        } else if dirty.translate {
            let _ = sync_retained_layers(shell, true);
        } else if dirty.present {
            let _ = gfx::composite_flush(shell.cursor_x, shell.cursor_y, false);
        } else if dirty.cursor {
            let _ = gfx::move_cursor(shell.cursor_x, shell.cursor_y);
        } else {
            ws.poll_ipc(shell, &mut out, &mut dirty.scene, &mut dirty.present, 0);
            ws.accept_pending(&mut out);
            if dirty.scene {
                let _ = sync_retained_layers(shell, false);
            } else if dirty.present {
                let _ = gfx::composite_flush(shell.cursor_x, shell.cursor_y, false);
            } else {
                let _ = task::yield_now();
            }
        }
        if did_scene
            && shell.focused_app() == Some(ShellApp::Settings)
            && shell.settings_category == SettingsCategory::Security
            && shell.trust.security_tab == SecuritySubTab::TrustAndPki
            && shell.pending_consent.is_none()
        {
            let key = (shell.trust.crl_check_count, shell.trust.boot_verify as u32);
            if last_trust_paint != Some(key) {
                last_trust_paint = Some(key);
                let _ = writeln!(
                    out,
                    "[/services/sessiond] TRUST_PKI_PAINTED checks={} boot={}",
                    shell.trust.crl_check_count,
                    shell.trust.boot_verify.short_label()
                );
            }
        }
    }
}
