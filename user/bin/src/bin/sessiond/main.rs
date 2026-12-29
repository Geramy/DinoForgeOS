#![no_std]
#![no_main]

//! `/services/sessiond` — Interactive DinoForgeOS Desktop & Login Session Manager (`loom-ui`).

mod app_discovery;
mod modern_shell;
mod shell_actions;
mod ssh_ui;
mod telemetry;
mod util;
mod window_server;
mod window_server_ops;

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_loom_ui::{
    AppTab, DIRTY_ALL, DesktopSession, DinoShell, ShellMode, UiAction, UiInputEvent,
};
use runtime_syslib::{Console, exit, gfx, input, proc, sec};

use crate::app_discovery::{discover_installed_apps, dispatch_terminal_action};
use crate::modern_shell::{decode_input_event, run_modern_shell};
use crate::telemetry::{
    populate_modern_telemetry, read_machine_form_factor, read_user_banner, refresh_live_state,
    render_frame, sync_retained_layers,
};
use crate::util::FixedBuf;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");
    let mut daemon_mode = false;
    let mut phone_mode = false;
    let mut skip_oobe = false;
    let mut launch_exec: Option<&str> = None;
    let mut tokens = [""; 16];
    let mut ntok = 0usize;
    if raw.contains('\0') {
        for tok in raw.split('\0').filter(|s| !s.is_empty()) {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    } else {
        for tok in raw.trim().split_whitespace() {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    }
    let start = if ntok > 0 && (tokens[0] == "sessiond" || tokens[0].ends_with("/sessiond")) {
        1
    } else {
        0
    };
    let mut iter = tokens[start..ntok].iter().copied();
    while let Some(tok) = iter.next() {
        match tok {
            "--daemon" => daemon_mode = true,
            "--phone" => phone_mode = true,
            "--desktop" | "--skip-oobe" => skip_oobe = true,
            "--launch" => {
                if let Some(p) = iter.next() {
                    launch_exec = Some(p);
                }
            }
            _ => {}
        }
    }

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
        run_modern_shell(w, h, Some(ShellMode::Phone), launch_exec, skip_oobe);
    }
    if daemon_mode || launch_exec.is_some() {
        run_modern_shell(w, h, None, launch_exec, skip_oobe);
    }

    let sec_st = sec::status().ok();
    let chip = sec_st
        .as_ref()
        .map(|s| {
            let len = s.chip_name.iter().position(|&b| b == 0).unwrap_or(s.chip_name.len());
            core::str::from_utf8(&s.chip_name[..len]).unwrap_or("VTPM2")
        })
        .unwrap_or("VTPM2");

    let mut banner = FixedBuf::<32>::new();
    read_user_banner(&mut banner);
    let user_banner = banner.as_str();

    let mut sess = DesktopSession::new(w, h);
    let _ = refresh_live_state(&mut sess);
    let _ = render_frame(&sess, user_banner, chip);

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

    let mut hw_events = 0u32;
    while let Some(ev) = input::poll() {
        hw_events += 1;
        if let Some(ui_ev) = decode_input_event(ev)
            && sess.handle_event(ui_ev) == UiAction::RunCommand
        {
            let _ = dispatch_terminal_action(&mut sess);
        }
        if hw_events >= 16 {
            break;
        }
    }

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
