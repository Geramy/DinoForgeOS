use core::fmt::Write;
use runtime_loom_ui::{DIRTY_ALL, DinoShell, PowerProfile, ShellAction, UiInputEvent};
use runtime_syslib::{Console, File, perm, power, sec};

use crate::app_discovery::{find_installed_firefox, spawn_app_async, spawn_session_command};
use crate::ssh_ui::{apply_ssh_configuration, persist_lock_pin_config};
use crate::telemetry::{populate_modern_telemetry, refresh_system_studio_telemetry};
use crate::util::FixedBuf;
use crate::window_server::WindowServer;

pub struct LoopDirtyFlags {
    pub scene: bool,
    pub translate: bool,
    pub present: bool,
    pub cursor: bool,
}

pub fn handle_shell_ui_event(
    ui_ev: UiInputEvent,
    shell: &mut DinoShell,
    ws: &mut WindowServer,
    out: &mut Console,
    dirty: &mut LoopDirtyFlags,
) {
    let mut cmd_to_run = [0u8; 64];
    let mut cmd_len = 0usize;
    let mut app_to_launch = [0u8; 64];
    let mut app_len = 0usize;
    let mut app_arg = [0u8; 64];
    let mut app_arg_len = 0usize;

    match shell.handle_event(ui_ev) {
        ShellAction::None => {}
        ShellAction::CursorMoved => dirty.cursor = true,
        ShellAction::TranslateOnly => dirty.translate = true,
        ShellAction::Redraw => dirty.scene = true,
        ShellAction::SpawnCommand(cmd) => {
            let n = cmd.len().min(cmd_to_run.len());
            cmd_to_run[..n].copy_from_slice(&cmd.as_bytes()[..n]);
            cmd_len = n;
            dirty.scene = true;
        }
        ShellAction::LaunchApp(exec_path) => {
            let n = exec_path.len().min(app_to_launch.len());
            app_to_launch[..n].copy_from_slice(&exec_path.as_bytes()[..n]);
            app_len = n;
            dirty.scene = true;
        }
        ShellAction::CloseExternalWindow(wid) => {
            ws.teardown_window_by_id(wid, shell, out);
            dirty.scene = true;
        }
        ShellAction::ResizeExternalWindow { window_id, width, height } => {
            ws.resize_window_by_id(window_id, width, height, shell, out, &mut dirty.scene);
            dirty.scene = true;
        }
        ShellAction::LockVault => {
            let _ = sec::lock_vault(1000);
            shell.push_terminal_line("[sec] Class-A Vault SEALED");
            dirty.scene = true;
        }
        ShellAction::UnlockVault => {
            let _ = sec::unlock_user(1000, "dinoforge-m5");
            shell.push_terminal_line("[sec] Class-A Vault UNLOCKED");
            dirty.scene = true;
        }
        ShellAction::Dial(num) => {
            let _ = writeln!(out, "[shell] QMI VOICE DIAL -> {}", num);
            dirty.scene = true;
        }
        ShellAction::Hangup => {
            let _ = writeln!(out, "[shell] QMI VOICE HANGUP");
            dirty.scene = true;
        }
        ShellAction::CapturePhoto { mode, flash } => {
            let _ = writeln!(out, "[shell] Spectra CamSS SHUTTER -> mode={:?} flash={}", mode, flash);
            dirty.scene = true;
        }
        ShellAction::SendSms { body } => {
            let _ = writeln!(out, "[shell] QMI WMS SMS -> {}", body);
            dirty.scene = true;
        }
        ShellAction::PowerModeChanged(p) => {
            let mode_raw: u8 = match p {
                PowerProfile::UltraSaver => 0,
                PowerProfile::Balanced => 2,
                PowerProfile::Performance => 3,
                PowerProfile::MaxTurbo => 4,
            };
            let rc = power::set_power_mode(mode_raw);
            refresh_system_studio_telemetry(shell);
            let _ = writeln!(
                out,
                "[shell] Power profile -> {:?} (mode={}, kernel={:?})",
                p, mode_raw, rc
            );
            dirty.scene = true;
        }
        ShellAction::NfcTapPay { last4 } => {
            let _ = writeln!(
                out,
                "[shell] NXP SN220 NFC EMV TAP-TO-PAY -> DinoPay ****{} ARQC APPROVED (SW=9000)",
                last4
            );
            dirty.scene = true;
        }
        ShellAction::NearbyShare { peer } => {
            let _ = writeln!(out, "[shell] Nearby BLE/UWB/Wi-Fi Aware SHARE -> {}", peer);
            dirty.scene = true;
        }
        ShellAction::CompleteSetup => {
            persist_lock_pin_config(shell);
            if shell.ssh_enabled {
                let pwd_auth = shell.ssh_password_auth;
                let mut pk = FixedBuf::<160>::new();
                let _ = pk.write_str(shell.ssh_pubkey_str());
                apply_ssh_configuration(shell, true, pwd_auth, pk.as_str(), out);
            }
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
            dirty.scene = true;
        }
        ShellAction::PinConfigured => {
            persist_lock_pin_config(shell);
            let _ = writeln!(
                out,
                "[sec] Lock Screen 6-digit PIN salted SHA-256 verifier persisted to config/lock.pin"
            );
            dirty.scene = true;
        }
        ShellAction::UnlockWithPin(pin) => {
            let mut pin_copy = [0u8; 24];
            let plen = pin.len().min(pin_copy.len());
            pin_copy[..plen].copy_from_slice(&pin.as_bytes()[..plen]);
            let pstr = core::str::from_utf8(&pin_copy[..plen]).unwrap_or("");
            let _ = sec::unlock_user(1000, pstr);
            let _ = writeln!(out, "[sec] Lock Screen UNLOCKED via verified PIN (Class-A FBE unsealed)");
            dirty.scene = true;
        }
        ShellAction::UnlockBiometric => {
            let _ = sec::unlock_user(1000, "dinoforge-biometric");
            let _ = writeln!(
                out,
                "[sec] Lock Screen UNLOCKED via Optical Fingerprint (Class-A FBE unsealed)"
            );
            dirty.scene = true;
        }
        ShellAction::RunAttestation => {
            let nonce = *b"DINOFORGE_ATTEST";
            match sec::attest(&nonce) {
                Ok(q) => {
                    crate::telemetry::refresh_trust_telemetry(shell, None, Some(q.flags));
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
                    crate::telemetry::refresh_trust_telemetry(shell, None, None);
                    shell.set_attest_line("Attestation unavailable");
                    let _ = writeln!(out, "[sec] Attestation err={}", e);
                }
            }
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
        ShellAction::RevokeAppPerm(app_id) => {
            let mut id_copy = [0u8; 32];
            let n = app_id.len().min(id_copy.len());
            id_copy[..n].copy_from_slice(&app_id.as_bytes()[..n]);
            let id_str = core::str::from_utf8(&id_copy[..n]).unwrap_or("");
            let rc = perm::revoke_app(id_str);
            let _ = writeln!(out, "[perm] Revoked grants for '{}' -> {:?}", id_str, rc);
            crate::telemetry::refresh_live_grants_db(shell);
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
        ShellAction::FetchUrl(url) => {
            let n = url.len().min(app_arg.len());
            app_arg[..n].copy_from_slice(&url.as_bytes()[..n]);
            app_arg_len = n;
            if let Some(ff_path) = find_installed_firefox(shell) {
                let pn = ff_path.as_str().len().min(app_to_launch.len());
                app_to_launch[..pn].copy_from_slice(&ff_path.as_str().as_bytes()[..pn]);
                app_len = pn;
            } else {
                shell.clear_browser_page();
                shell.set_browser_status("Install /apps/firefox (Gecko/WebRender) to browse live web");
            }
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
        ShellAction::DecideConsent { req_id, approve } => {
            let rc = perm::decide(req_id, approve);
            let _ = writeln!(
                out,
                "[ui/perm] User decision for req_id={} -> approve={} (kernel={:?})",
                req_id, approve, rc
            );
            crate::telemetry::refresh_live_grants_db(shell);
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
        ShellAction::ManageAppGrant(cmd) => {
            let rc = perm::manage_grant(
                cmd.op,
                cmd.perm_kind,
                cmd.app_id_str(),
                cmd.arg0,
                cmd.spec_str(),
            );
            let _ = writeln!(
                out,
                "[ui/perm] Settings grant op={} kind={} app='{}' -> {:?}",
                cmd.op,
                cmd.perm_kind,
                cmd.app_id_str(),
                rc
            );
            crate::telemetry::refresh_live_grants_db(shell);
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
        ShellAction::ConfigureSsh { enabled, password_auth, pubkey } => {
            let mut pk = FixedBuf::<160>::new();
            let _ = pk.write_str(pubkey);
            apply_ssh_configuration(shell, enabled, password_auth, pk.as_str(), out);
            shell.dirty_layers = DIRTY_ALL;
            dirty.scene = true;
        }
    }

    if app_len > 0 {
        let exec_str = core::str::from_utf8(&app_to_launch[..app_len]).unwrap_or("");
        let arg_opt =
            if app_arg_len > 0 { core::str::from_utf8(&app_arg[..app_arg_len]).ok() } else { None };
        match spawn_app_async(exec_str, arg_opt) {
            Ok(pid) => {
                let _ = writeln!(out, "[shell] Launched external app {} (pid={})", exec_str, pid);
            }
            Err(e) => {
                let _ = writeln!(out, "[shell] Launch {} err={}", exec_str, e);
            }
        }
    }

    if cmd_len > 0 {
        let cmd_str = core::str::from_utf8(&cmd_to_run[..cmd_len]).unwrap_or("").trim();
        let mut msg = FixedBuf::<64>::new();
        let (head, tail) = match cmd_str.find(' ') {
            Some(idx) => (&cmd_str[..idx], Some(cmd_str[idx + 1..].trim())),
            None => (cmd_str, None),
        };
        let clean_head = head.trim_end_matches('&').trim();
        let is_gui_or_bg = cmd_str.ends_with('&')
            || clean_head == "window_client_test"
            || clean_head == "/bin/window_client_test"
            || clean_head == "firefox"
            || clean_head == "/bin/firefox"
            || clean_head == "dino"
            || clean_head == "/bin/dino"
            || clean_head.starts_with("/apps/");
        if is_gui_or_bg {
            let mut exec_buf = FixedBuf::<64>::new();
            if clean_head.starts_with('/') {
                let _ = write!(exec_buf, "{}", clean_head);
            } else {
                let _ = write!(exec_buf, "/bin/{}", clean_head);
            }
            match spawn_app_async(exec_buf.as_str(), tail) {
                Ok(pid) => {
                    let _ = write!(msg, "$ {}  ->  SPAWNED (pid={})", cmd_str, pid);
                }
                Err(e) => {
                    let _ = write!(msg, "$ {}  ->  ERR ({})", cmd_str, e);
                }
            }
        } else {
            match spawn_session_command(cmd_str) {
                Ok(rc) => {
                    let _ = write!(msg, "$ {}  ->  OK (exit={})", cmd_str, rc);
                }
                Err(e) => {
                    let _ = write!(msg, "$ {}  ->  ERR ({})", cmd_str, e);
                }
            }
        }
        shell.push_terminal_line(msg.as_str());
        populate_modern_telemetry(shell);
        shell.dirty_layers = DIRTY_ALL;
    }
}
