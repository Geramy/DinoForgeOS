//! Integration tests for `PhoneSession`, `DesktopSession`, `Flexbox`, and legacy `UiFrame`.

use runtime_loom_gfx::{DirectScanoutChip, HardwareSurface, LoomDesktopEngine};
use runtime_loom_ui::{
    AppTab, CameraMode, DesktopSession, DirtyRect, FlexDir, FormFactor, MAX_WINDOWS, OobeStep,
    Orientation, OskKey, PhoneAction, PhoneApp, PhoneLanguage, PhoneSession, Rect, SessionAction,
    SessionMode, SimMode, Sizing, UiAction, UiInputEvent, compose_desktop_workspace,
    render_cursor, solve_flex,
};

fn rect_center(r: Rect) -> (u32, u32) {
    (r.x + r.w / 2, r.y + r.h / 2)
}

fn tap_rect(sess: &mut PhoneSession, r: Rect) -> PhoneAction<'_> {
    let (cx, cy) = rect_center(r);
    sess.handle_tap(cx, cy)
}

fn tap_of<F: FnOnce(&PhoneSession) -> Rect>(sess: &mut PhoneSession, f: F) -> PhoneAction<'_> {
    let r = f(sess);
    tap_rect(sess, r)
}

fn tap_key(sess: &mut PhoneSession, key: OskKey) -> PhoneAction<'_> {
    let (cx, cy) = sess
        .keyboard
        .key_center(key)
        .expect("expected key to exist in current OSK layout");
    assert_eq!(sess.keyboard.hit_test(cx, cy), Some(key));
    sess.handle_tap(cx, cy)
}

// -----------------------------------------------------------------------------
// PhoneSession & Unified Responsive Shell Tests
// -----------------------------------------------------------------------------

#[test]
fn full_oobe_wizard_via_simulated_finger_taps_reaches_home() {
    let mut phone = PhoneSession::new_edge70_fusion();
    assert_eq!(phone.width, 1272);
    assert_eq!(phone.height, 2772);
    assert_eq!(phone.orientation, Orientation::Portrait);
    assert_eq!(phone.form_factor, FormFactor::Phone);
    assert_eq!(phone.oobe_step, OobeStep::Welcome);

    // 1. Welcome -> Language
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_primary_button_rect()),
        PhoneAction::Redraw
    );
    assert_eq!(phone.oobe_step, OobeStep::Language);

    // 2. Language: tap Español, then back to English, then Next -> Wi-Fi
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_option_rect(1)),
        PhoneAction::Redraw
    );
    assert_eq!(phone.language, PhoneLanguage::Espanol);
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_option_rect(0)),
        PhoneAction::Redraw
    );
    assert_eq!(phone.language, PhoneLanguage::English);
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_primary_button_rect()),
        PhoneAction::Redraw
    );
    assert_eq!(phone.oobe_step, OobeStep::WifiSetup);

    // 3. Wi-Fi Setup: select second SSID (`HomeMesh-WiFi7`), type passphrase via QWERTY OSK
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_wifi_row_rect(1)),
        PhoneAction::Redraw
    );
    assert_eq!(phone.selected_wifi().ssid, "HomeMesh-WiFi7");

    assert_eq!(tap_key(&mut phone, OskKey::Shift), PhoneAction::Redraw);
    assert_eq!(tap_key(&mut phone, OskKey::Char(b'D')), PhoneAction::Redraw);
    assert_eq!(tap_key(&mut phone, OskKey::Shift), PhoneAction::Redraw);
    for &c in b"ino" {
        assert_eq!(tap_key(&mut phone, OskKey::Char(c)), PhoneAction::Redraw);
    }
    assert_eq!(
        tap_key(&mut phone, OskKey::ToggleNumbers),
        PhoneAction::Redraw
    );
    assert_eq!(tap_key(&mut phone, OskKey::Char(b'7')), PhoneAction::Redraw);
    assert_eq!(phone.wifi_passphrase(), "Dino7");

    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_primary_button_rect()),
        PhoneAction::ConnectWifi {
            ssid: "HomeMesh-WiFi7",
            passphrase: "Dino7",
        }
    );
    assert!(phone.status.wifi_connected);
    assert_eq!(phone.oobe_step, OobeStep::CellularSetup);

    // 4. Cellular Setup: choose eSIM and activate -> SecuritySetup
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_option_rect(1)),
        PhoneAction::Redraw
    );
    assert_eq!(phone.sim_mode, SimMode::Esim);
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_primary_button_rect()),
        PhoneAction::ActivateCellular(SimMode::Esim)
    );
    assert!(phone.cellular_active);
    assert_eq!(phone.oobe_step, OobeStep::SecuritySetup);

    // 5. Security Setup: enter 6-digit PIN via Numeric OSK + Goodix FP enroll 0 -> 100%
    for &digit in b"258042" {
        assert_eq!(
            tap_key(&mut phone, OskKey::Char(digit)),
            PhoneAction::Redraw
        );
    }
    assert_eq!(phone.pin(), "258042");

    for expected_pct in [25u8, 50, 75, 100] {
        assert_eq!(
            tap_of(&mut phone, |p| p.oobe_fingerprint_sensor_rect()),
            PhoneAction::Redraw
        );
        assert_eq!(phone.fingerprint_progress, expected_pct);
    }

    // Finish Setup -> Complete & Home!
    assert_eq!(
        tap_of(&mut phone, |p| p.oobe_primary_button_rect()),
        PhoneAction::OobeCompleted
    );
    assert!(phone.is_oobe_complete());
    assert_eq!(phone.active_app, PhoneApp::Home);
}

#[test]
fn camera_mode_switcher_flash_and_shutter_actions_work() {
    let mut phone = PhoneSession::new_edge70_fusion();
    phone.oobe_step = OobeStep::Complete;

    let cam_tile = phone.home_tile_rect(PhoneApp::Camera).unwrap();
    assert_eq!(tap_rect(&mut phone, cam_tile), PhoneAction::Redraw);
    assert_eq!(phone.active_app, PhoneApp::Camera);
    assert_eq!(phone.camera_mode, CameraMode::Back50Mp);

    assert_eq!(
        tap_of(&mut phone, |p| p.camera_mode_rect(CameraMode::Front32Mp)),
        PhoneAction::Redraw
    );
    assert_eq!(
        tap_of(&mut phone, |p| p.camera_shutter_rect()),
        PhoneAction::CapturePhoto {
            mode: CameraMode::Front32Mp,
            flash: false,
        }
    );

    assert_eq!(
        tap_of(&mut phone, |p| p.camera_flash_rect()),
        PhoneAction::Redraw
    );
    assert!(phone.camera_flash);
    assert_eq!(
        tap_of(&mut phone, |p| p.camera_mode_rect(CameraMode::DualBackFusion)),
        PhoneAction::Redraw
    );
    assert_eq!(
        tap_of(&mut phone, |p| p.camera_shutter_rect()),
        PhoneAction::CapturePhoto {
            mode: CameraMode::DualBackFusion,
            flash: true,
        }
    );
    assert_eq!(phone.photos_captured, 2);

    let bar = phone.home_bar_rect();
    phone.handle_event(UiInputEvent::TouchDown {
        x: phone.width / 2,
        y: bar.y + bar.h / 2,
    });
    assert_eq!(
        phone.handle_event(UiInputEvent::TouchUp {
            x: phone.width / 2,
            y: bar.y - 120,
        }),
        PhoneAction::Redraw
    );
    assert_eq!(phone.active_app, PhoneApp::Home);
}

#[test]
fn dialer_touch_pad_dials_toggles_audio_and_hangs_up() {
    let mut phone = PhoneSession::new_edge70_fusion();
    phone.oobe_step = OobeStep::Complete;

    let dial_tile = phone.home_tile_rect(PhoneApp::Dialer).unwrap();
    assert_eq!(tap_rect(&mut phone, dial_tile), PhoneAction::Redraw);
    assert_eq!(phone.active_app, PhoneApp::Dialer);

    for &ch in b"5550199*" {
        assert_eq!(tap_key(&mut phone, OskKey::Char(ch)), PhoneAction::Redraw);
    }
    assert_eq!(tap_key(&mut phone, OskKey::Backspace), PhoneAction::Redraw);
    assert_eq!(phone.dial_number(), "5550199");

    assert_eq!(
        tap_key(&mut phone, OskKey::Call),
        PhoneAction::Dial("5550199")
    );
    assert!(phone.in_call);

    let [spk, call_btn, mute] = phone.dialer_action_rects();
    assert_eq!(tap_rect(&mut phone, spk), PhoneAction::Redraw);
    assert!(phone.speakerphone);
    assert_eq!(tap_rect(&mut phone, mute), PhoneAction::Redraw);
    assert!(phone.call_muted);

    assert_eq!(tap_rect(&mut phone, call_btn), PhoneAction::Hangup);
    assert!(!phone.in_call);
}

#[test]
fn portrait_to_landscape_relayout_and_dirty_rect_skip_on_idle() {
    let mut phone = PhoneSession::new_edge70_fusion();
    phone.oobe_step = OobeStep::Complete;
    assert_eq!(phone.orientation, Orientation::Portrait);
    assert!(phone.landscape_dock_rect().is_none());
    assert!(phone.needs_redraw());

    let mut fb = [0u32; 240 * 480];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0xE100_0000, 240, 480, 240, true);
    phone.clear_damage();
    assert!(!phone.needs_redraw());
    assert_eq!(phone.take_damage(), None);
    assert_eq!(phone.render_if_dirty(&mut surf), None);

    assert_eq!(phone.handle_tap(10, 10), PhoneAction::None);
    assert!(!phone.needs_redraw());

    phone.set_clock("10:15");
    assert!(phone.needs_redraw());
    let bar_dmg = phone.take_damage().expect("clock update must mark damage");
    assert_eq!(bar_dmg, DirtyRect::from_rect(phone.status_bar_rect()));
    assert!(bar_dmg.h < phone.height / 4);
    assert!(!phone.needs_redraw());

    phone.relayout(2772, 1272);
    assert_eq!(phone.orientation, Orientation::Landscape);
    assert!(phone.needs_redraw());
    let full_dmg = phone.take_damage().unwrap();
    assert_eq!(
        full_dmg,
        DirtyRect {
            x: 0,
            y: 0,
            w: 2772,
            h: 1272,
        }
    );

    let dock = phone
        .landscape_dock_rect()
        .expect("Landscape must expose side-dock");
    assert!(dock.w > 0 && dock.x == 0);
    let ws = phone.workspace_rect();
    assert!(ws.x > dock.x + dock.w);

    let cam_dock = phone.landscape_dock_item_rect(PhoneApp::Camera).unwrap();
    assert_eq!(tap_rect(&mut phone, cam_dock), PhoneAction::Redraw);
    assert_eq!(phone.active_app, PhoneApp::Camera);

    phone.clear_damage();
    assert_eq!(
        tap_of(&mut phone, |p| p.camera_flash_rect()),
        PhoneAction::Redraw
    );
    let flash_dmg = phone.take_damage().unwrap();
    assert_eq!(flash_dmg, DirtyRect::from_rect(phone.camera_flash_rect()));
    assert!(flash_dmg.w < phone.width && flash_dmg.h < phone.height);
}

#[test]
fn swipe_glide_typing_decodes_words_commands_and_raw_fallback() {
    let mut phone = PhoneSession::new(390, 844);
    phone.oobe_step = OobeStep::Complete;
    phone.active_app = PhoneApp::Terminal;
    phone.sync_keyboard_geometry();

    let pts_ping = [
        phone.keyboard.key_center(OskKey::Char(b'p')).unwrap(),
        phone.keyboard.key_center(OskKey::Char(b'i')).unwrap(),
        phone.keyboard.key_center(OskKey::Char(b'n')).unwrap(),
        phone.keyboard.key_center(OskKey::Char(b'g')).unwrap(),
    ];
    phone.handle_event(UiInputEvent::TouchDown {
        x: pts_ping[0].0,
        y: pts_ping[0].1,
    });
    assert!(phone.keyboard.swipe_is_active());
    for &(x, y) in &pts_ping[1..3] {
        assert_eq!(
            phone.handle_event(UiInputEvent::TouchMove { x, y }),
            PhoneAction::Redraw
        );
    }
    assert!(phone.keyboard.swipe_trail().len() >= 3);
    assert_eq!(
        phone.handle_event(UiInputEvent::TouchUp {
            x: pts_ping[3].0,
            y: pts_ping[3].1,
        }),
        PhoneAction::Redraw
    );
    assert_eq!(phone.terminal_command(), "ping");
    assert_eq!(
        phone.handle_event(UiInputEvent::KeyEnter),
        PhoneAction::RunTerminalCommand("ping")
    );

    let mut kb = phone.keyboard;
    let (hx, hy) = kb.key_center(OskKey::Char(b'h')).unwrap();
    let (ex, ey) = kb.key_center(OskKey::Char(b'e')).unwrap();
    let (lx, ly) = kb.key_center(OskKey::Char(b'l')).unwrap();
    let (ox, oy) = kb.key_center(OskKey::Char(b'o')).unwrap();
    assert!(kb.swipe_begin(hx, hy));
    kb.swipe_move(ex, ey);
    kb.swipe_move(lx, ly);
    kb.swipe_move(ox, oy);
    assert_eq!(kb.swipe_path(), "helo");
    assert_eq!(kb.swipe_end(), Some("hello"));

    let (ax, ay) = kb.key_center(OskKey::Char(b'a')).unwrap();
    assert!(kb.swipe_begin(hx, hy));
    kb.swipe_move(ox, oy);
    kb.swipe_move(lx, ly);
    kb.swipe_move(ax, ay);
    assert_eq!(kb.swipe_end(), Some("hola"));

    let (qx, qy) = kb.key_center(OskKey::Char(b'q')).unwrap();
    let (zx, zy) = kb.key_center(OskKey::Char(b'z')).unwrap();
    let (xx, xy) = kb.key_center(OskKey::Char(b'x')).unwrap();
    assert!(kb.swipe_begin(qx, qy));
    kb.swipe_move(zx, zy);
    kb.swipe_move(xx, xy);
    assert_eq!(kb.swipe_end(), Some("qzx"));
}

#[test]
fn unified_responsive_shell_adapts_phone_tablet_laptop_desktop() {
    let mut shell = PhoneSession::new(390, 844);
    shell.oobe_step = OobeStep::Complete;
    shell.active_app = PhoneApp::Messages;
    shell.sync_keyboard_geometry();

    assert_eq!(shell.form_factor, FormFactor::Phone);
    assert_eq!(shell.orientation, Orientation::Portrait);
    assert!(shell.is_osk_shown());
    assert!(shell.landscape_dock_rect().is_none());
    assert!(shell.secondary_pane_rect().is_none());

    shell.relayout(960, 720);
    assert_eq!(shell.form_factor, FormFactor::Tablet);
    assert_eq!(shell.orientation, Orientation::Landscape);
    assert!(shell.is_osk_shown());
    let expanded_dock = shell.landscape_dock_rect().expect("tablet has side-dock");
    shell.toggle_dock();
    assert!(shell.dock_collapsed);
    let collapsed_dock = shell.landscape_dock_rect().unwrap();
    assert!(collapsed_dock.w < expanded_dock.w);
    shell.set_secondary_app(Some(PhoneApp::Files));
    let sec = shell
        .secondary_pane_rect()
        .expect("tablet supports split-view");
    assert!(sec.x >= shell.workspace_rect().x + shell.workspace_rect().w);

    shell.relayout(1440, 900);
    assert_eq!(shell.form_factor, FormFactor::LaptopDesktop);
    assert_eq!(shell.orientation, Orientation::Landscape);
    assert!(!shell.is_osk_shown());
    assert!(shell.secondary_pane_rect().is_some());

    let ws = shell.workspace_rect();
    assert_eq!(
        shell.handle_event(UiInputEvent::TouchDown {
            x: ws.x + 20,
            y: ws.y + 20,
        }),
        PhoneAction::Redraw
    );
    assert!(shell.is_osk_shown());
}

#[test]
fn phone_shell_renders_cleanly_to_hardware_surface_and_scales_to_compact_portrait() {
    let mut phone = PhoneSession::new(240, 480);
    phone.oobe_step = OobeStep::Complete;
    phone.active_app = PhoneApp::Messages;
    phone.sync_keyboard_geometry();

    for &c in b"hi" {
        assert_eq!(tap_key(&mut phone, OskKey::Char(c)), PhoneAction::Redraw);
    }
    assert_eq!(
        tap_of(&mut phone, |p| p.messages_send_rect()),
        PhoneAction::SendSms {
            recipient: "+15550199",
            body: "hi",
        }
    );

    let mut fb = [0u32; 240 * 480];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0xE100_0000, 240, 480, 240, true);
    let dmg = phone
        .render_if_dirty(&mut surf)
        .expect("dirty frame must render");
    assert!(!dmg.is_empty());
    assert!(!phone.needs_redraw());
    assert_eq!(phone.render_if_dirty(&mut surf), None);

    let drawn = fb.iter().filter(|&&px| px != 0).count();
    assert!(drawn > 240 * 400);
    let frame = phone.compose_frame();
    assert!(frame.cmds().len() >= 30);
    assert!(frame.texts().len() >= 30);
}

// -----------------------------------------------------------------------------
// Flexbox, Legacy UiFrame & DesktopSession Tests
// -----------------------------------------------------------------------------

#[test]
fn flexbox_layout_is_deterministic_and_non_overlapping() {
    let [a, b] = solve_flex(
        Rect {
            x: 0,
            y: 0,
            w: 1000,
            h: 600,
        },
        FlexDir::Row,
        10,
        20,
        [Sizing::Percent(60), Sizing::Grow(1)],
    );
    assert_eq!(a.x, 10);
    assert_eq!(a.w, 576);
    assert_eq!(b.x, a.x + a.w + 20);
    assert_eq!(b.x + b.w, 990);
}

#[test]
fn loom_ui_renders_desktop_and_text_to_hardware_buffer() {
    let mut fb = [0u32; 320 * 200];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0x8000_0000, 320, 200, 320, true);
    let mut eng = LoomDesktopEngine::new(DirectScanoutChip::new(), 320, 200);
    let frame = compose_desktop_workspace(320, 200, "USER GERAMY", "VTPM2 FBE");
    assert!(eng.render_frame(frame.cmds(), Some(&mut surf)));
    for t in frame.texts() {
        surf.draw_text(t.x, t.y, t.rgba, t.text);
    }
    assert_ne!(fb[0], 0);
    assert!(frame.cmds().len() >= 7);
    assert!(frame.texts().len() >= 7);
}

#[test]
fn login_greeter_passphrase_enter_unlocks_workspace() {
    let mut sess = DesktopSession::new(640, 400);
    assert_eq!(sess.mode, SessionMode::LoginGreeter);
    for &b in b"dino" {
        assert_eq!(sess.handle_event(UiInputEvent::KeyChar(b)), UiAction::Redraw);
    }
    assert_eq!(sess.passphrase(), "dino");

    let greeter = sess.compose_frame("GERAMY", "VTPM2 FBE");
    assert!(greeter.texts().iter().any(|t| t.text == "****"));

    assert_eq!(
        sess.handle_event(UiInputEvent::KeyEnter),
        UiAction::UnlockAttempt
    );
    sess.mark_unlocked();
    assert_eq!(sess.mode, SessionMode::Workspace);
    assert_eq!(sess.passphrase(), "");
}

#[test]
fn clicking_dock_tabs_switches_active_app_tab() {
    let mut sess = DesktopSession::new(640, 400);
    sess.mark_unlocked();
    assert_eq!(sess.active_tab, AppTab::Terminal);

    let dock = sess.dock_button_rects();
    let expected = [
        AppTab::Terminal,
        AppTab::Files,
        AppTab::Security,
        AppTab::GpuDma,
    ];
    for (rect, tab) in dock.iter().zip(expected.iter()).rev() {
        let cx = rect.x + rect.w / 2;
        let cy = rect.y + rect.h / 2;
        assert_eq!(
            sess.handle_event(UiInputEvent::MouseMove { x: cx, y: cy }),
            UiAction::Redraw
        );
        assert_eq!(
            sess.handle_event(UiInputEvent::MouseButton {
                left: true,
                pressed: true,
            }),
            UiAction::Redraw
        );
        assert_eq!(sess.active_tab, *tab);
        sess.handle_event(UiInputEvent::MouseButton {
            left: true,
            pressed: false,
        });
    }
    assert_eq!(sess.open_window_count(), 4);
}

#[test]
fn dragging_titlebar_updates_window_offset_cleanly() {
    let mut sess = DesktopSession::new(800, 600);
    sess.mark_unlocked();
    let bar = sess.main_titlebar_rect();
    let start_x = bar.x + 20;
    let start_y = bar.y + 8;

    sess.handle_event(UiInputEvent::MouseMove {
        x: start_x,
        y: start_y,
    });
    assert_eq!(
        sess.handle_event(UiInputEvent::MouseButton {
            left: true,
            pressed: true,
        }),
        UiAction::Redraw
    );
    assert!(sess.dragging);

    sess.handle_event(UiInputEvent::MouseMove {
        x: start_x + 45,
        y: start_y + 25,
    });
    assert_eq!(sess.win_dx, 45);
    assert_eq!(sess.win_dy, 25);

    assert_eq!(
        sess.handle_event(UiInputEvent::MouseButton {
            left: true,
            pressed: false,
        }),
        UiAction::Redraw
    );
    assert!(!sess.dragging);

    sess.handle_event(UiInputEvent::MouseMove {
        x: start_x + 100,
        y: start_y + 80,
    });
    assert_eq!(sess.win_dx, 45);
    assert_eq!(sess.win_dy, 25);
}

#[test]
fn live_state_injection_multi_window_and_terminal_spawn_action() {
    let mut sess = DesktopSession::new(800, 600);
    sess.mark_unlocked();

    sess.open_window(AppTab::Files);
    let pre = sess.compose_frame("GERAMY", "VTPM2");
    assert!(!pre.texts().iter().any(|t| t.text.contains("FBE VAULT MOUNTED")));
    assert!(pre.texts().iter().any(|t| t.text == "NO FILES LOADED"));

    sess.update_live_state(
        &[
            "bin/ls",
            "bin/gpu-test",
            "hello.txt",
            "sys/loom/gpu0/vec_add.loom",
        ],
        "TPM2 SEALED UID=1000\nFBE XTS-256 UNLOCKED",
        "GFX1151 40CU\nDMA FENCE=42 OK",
    );

    sess.open_window(AppTab::Terminal);
    sess.open_window(AppTab::Files);
    sess.open_window(AppTab::Security);
    sess.open_window(AppTab::GpuDma);
    assert_eq!(sess.open_window_count(), MAX_WINDOWS);
    assert_eq!(sess.focused_window_index(), AppTab::GpuDma.index());

    let frame = sess.compose_frame("GERAMY", "VTPM2");
    assert!(frame.texts().iter().any(|t| t.text == "bin/ls"));
    assert!(frame.texts().iter().any(|t| t.text == "TPM2 SEALED UID=1000"));
    assert!(frame.texts().iter().any(|t| t.text == "GFX1151 40CU"));
    assert!(!frame.texts().iter().any(|t| t.text == "FBE VAULT MOUNTED"));

    sess.focus_window(AppTab::Terminal.index());
    for &b in b"gpu-test --verify" {
        assert_eq!(sess.handle_event(UiInputEvent::KeyChar(b)), UiAction::Redraw);
    }
    assert_eq!(
        sess.handle_event(UiInputEvent::KeyEnter),
        UiAction::RunCommand
    );
    assert_eq!(
        sess.handle_terminal_command(),
        SessionAction::SpawnCommand("gpu-test --verify")
    );

    sess.push_terminal_output("GPU VEC_ADD PASS");
    let term_frame = sess.compose_frame("GERAMY", "VTPM2");
    assert!(term_frame.texts().iter().any(|t| t.text == "GPU VEC_ADD PASS"));

    for &b in b"clear" {
        sess.handle_event(UiInputEvent::KeyChar(b));
    }
    assert_eq!(
        sess.handle_event(UiInputEvent::KeyEnter),
        UiAction::RunCommand
    );
    assert_eq!(
        sess.handle_terminal_command(),
        SessionAction::ClearTerminal
    );
}

#[test]
fn terminal_typing_and_enter_emits_run_command_and_records_history() {
    let mut sess = DesktopSession::new(640, 400);
    sess.mark_unlocked();
    assert_eq!(sess.active_tab, AppTab::Terminal);

    for &b in b"ls /binx" {
        assert_eq!(sess.handle_event(UiInputEvent::KeyChar(b)), UiAction::Redraw);
    }
    assert_eq!(
        sess.handle_event(UiInputEvent::KeyBackspace),
        UiAction::Redraw
    );
    assert_eq!(sess.current_command(), "ls /bin");

    assert_eq!(
        sess.handle_event(UiInputEvent::KeyEnter),
        UiAction::RunCommand
    );
    assert_eq!(sess.current_command(), "");
    assert_eq!(sess.last_command(), Some("ls /bin"));
    assert_eq!(sess.history_entry(0), Some("ls /bin"));

    let frame = sess.compose_frame("GERAMY", "VTPM2");
    assert!(frame.texts().iter().any(|t| t.text == "ls /bin"));
}

#[test]
fn render_cursor_draws_nonzero_pixels_onto_hardware_surface() {
    let mut fb = [0u32; 320 * 200];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0x8000_0000, 320, 200, 320, true);
    render_cursor(&mut surf, 40, 30);

    let drawn = fb.iter().filter(|&&px| px != 0).count();
    assert!(drawn > 20);
    assert_ne!(fb[30 * 320 + 40], 0);
    assert_eq!(fb[32 * 320 + 41], 0x00FF_FFFF);
}
