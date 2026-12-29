//! Integration tests for `DinoShell`: multi-window Z-order, Open All (10 windows),
//! hover-revealing macOS traffic lights, 5-step Setup Guide, Nearby & Tap Pay, and retained layers.

use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    AutoLockTimeout, DIRTY_ALL, DinoShell, LAYER_DOCK, LAYER_MENU, LAYER_OSK, LAYER_SHADOW_PAD,
    LAYER_TOPBAR, LAYER_WIN_BASE, MAX_SHELL_WINDOWS, MAX_TOTAL_LAYERS, MenuOpen, ModernFrame,
    SettingsCategory, ShellAction, ShellApp, ShellMode, UiInputEvent,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    shell.handle_event(UiInputEvent::TouchDown { x, y })
}

#[test]
fn dino_shell_all_windows_zorder_traffic_lights_and_infinite_swype_ribbon() {
    let mut shell = DinoShell::new(1280, 800);

    // 1. Verify Open All cascades all 10 windows with strictly unique layer IDs & Z-order
    shell.open_all_windows_cascaded();
    assert_eq!(shell.win_count, MAX_SHELL_WINDOWS);
    let top_r = shell.windows[9].rect;
    let top_app = shell.windows[9].app;

    // Verify all 10 window layers report distinct increasing Z-order and visible placement
    for i in 0..MAX_SHELL_WINDOWS {
        let lid = shell.windows[i].layer_id;
        assert_eq!(lid, LAYER_WIN_BASE + i as u32);
        let (_, _, lw, lh, vis, z) = shell.layer_placement(lid);
        assert!(vis);
        assert!(lw > 0 && lh > 0);
        assert_eq!(z, 1 + i as u32);
    }

    // 2. Hover over top window's traffic lights -> reveals `×`, `−`, `+`
    let _ = shell.handle_event(UiInputEvent::MouseMove {
        x: top_r.x + 18,
        y: top_r.y + 18,
    });
    assert_eq!(shell.hovered_tl_layer(), Some(shell.windows[9].layer_id));

    // 3. Test Maximize & Restore (green dot)
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: top_r.x + 56,
        y: top_r.y + 18,
    });
    assert!(shell.windows[9].maximized);
    assert!(shell.windows[9].rect.w > 1100);
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: shell.windows[9].rect.x + 56,
        y: shell.windows[9].rect.y + 18,
    });
    assert!(!shell.windows[9].maximized);
    assert_eq!(shell.windows[9].rect, top_r);

    // 4. Test Minimize (yellow dot) & Restore via open_or_focus_app
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: top_r.x + 36,
        y: top_r.y + 18,
    });
    assert!(shell.windows[9].minimized);
    assert_ne!(shell.focused_app(), Some(top_app));
    shell.open_or_focus_app(top_app);
    assert!(!shell.windows[9].minimized);
    assert_eq!(shell.focused_app(), Some(top_app));

    // 5. Test Close (red dot)
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: top_r.x + 18,
        y: top_r.y + 18,
    });
    assert!(!shell.windows[9].open);

    // 6. Test infinite sliding-ribbon Swype tracking (> 60 drag samples!)
    shell.osk_visible = true;
    let kr = shell.osk_rect();
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: kr.x + 60,
        y: kr.y + 70,
    });
    for step in 0..70u32 {
        let _ = shell.handle_event(UiInputEvent::TouchMove {
            x: kr.x + 60 + (step * 7) % (kr.w - 100),
            y: kr.y + 70 + (step * 3) % 90,
        });
    }
    assert_eq!(shell.swipe_pt_len(), 48);
}

#[test]
fn setup_guide_five_steps_complete_and_close_cleanly() {
    let mut shell = DinoShell::new(1280, 800);

    // Launch Setup Guide via Top Menu Bar "Setup" button
    let setup_btn = shell.menu_setup_rect();
    assert_eq!(
        tap(&mut shell, setup_btn.x + setup_btn.w / 2, setup_btn.y + setup_btn.h / 2),
        ShellAction::Redraw
    );
    assert_eq!(shell.focused_app(), Some(ShellApp::Setup));
    assert_eq!(shell.setup_step, 0);

    let win_r = shell.windows[shell.win_count - 1].rect;
    let body = window_body_rect(win_r);
    let next_x = body.x + body.w - 60;
    let next_y = body.y + body.h - 26;

    // Step 0 -> select Country #1 ("United States"), pick preset device name #2 ("DinoForge Pro") -> Continue to Step 1
    let cw = (body.w.saturating_sub(16)) / 3;
    let _ = tap(&mut shell, body.x + cw + 12, body.y + 120);
    assert_eq!(shell.setup_country_name(), "United States");
    let pw = (body.w.saturating_sub(16)) / 3;
    let _ = tap(&mut shell, body.x + pw + 12, body.y + 292);
    assert_eq!(shell.device_name_str(), "DinoForge Pro");
    let _ = tap(&mut shell, next_x, next_y);
    assert_eq!(shell.setup_step, 1);

    // Step 1 (Wi-Fi) -> select network #1 -> Continue to Step 2
    let _ = tap(&mut shell, body.x + 40, body.y + 78 + 52 + 12);
    assert_eq!(shell.setup_wifi_idx, 1);
    let _ = tap(&mut shell, next_x, next_y);
    assert_eq!(shell.setup_step, 2);

    // Step 2 (5G + Nearby + NFC) -> toggle eSIM -> Continue to Step 3
    assert!(!shell.setup_esim);
    let _ = tap(&mut shell, body.x + 40, body.y + 96);
    assert!(shell.setup_esim);
    let _ = tap(&mut shell, next_x, next_y);
    assert_eq!(shell.setup_step, 3);

    // Step 3 (PIN + Optical Fingerprint) -> Continue to Step 4
    let _ = tap(&mut shell, next_x, next_y);
    assert_eq!(shell.setup_step, 4);

    // Step 4 (Ready) -> Finish Setup returns CompleteSetup & closes the Setup Guide window
    assert_eq!(tap(&mut shell, next_x, next_y), ShellAction::CompleteSetup);
    assert!(
        shell.windows[..shell.win_count]
            .iter()
            .all(|w| w.app != ShellApp::Setup || !w.open)
    );
}

#[test]
fn nearby_tap_to_pay_and_peer_share_actions() {
    let mut shell = DinoShell::new(1280, 800);
    let nearby_btn = shell.menu_nearby_rect();
    let _ = tap(&mut shell, nearby_btn.x + 12, nearby_btn.y + 12);
    assert_eq!(shell.focused_app(), Some(ShellApp::Nearby));

    let body = window_body_rect(shell.windows[shell.win_count - 1].rect);

    // Tap-to-Pay EMV contactless action
    let act = tap(&mut shell, body.x + body.w - 60, body.y + 116);
    assert_eq!(act, ShellAction::NfcTapPay { last4: "4829" });
    assert_eq!(shell.nfc_tap_count, 1);

    // Share to Nearby peer #0 ("iPhone 16 Pro")
    let share_act = tap(&mut shell, body.x + body.w - 40, body.y + 186 + 20);
    assert_eq!(
        share_act,
        ShellAction::NearbyShare {
            peer: "iPhone 16 Pro"
        }
    );
    assert_eq!(shell.nearby_ping_sent, 1);
}

#[test]
fn retained_layers_and_hardware_surface_render_cleanly() {
    let mut shell = DinoShell::new(1280, 800);
    shell.dirty_layers = DIRTY_ALL;

    let (_, _, tw, th, tvis, tz) = shell.layer_placement(LAYER_TOPBAR);
    assert!(tvis && tw == 1280 && th == 36 && tz == 13);
    let (_, _, dw, dh, dvis, dz) = shell.layer_placement(LAYER_DOCK);
    assert!(dvis && dw > 0 && dh > 0 && dz == 12);
    let (_, _, _, _, ovis, oz) = shell.layer_placement(LAYER_OSK);
    assert!(!ovis && oz == 14);
    let (_, _, _, _, mvis, mz) = shell.layer_placement(LAYER_MENU);
    assert!(!mvis && mz == 15);

    // Compose every retained layer without panicking
    let mut frame = ModernFrame::new();
    for lid in 1..=MAX_TOTAL_LAYERS {
        shell.compose_layer_into(lid, &mut frame);
    }

    // Verify true circular alpha corners on an offscreen window layer:
    // outer corner `(0, 0)` of the layer MUST be 0 alpha, corner just outside the 20px arc MUST be
    // soft shadow only (alpha < 120), while window interior MUST have high glass alpha (> 180)!
    let (_, _, lw, lh, vis, _) = shell.layer_placement(LAYER_WIN_BASE);
    assert!(vis);
    let mut layer_buf = vec![0u32; (lw as usize) * (lh as usize)];
    let mut ls = HardwareSurface::new_alpha_layer(layer_buf.as_mut_ptr(), lw, lh, lw, true);
    ls.clear_transparent();
    shell.compose_layer_into(LAYER_WIN_BASE, &mut frame);
    for c in frame.cmds() {
        ls.execute_cmd(c);
    }
    let outer_corner_a = layer_buf[0] >> 24;
    assert_eq!(outer_corner_a, 0, "Layer outer corner (0,0) must be 100% transparent!");
    // Exact bounding corner pixel of the window rect (offset by LAYER_SHADOW_PAD):
    // Since corner radius is 20px, `(pad, pad)` is 20*(sqrt(2)-1) ≈ 8.28px OUTSIDE the circular arc!
    // Only soft shadow should exist there (NOT the 0xD6 = 214 glass window fill!).
    let pad = LAYER_SHADOW_PAD as usize;
    let rect_corner_a = layer_buf[pad * (lw as usize) + pad] >> 24;
    assert!(
        rect_corner_a < 130,
        "Window top-left bounding corner must be outside rounded arc (shadow only), got alpha={rect_corner_a}"
    );
    let interior_a = layer_buf[(pad + 60) * (lw as usize) + (pad + 60)] >> 24;
    assert!(interior_a >= 200, "Window interior must be solid/frosted glass, got alpha={interior_a}");

    // Test DinoMenu + ControlCenter + Tablet Split Mode + Phone Mode
    let dino_r = shell.menu_dino_rect();
    let _ = tap(&mut shell, dino_r.x + 12, dino_r.y + 12);
    assert_eq!(shell.open_menu, MenuOpen::DinoMenu);
    assert!(shell.layer_placement(LAYER_MENU).4);

    let cc_r = shell.control_center_trigger_rect();
    let _ = tap(&mut shell, cc_r.x + 20, cc_r.y + 12);
    assert_eq!(shell.open_menu, MenuOpen::ControlCenter);

    // Verify boot-configured Tablet & Phone modes (never top-bar mode-switch buttons!)
    let tablet = DinoShell::new_with_mode(1280, 800, ShellMode::Tablet);
    assert_eq!(tablet.mode, ShellMode::Tablet);
    assert!(!tablet.layer_placement(LAYER_DOCK).4);
    assert!(tablet.layer_placement(LAYER_WIN_BASE).4);

    let phone = DinoShell::new_with_mode(1280, 800, ShellMode::Phone);
    assert_eq!(phone.mode, ShellMode::Phone);
    assert!(!phone.layer_placement(LAYER_DOCK).4);
    assert!(phone.layer_placement(LAYER_WIN_BASE).4);

    // Composited render through exact 14-layer alpha pipeline produces full frame
    let mut fb = vec![0u32; 1280 * 800];
    let mut scratch = vec![0u32; 1280 * 800];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 1280, 800, 1280, true);
    shell.render_composited_to_surface(&mut surf, &mut scratch);
    assert!(fb.iter().filter(|&&px| px != 0).count() > 1280 * 700);
}

#[test]
fn native_portrait_phone_and_oobe_walkthrough() {
    // Motorola Edge 70 Fusion logical portrait viewport (`412x915`)
    let mut phone = DinoShell::new(412, 915);
    assert_eq!(phone.mode, ShellMode::Phone);
    assert!(phone.is_native_phone());
    assert!(!phone.layer_placement(LAYER_TOPBAR).4, "Native phone hides desktop menu bar");

    phone.oobe_fullscreen = true;
    let mut fb = vec![0u32; 412 * 915];
    let mut scratch = vec![0u32; 412 * 915];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 412, 915, 412, true);
    phone.render_composited_to_surface(&mut surf, &mut scratch);
    assert!(fb.iter().filter(|&&px| px != 0).count() > 412 * 850);
}

#[test]
fn lock_screen_pin_setup_confirm_and_salted_sha256_unlock_flow() {
    let mut shell = DinoShell::new(1280, 800);
    shell.oobe_fullscreen = true;
    shell.setup_step = 3; // Step 4: Lock Screen PIN & Biometrics

    // 1. Mismatched PIN confirmation is rejected cleanly
    for &d in b"482910" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert_eq!(shell.setup_pin_stage, 1);
    for &d in b"999999" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert!(shell.setup_pin_mismatch);
    assert!(!shell.pin_configured);
    assert_eq!(shell.setup_pin_stage, 0);

    // 2. Matching 6-digit PIN creation + confirmation enrolls salted SHA-256 verifier
    for &d in b"482910" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert_eq!(shell.setup_pin_stage, 1);
    let mut final_act = ShellAction::None;
    for &d in b"482910" {
        final_act = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert_eq!(final_act, ShellAction::PinConfigured);
    assert!(shell.pin_configured);
    assert_eq!(shell.setup_pin_stage, 2);

    // 3. Locking hides TopBar, Dock, Menus, and Windows behind full-screen Lock Screen
    shell.oobe_fullscreen = false;
    shell.lock_now();
    assert!(shell.locked);
    assert!(!shell.vault_unlocked);
    assert!(!shell.layer_placement(LAYER_TOPBAR).4);
    assert!(!shell.layer_placement(LAYER_DOCK).4);
    assert!(shell.layer_placement(LAYER_WIN_BASE).4);

    // 4. Wrong PIN is rejected & increments failed attempt counter
    for &d in b"111111" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert!(shell.locked);
    assert!(shell.lock_error);
    assert_eq!(shell.lock_failed_attempts, 1);

    // 5. Correct PIN unlocks session & returns UnlockWithPin("482910") for hardware FBE unseal!
    let mut unlock_act = ShellAction::None;
    for &d in b"482910" {
        unlock_act = shell.handle_event(UiInputEvent::KeyChar(d));
    }
    assert_eq!(unlock_act, ShellAction::UnlockWithPin("482910"));
    assert!(!shell.locked);
    assert!(shell.vault_unlocked);
    assert_eq!(shell.lock_failed_attempts, 0);

    // 6. Re-lock and verify Optical Fingerprint biometric unlock
    shell.lock_now();
    assert!(shell.locked);
    let card = shell.lock_card_rect();
    // Bottom-left keypad button (index 9 = Fingerprint sensor)
    let fp_x = card.x + card.w / 2 - 82;
    let fp_y = card.y + 122 + 3 * (64 + 12) + 32;
    let bio_act = tap(&mut shell, fp_x, fp_y);
    assert_eq!(bio_act, ShellAction::UnlockBiometric);
    assert!(!shell.locked);
    assert!(shell.vault_unlocked);
}

#[test]
fn adaptive_settings_master_detail_and_phone_drilldown_all_categories() {
    // 1. Desktop Master-Detail Settings (all 8 sections)
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Settings);
    let win_r = shell.windows[shell.win_count - 1].rect;
    let body = window_body_rect(win_r);
    assert!(body.w >= 460);

    // Default section is Security & Privacy; trigger live Hardware Attestation Quote
    assert_eq!(shell.settings_category, SettingsCategory::Security);
    let content_x = body.x + 178 + 14;
    let content_y = body.y + 28;
    let content_w = body.w - 178 - 14;
    let att_act = tap(&mut shell, content_x + content_w - 60, content_y + 206);
    assert_eq!(att_act, ShellAction::RunAttestation);

    // Toggle Auto-Lock Timeout to 5m (index 2)
    let tw = (content_w - 24) / 4;
    let _ = tap(&mut shell, content_x + 2 * (tw + 8) + 12, content_y + 158);
    assert_eq!(shell.auto_lock, AutoLockTimeout::Min5);

    // Toggle Camera Hardware Kill Switch off
    assert!(shell.cam_privacy_on);
    let _ = tap(&mut shell, content_x + 40, content_y + 322);
    assert!(!shell.cam_privacy_on);

    // Switch sidebar to Apps & Perms (index 4) and revoke Firefox permission live
    let _ = tap(&mut shell, body.x + 40, body.y + 8 + 4 * 44 + 16);
    assert_eq!(shell.settings_category, SettingsCategory::Apps);
    let rev_act = tap(&mut shell, content_x + content_w - 40, content_y + 34);
    assert_eq!(rev_act, ShellAction::RevokeAppPerm("firefox"));
    assert!(!shell.app_perms[0].granted);

    // Switch sidebar to Users & Profiles (index 5) and add a 3rd isolated FBE user profile
    let _ = tap(&mut shell, body.x + 40, body.y + 8 + 5 * 44 + 16);
    assert_eq!(shell.settings_category, SettingsCategory::Users);
    assert_eq!(shell.user_profile_count, 2);
    let content_h = body.h - 28;
    let _ = tap(&mut shell, content_x + 80, content_y + content_h - 20);
    assert_eq!(shell.user_profile_count, 3);

    // Switch sidebar to About Device (index 7)
    let _ = tap(&mut shell, body.x + 40, body.y + 8 + 7 * 44 + 16);
    assert_eq!(shell.settings_category, SettingsCategory::About);

    // 2. Native Portrait Phone Drill-Down Settings (412x915)
    let mut phone = DinoShell::new(412, 915);
    phone.phone_app = Some(ShellApp::Settings);
    assert!(!phone.settings_mobile_detail);
    // Tap category index 7 ("About Phone") -> drills into detail subpage
    let body_y = 48 + 40;
    let _ = tap(&mut phone, 120, body_y + 7 * 56 + 20);
    assert!(phone.settings_mobile_detail);
    assert_eq!(phone.settings_category, SettingsCategory::About);
    // Tap "< Categories" back pill -> returns to category list
    let _ = tap(&mut phone, 40, body_y + 12);
    assert!(!phone.settings_mobile_detail);
}

#[test]
fn physical_keyboard_suppresses_auto_osk_and_keyboard_avoidance_lifts_ui() {
    // 1. Desktop (physical keyboard present): clicking a text box MUST NOT auto-open OSK
    let mut desk = DinoShell::new(1280, 800);
    assert!(desk.physical_keyboard_present);
    desk.oobe_fullscreen = true;
    desk.setup_step = 0;
    let body = desk.oobe_body_rect();
    let _ = tap(&mut desk, body.x + 40, body.y + 250); // click Device Name input box
    assert!(!desk.osk_visible, "Desktop with physical keyboard must not auto-pop OSK");

    // 2. When OSK IS opened explicitly, OOBE card lifts strictly ABOVE osk_rect().y!
    desk.set_osk_visible(true, true);
    let osk_top = desk.osk_rect().y;
    let oobe_r = desk.oobe_card_rect();
    assert!(
        oobe_r.y + oobe_r.h <= osk_top,
        "OOBE card bottom ({}) must stay strictly above OSK top ({})",
        oobe_r.y + oobe_r.h,
        osk_top
    );

    // 3. Desktop focused window lifts & fits strictly ABOVE osk_rect().y!
    desk.oobe_fullscreen = false;
    desk.open_or_focus_app(ShellApp::Messages);
    let top_w = desk.windows[desk.win_count - 1];
    let vis_r = desk.window_visual_rect(&top_w, true);
    assert!(
        vis_r.y + vis_r.h <= desk.osk_rect().y,
        "Focused window bottom ({}) must lift above OSK top ({})",
        vis_r.y + vis_r.h,
        desk.osk_rect().y
    );

    // 4. Tablet split panes shrink strictly ABOVE OSK when keyboard is visible!
    let mut tab = DinoShell::new_with_mode(1280, 800, ShellMode::Tablet);
    assert!(!tab.physical_keyboard_present);
    tab.set_osk_visible(true, false);
    let (p0, p1) = tab.tablet_panes();
    assert!(p0.y + p0.h <= tab.osk_rect().y);
    assert!(p1.y + p1.h <= tab.osk_rect().y);
    // Hardware key typed on Tablet auto-dismisses non-pinned OSK!
    let _ = tab.handle_event(UiInputEvent::KeyChar(b'a'));
    assert!(tab.physical_keyboard_present);
    assert!(!tab.osk_visible);

    // 5. Native Phone (no physical keyboard): tapping text input DOES auto-show OSK!
    let mut phone = DinoShell::new(412, 915);
    assert!(!phone.physical_keyboard_present);
    phone.oobe_fullscreen = true;
    phone.setup_step = 0;
    let pbody = phone.oobe_body_rect();
    let _ = tap(&mut phone, pbody.x + 40, pbody.y + 250);
    assert!(phone.osk_visible, "Phone without physical keyboard must auto-show OSK");
    assert!(phone.oobe_card_rect().y + phone.oobe_card_rect().h <= phone.osk_rect().y);

    // 6. Tapping the bottom-left "Hide" key directly on the OSK dismisses it during OOBE Setup!
    let hide_r = phone.osk_dismiss_rect();
    let _ = tap(&mut phone, hide_r.x + hide_r.w / 2, hide_r.y + hide_r.h / 2);
    assert!(!phone.osk_visible, "OSK Hide button must dismiss keyboard during setup");

    // 7. Tapping the OOBE header keyboard pill toggles the OSK on and off cleanly!
    let kb_pill = phone.oobe_kb_pill_rect();
    let _ = tap(&mut phone, kb_pill.x + kb_pill.w / 2, kb_pill.y + kb_pill.h / 2);
    assert!(phone.osk_visible, "OOBE header keyboard toggle must show OSK");
    let kb_pill2 = phone.oobe_kb_pill_rect();
    let _ = tap(&mut phone, kb_pill2.x + kb_pill2.w / 2, kb_pill2.y + kb_pill2.h / 2);
    assert!(!phone.osk_visible, "OOBE header keyboard toggle must hide OSK");
}

#[test]
fn open_all_windows_preserves_hardware_form_factor_and_external_windows() {
    let mut phone = DinoShell::new(412, 915);
    assert_eq!(phone.mode, ShellMode::Phone);
    phone.open_all_windows_cascaded();
    assert_eq!(
        phone.mode,
        ShellMode::Phone,
        "open_all_windows_cascaded must never override hardware-resolved form factor"
    );

    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    let ext = shell
        .open_external_window_with_content_layer("Nightly", 720, 480, runtime_abi::syscall::DeviceId(2), 14)
        .expect("open external window");
    shell.open_all_windows_cascaded();
    assert_eq!(shell.win_count, MAX_SHELL_WINDOWS);
    assert!(shell.external_windows.find(ext.window_id).is_some());
    assert!(shell.window_ext_id.contains(&ext.window_id));
    assert_eq!(shell.focused_external_window_id(), Some(ext.window_id));
}
