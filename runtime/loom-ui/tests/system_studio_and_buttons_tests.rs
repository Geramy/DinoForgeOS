//! Tests for System Studio live CPU/RAM/GPU frequency, usage, and bandwidth telemetry
//! and physical hardware button (`Power`, `Vol+`, `Vol-`) handling in `DinoShell`.

use runtime_abi::syscall::PowerStateAbi;
use runtime_loom_ui::{
    DIRTY_ALL, DinoShell, MenuOpen, ModernFrame, PowerProfile, ShellAction, ShellApp, ShellMode,
    UiInputEvent,
};

#[test]
fn system_studio_displays_real_cpu_ram_gpu_freq_usage_and_bandwidth() {
    let mut shell = DinoShell::new_with_mode(1280, 720, ShellMode::Desktop);
    shell.set_gpu_info("NVIDIA Maxwell GM20B · 2 CU · Zero-Copy");

    let mut pwr = PowerStateAbi::default();
    pwr.domain_freq_khz[0] = 1_581_000;
    pwr.domain_max_khz[0] = 1_785_000;
    pwr.domain_freq_khz[1] = 1_600_000;
    pwr.domain_max_khz[1] = 1_600_000;
    pwr.domain_freq_khz[2] = 768_000;
    pwr.domain_max_khz[2] = 768_000;
    pwr.sched_busy_pct = 44;
    pwr.ram_used_mib = 512;
    pwr.ram_total_mib = 4096;
    pwr.ram_usage_pct = 12;
    pwr.cpu_bw_mb_s = 640;
    pwr.ram_bw_mb_s = 3_200;
    pwr.ram_bw_max_mb_s = 25_600;
    pwr.gpu_bw_mb_s = 2_400;
    pwr.gpu_usage_pct = 37;
    shell.sync_system_studio(&pwr);

    assert_eq!(shell.studio_telemetry.cpu_freq_str(), "1581 MHz");
    assert_eq!(shell.studio_telemetry.cpu_use_str(), "44%");
    assert_eq!(shell.studio_telemetry.ram_freq_str(), "1600 MHz");
    assert_eq!(shell.studio_telemetry.ram_use_str(), "512/4096 MiB (12%)");
    assert_eq!(shell.studio_telemetry.ram_bw_str(), "3.2 / 25.6 GB/s");
    assert_eq!(shell.studio_telemetry.gpu_freq_str(), "768 MHz");
    assert_eq!(shell.studio_telemetry.gpu_use_str(), "37%");
    assert_eq!(shell.studio_telemetry.gpu_bw_str(), "2.4 / 12.8 GB/s");

    let mon_lid = shell.windows[1].layer_id;
    assert_eq!(shell.windows[1].app, ShellApp::Monitor);
    let mut frame = ModernFrame::new();
    shell.compose_layer_into(mon_lid, &mut frame);
    let texts: Vec<&str> = frame.texts().iter().map(|t| t.text).collect();
    assert!(texts.contains(&"1581 MHz"));
    assert!(texts.contains(&"1600 MHz"));
    assert!(texts.contains(&"768 MHz"));
    assert!(texts.contains(&"512/4096 MiB (12%)"));
    assert!(texts.contains(&"3.2 / 25.6 GB/s"));
    assert!(texts.contains(&"NVIDIA Maxwell GM20B · 2 CU · Zero-Copy"));
}

#[test]
fn hw_buttons_adjust_volume_and_toggle_control_center_or_lock() {
    let mut shell = DinoShell::new_with_mode(1280, 720, ShellMode::Desktop);
    let start_vol = shell.volume_pct;

    let act_up = shell.handle_event(UiInputEvent::HwButton { key: 2, pressed: true });
    assert_eq!(act_up, ShellAction::Redraw);
    assert_eq!(shell.volume_pct, (start_vol + 10).min(100));

    let act_dn = shell.handle_event(UiInputEvent::HwButton { key: 3, pressed: true });
    assert_eq!(act_dn, ShellAction::Redraw);
    assert_eq!(shell.volume_pct, start_vol);

    // Release events for all hardware buttons must be ignored (no state changes)
    let vol_before_rel = shell.volume_pct;
    let locked_before_rel = shell.locked;
    let menu_before_rel = shell.open_menu;
    for key in [1u8, 2, 3] {
        let act_rel = shell.handle_event(UiInputEvent::HwButton { key, pressed: false });
        assert_eq!(act_rel, ShellAction::None);
        assert_eq!(shell.volume_pct, vol_before_rel);
        assert_eq!(shell.locked, locked_before_rel);
        assert_eq!(shell.open_menu, menu_before_rel);
    }

    // Without PIN configured, Power button toggles Control Center instead of trapping user
    assert!(!shell.pin_configured);
    let act_pwr_open = shell.handle_event(UiInputEvent::HwButton { key: 1, pressed: true });
    assert_eq!(act_pwr_open, ShellAction::Redraw);
    assert_eq!(shell.open_menu, MenuOpen::ControlCenter);
    assert!(!shell.locked);

    // Pressing Power again without PIN toggles Control Center back closed
    let act_pwr_close = shell.handle_event(UiInputEvent::HwButton { key: 1, pressed: true });
    assert_eq!(act_pwr_close, ShellAction::Redraw);
    assert_eq!(shell.open_menu, MenuOpen::None);
    assert!(!shell.locked);

    // With PIN configured, Power button locks the shell and marks DIRTY_ALL
    shell.pin_configured = true;
    shell.dirty_layers = 0;
    let act_pwr_lock = shell.handle_event(UiInputEvent::HwButton { key: 1, pressed: true });
    assert_eq!(act_pwr_lock, ShellAction::Redraw);
    assert!(shell.locked);
    assert_eq!(shell.dirty_layers & DIRTY_ALL, DIRTY_ALL);

    // Releasing Power while locked must remain a no-op
    let act_rel_locked = shell.handle_event(UiInputEvent::HwButton { key: 1, pressed: false });
    assert_eq!(act_rel_locked, ShellAction::None);
    assert!(shell.locked);

    // Reset unlocked state for System Studio Turbo click test
    shell.locked = false;
    shell.pin_configured = false;

    // Clicking Turbo in System Studio emits PowerModeChanged(MaxTurbo)
    shell.open_menu = MenuOpen::None;
    let r = shell.windows[1].rect;
    // Titlebar height is 36 + 10 body padding -> body.y = r.y + 46, pwr row at body.y + 370 + 20
    let body_x = r.x + 12;
    let body_w = r.w - 24;
    let cw = (body_w - 24) / 4;
    let turbo_x = body_x + 3 * (cw + 8) + cw / 2;
    let turbo_y = r.y + 46 + 370 + 32;
    let act_turbo = shell.handle_event(UiInputEvent::TouchDown { x: turbo_x, y: turbo_y });
    assert_eq!(act_turbo, ShellAction::PowerModeChanged(PowerProfile::MaxTurbo));
}
