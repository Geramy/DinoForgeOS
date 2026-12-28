//! Integration tests for dynamically discovered installed apps across `DinoShell`:
//! - Desktop Dock pinned app rendering, hover tooltip, and `ShellAction::LaunchApp`
//! - Phone Home Grid dynamic row and `ShellAction::LaunchApp`
//! - Tablet Navigation Rail dynamic slots and `ShellAction::LaunchApp`
//! - Settings -> Apps & Perms live publisher/audit display and live permission revoke
//! - End-to-end `register_app_from_elf_and_manifest` & `clear_installed_apps`

use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    DIRTY_ALL, DinoShell, LAYER_DOCK, ModernFrame, SettingsCategory, ShellAction, ShellApp,
    ShellMode, UiInputEvent,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    shell.handle_event(UiInputEvent::TouchDown { x, y })
}

#[test]
fn desktop_dock_dynamic_pinned_apps_launch_and_clear() {
    let mut shell = DinoShell::new(1280, 800);
    let baseline_dock = shell.dock_rect();
    assert_eq!(shell.dock_osk_idx(), 9);

    // Register 2 pinned apps and 1 unpinned app
    assert!(shell.register_installed_app(
        "org.dinoforge.demo",
        "Demo App",
        "/apps/demo/app",
        16, // ICON_BOLT
        0x34D399FF,
        "org.dinoforge",
        "FS · NET",
        true,
    ));
    assert!(shell.register_installed_app(
        "org.dinoforge.loomc",
        "Loom Studio",
        "/bin/loomc",
        8, // ICON_MONITOR
        0xF59E0BFF,
        "org.dinoforge",
        "FS · GPU",
        true,
    ));
    assert!(shell.register_installed_app(
        "org.other.unpinned",
        "Unpinned Tool",
        "/apps/tool/app",
        1,
        0xA78BFAFF,
        "org.other",
        "FS",
        false,
    ));
    assert_eq!(shell.installed_app_count, 3);
    assert_eq!(shell.dock_osk_idx(), 11); // 9 built-in + 2 pinned
    assert!(shell.dock_rect().w > baseline_dock.w);

    // Hovering pinned dynamic app #0 renders its title tooltip cleanly in LAYER_DOCK
    let pin0 = shell.dock_item_rect(9);
    let _ = shell.handle_event(UiInputEvent::MouseMove {
        x: pin0.x + pin0.w / 2,
        y: pin0.y + pin0.h / 2,
    });
    let mut frame = ModernFrame::new();
    shell.compose_layer_into(LAYER_DOCK, &mut frame);
    assert!(
        frame.texts().iter().any(|t| t.text == "Demo App"),
        "Hovered dynamic dock app must render tooltip with its title"
    );

    // Clicking pinned dynamic app #0 emits ShellAction::LaunchApp("/apps/demo/app")
    assert_eq!(
        tap(&mut shell, pin0.x + pin0.w / 2, pin0.y + pin0.h / 2),
        ShellAction::LaunchApp("/apps/demo/app")
    );

    // Clicking pinned dynamic app #1 emits ShellAction::LaunchApp("/bin/loomc")
    let pin1 = shell.dock_item_rect(10);
    assert_eq!(
        tap(&mut shell, pin1.x + pin1.w / 2, pin1.y + pin1.h / 2),
        ShellAction::LaunchApp("/bin/loomc")
    );

    // Clicking shifted OSK button at dock_osk_idx() still toggles Swype OSK cleanly
    let osk_btn = shell.dock_item_rect(shell.dock_osk_idx());
    assert!(!shell.osk_visible);
    let _ = tap(&mut shell, osk_btn.x + osk_btn.w / 2, osk_btn.y + osk_btn.h / 2);
    assert!(shell.osk_visible);

    // Clearing restores exact baseline dock width and item count
    shell.clear_installed_apps();
    assert_eq!(shell.installed_app_count, 0);
    assert_eq!(shell.dock_osk_idx(), 9);
    assert_eq!(shell.dock_rect(), baseline_dock);
}

#[test]
fn phone_home_grid_and_tablet_rail_launch_discovered_apps() {
    let manifest = r##"
[app]
id = "org.dinoforge.synth"
name = "Synth"
exec = "/apps/synth/app"
icon = "monitor"
accent = "#A78BFA"
pin_dock = true
publisher = "org.dinoforge"
services = ["gpu", "ipc"]

[sandbox]
allow_paths = ["/apps/synth"]
allow_net = false
allow_devices = ["gpu0"]
max_vmo_mib = 256
"##;

    // 1. Native Portrait Phone (`412x915`) Home Grid Row 3
    let mut phone = DinoShell::new(412, 915);
    assert_eq!(phone.mode, ShellMode::Phone);
    assert!(phone.register_app_from_elf_and_manifest(
        "/apps/synth/app",
        None,
        Some(manifest),
    ));
    assert_eq!(phone.installed_app_count, 1);
    assert_eq!(phone.installed_apps[0].title_str(), "Synth");
    assert_eq!(phone.installed_apps[0].publisher_str(), "org.dinoforge");
    assert!(phone.installed_apps[0].audit_caps_str().contains("GPU"));

    let scr = phone.phone_screen_rect();
    let clk_y = scr.y + 62;
    let grid_y = clk_y + 92 + 112 + 36;
    let dyn_row_y = grid_y + 2 * 104;
    let cell_w = (scr.w - 24) / 4;
    let tap_x = scr.x + 12 + cell_w / 2;
    let tap_y = dyn_row_y + 28;
    assert_eq!(
        tap(&mut phone, tap_x, tap_y),
        ShellAction::LaunchApp("/apps/synth/app")
    );

    // Render full phone frame with dynamic apps to verify zero panics
    let mut fb = vec![0u32; 412 * 915];
    let mut scratch = vec![0u32; 412 * 915];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 412, 915, 412, true);
    phone.render_composited_to_surface(&mut surf, &mut scratch);
    assert!(fb.iter().filter(|&&px| px != 0).count() > 412 * 800);

    // 2. Tablet Split-View Navigation Rail (`1280x800`)
    let mut tablet = DinoShell::new_with_mode(1280, 800, ShellMode::Tablet);
    assert!(tablet.register_app_from_elf_and_manifest(
        "/apps/synth/app",
        None,
        Some(manifest),
    ));
    let item_r = tablet
        .tablet_installed_item_rect(0)
        .expect("tablet rail must fit dynamic app slot on 1280x800");
    assert_eq!(
        tap(&mut tablet, item_r.x + item_r.w / 2, item_r.y + item_r.h / 2),
        ShellAction::LaunchApp("/apps/synth/app")
    );
}

#[test]
fn settings_apps_and_perms_displays_and_revokes_discovered_apps() {
    let mut shell = DinoShell::new(1280, 800);
    assert!(shell.register_installed_app(
        "org.dinoforge.demo",
        "Demo Sandbox",
        "/apps/demo/app",
        16,
        0x34D399FF,
        "org.dinoforge",
        "FS · NET · GPU",
        true,
    ));

    shell.open_or_focus_app(ShellApp::Settings);
    shell.settings_category = SettingsCategory::Apps;
    shell.dirty_layers = DIRTY_ALL;

    let win = shell.windows[shell.win_count - 1];
    let mut frame = ModernFrame::new();
    shell.compose_layer_into(win.layer_id, &mut frame);

    assert!(frame.texts().iter().any(|t| t.text == "Demo Sandbox"));
    assert!(frame.texts().iter().any(|t| t.text == "org.dinoforge"));
    assert!(frame.texts().iter().any(|t| t.text == "FS · NET · GPU"));

    // Click row 0 (Firefox built-in) still revokes Firefox cleanly
    let body = window_body_rect(win.rect);
    let content_x = body.x + 178 + 14;
    let content_y = body.y + 28;
    let content_w = body.w - 178 - 14;
    assert_eq!(
        tap(&mut shell, content_x + content_w - 40, content_y + 34),
        ShellAction::RevokeAppPerm("firefox")
    );

    // Click discovered app row #0 (after 6 built-in rows at 42px pitch + 18px header)
    let dyn_y = content_y + 22 + 6 * 42 + 18 + 16;
    assert_eq!(
        tap(&mut shell, content_x + content_w - 40, dyn_y),
        ShellAction::RevokeAppPerm("org.dinoforge.demo")
    );
    assert!(!shell.installed_apps[0].granted);
}
