//! Captures pixel-exact screenshots of every DinoForgeOS UI screen, menu, and form factor
//! using the exact 14-layer alpha-preserving Liquid Glass compositor (`render_composited_to_surface`).
//!
//! Usage:
//!   cargo run --manifest-path runtime/loom-ui/Cargo.toml --example capture_walkthrough -- <out_dir>

use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::{DinoShell, MenuOpen, SettingsCategory, ShellApp, ShellMode, UiInputEvent};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

fn save_ppm(path: &Path, w: u32, h: u32, fb: &[u32]) {
    let f = File::create(path).expect("create ppm");
    let mut out = BufWriter::new(f);
    writeln!(out, "P6\n{} {}\n255", w, h).unwrap();
    let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
    for &px in fb {
        let r = ((px >> 16) & 0xFF) as u8;
        let g = ((px >> 8) & 0xFF) as u8;
        let b = (px & 0xFF) as u8;
        rgb.push(r);
        rgb.push(g);
        rgb.push(b);
    }
    out.write_all(&rgb).unwrap();
}

fn snap(shell: &DinoShell, out_dir: &Path, name: &str) {
    let w = shell.width;
    let h = shell.height;
    let mut fb = vec![0u32; (w as usize) * (h as usize)];
    let mut layer_buf = vec![0u32; (w as usize) * (h as usize)];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, w, h, w, true);
    shell.render_composited_to_surface(&mut surf, &mut layer_buf);
    let path = out_dir.join(format!("{name}.ppm"));
    save_ppm(&path, w, h, &fb);
    println!("Captured {} ({}x{})", path.display(), w, h);
}

fn simulate_swype_glide_active(shell: &mut DinoShell, word: &str) {
    let mut pts = Vec::new();
    for b in word.bytes() {
        if let Some(p) = shell.osk_key_center(b) {
            pts.push(p);
        }
    }
    if pts.len() < 2 {
        return;
    }
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: pts[0].0,
        y: pts[0].1,
    });
    for pair in pts.windows(2) {
        let (x0, y0) = pair[0];
        let (x1, y1) = pair[1];
        for s in 1..=8u32 {
            let x = (x0 as i32 + ((x1 as i32 - x0 as i32) * s as i32) / 8) as u32;
            let y = (y0 as i32 + ((y1 as i32 - y0 as i32) * s as i32) / 8) as u32;
            let _ = shell.handle_event(UiInputEvent::TouchMove { x, y });
        }
    }
}

fn main() {
    let out_arg = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/dinoforge-screens".to_string());
    let out_dir = Path::new(&out_arg);
    std::fs::create_dir_all(out_dir).expect("mkdir out_dir");

    // 1..5: Full-Screen First-Boot Initial Setup Walkthrough (Steps 1..5)
    for step in 0..5u8 {
        let mut s = DinoShell::new(1280, 800);
        s.oobe_fullscreen = true;
        s.setup_step = step;
        s.cursor_x = 840;
        s.cursor_y = 602;
        if step == 1 {
            s.setup_wifi_idx = 1;
        } else if step == 2 {
            s.setup_esim = true;
        } else if step == 3 {
            s.fp_progress = 75;
        }
        let names = [
            "01_oobe_step1_device",
            "02_oobe_step2_wifi",
            "03_oobe_step3_radios",
            "04_oobe_step4_security",
            "05_oobe_step5_ready",
        ];
        snap(&s, out_dir, names[step as usize]);
    }

    // 6: Desktop Home (Liquid Glass Terminal + System Studio + Dock + Top Bar)
    {
        let mut s = DinoShell::new(1280, 800);
        // Hover over Files icon in Dock to showcase hover lift + floating glass tooltip
        let r = s.dock_item_rect(1);
        let _ = s.handle_event(UiInputEvent::MouseMove {
            x: r.x + r.w / 2,
            y: r.y + r.h / 2,
        });
        snap(&s, out_dir, "06_desktop_home");
    }

    // 7: Desktop with DinoForge System Menu open
    {
        let mut s = DinoShell::new(1280, 800);
        s.open_menu = MenuOpen::DinoMenu;
        let m = s.dino_menu_rect();
        s.cursor_x = m.x + 120;
        s.cursor_y = m.y + 62;
        snap(&s, out_dir, "07_desktop_dino_menu");
    }

    // 8: Desktop with Liquid Glass Control Center open
    {
        let mut s = DinoShell::new(1280, 800);
        s.open_menu = MenuOpen::ControlCenter;
        let cc = s.control_center_rect();
        s.cursor_x = cc.x + 150;
        s.cursor_y = cc.y + 70;
        snap(&s, out_dir, "08_desktop_control_center");
    }

    // 9: Desktop All 10 Windows Cascaded (Z-order + True Rounded Alpha Corners + Hover Traffic Lights)
    {
        let mut s = DinoShell::new(1280, 800);
        s.open_all_windows_cascaded();
        s.open_or_focus_app(ShellApp::Nearby);
        let top_r = s.windows[s.win_count - 1].rect;
        let _ = s.handle_event(UiInputEvent::MouseMove {
            x: top_r.x + 22,
            y: top_r.y + 18,
        });
        snap(&s, out_dir, "09_desktop_all_windows");
    }

    // 10: Desktop Messages + Floating Swype Keyboard actively gliding "hello"
    {
        let mut s = DinoShell::new(1280, 800);
        s.open_or_focus_app(ShellApp::Messages);
        s.windows[s.win_count - 1].rect.x = 390;
        s.windows[s.win_count - 1].rect.y = 48;
        s.windows[s.win_count - 1].rect.h = 420;
        s.osk_visible = true;
        simulate_swype_glide_active(&mut s, "hello");
        snap(&s, out_dir, "10_desktop_swype_messages");
    }

    // 11: Desktop Multi-App Showcase (Firefox Browser + DinoFS Files + Security Vault)
    {
        let mut s = DinoShell::new(1280, 800);
        s.windows[0].open = false;
        s.windows[1].open = false;
        s.open_or_focus_app(ShellApp::Files);
        s.windows[s.win_count - 1].rect.x = 32;
        s.windows[s.win_count - 1].rect.y = 54;
        s.open_or_focus_app(ShellApp::Security);
        s.windows[s.win_count - 1].rect.x = 748;
        s.windows[s.win_count - 1].rect.y = 54;
        s.open_or_focus_app(ShellApp::Browser);
        s.windows[s.win_count - 1].rect.x = 310;
        s.windows[s.win_count - 1].rect.y = 110;
        let top_r = s.windows[s.win_count - 1].rect;
        let _ = s.handle_event(UiInputEvent::MouseMove {
            x: top_r.x + 56,
            y: top_r.y + 18,
        });
        snap(&s, out_dir, "11_desktop_firefox_files_sec");
    }

    // 12: Tablet / Touch-Laptop Adaptive Mode (Floating Left Rail + Dual-Pane Split View)
    {
        let mut s = DinoShell::new(1280, 800);
        s.mode = ShellMode::Tablet;
        s.tablet_primary = ShellApp::Nearby;
        s.tablet_secondary = ShellApp::Terminal;
        s.tablet_focus_right = false;
        s.cursor_x = 640;
        s.cursor_y = 400;
        snap(&s, out_dir, "12_tablet_split_view");
    }

    // 13: Tablet Split View with Camera + Messages + Swype OSK
    {
        let mut s = DinoShell::new(1280, 800);
        s.mode = ShellMode::Tablet;
        s.tablet_primary = ShellApp::Camera;
        s.tablet_secondary = ShellApp::Messages;
        s.tablet_focus_right = true;
        s.osk_visible = true;
        simulate_swype_glide_active(&mut s, "world");
        snap(&s, out_dir, "13_tablet_camera_messages");
    }

    // 14: Native Portrait Phone (Motorola Edge 70 Fusion 412x915) — Home Screen
    {
        let s = DinoShell::new(412, 915);
        snap(&s, out_dir, "14_phone_native_home");
    }

    // 15: Native Portrait Phone — Nearby & Tap Pay
    {
        let mut s = DinoShell::new(412, 915);
        s.phone_app = Some(ShellApp::Nearby);
        snap(&s, out_dir, "15_phone_native_nearby_pay");
    }

    // 16: Native Portrait Phone — Messages + Swype Keyboard gliding
    {
        let mut s = DinoShell::new(412, 915);
        s.phone_app = Some(ShellApp::Messages);
        s.osk_visible = true;
        simulate_swype_glide_active(&mut s, "hello");
        snap(&s, out_dir, "16_phone_native_messages_swype");
    }

    // 17: Native Portrait Phone — 5G HD Voice Dialer
    {
        let mut s = DinoShell::new(412, 915);
        s.phone_app = Some(ShellApp::Dialer);
        for &b in b"+526121234567" {
            let _ = s.handle_event(UiInputEvent::KeyChar(b));
        }
        s.in_call = true;
        snap(&s, out_dir, "17_phone_native_dialer");
    }

    // 18: Native Portrait Phone (412x915) — First-Startup OOBE Setup Guide!
    {
        let mut s = DinoShell::new(412, 915);
        s.oobe_fullscreen = true;
        s.setup_step = 0;
        snap(&s, out_dir, "18_phone_native_oobe_step1");
    }

    // 20: Desktop Full-Screen Liquid Glass Lock Screen (1280x800, 3 PIN digits entered)
    {
        let mut s = DinoShell::new(1280, 800);
        s.enroll_pin("482910");
        s.lock_now();
        for &d in b"482" {
            let _ = s.handle_event(UiInputEvent::KeyChar(d));
        }
        s.cursor_x = 640;
        s.cursor_y = 480;
        snap(&s, out_dir, "20_lock_screen_desktop");
    }

    // 21: Native Portrait Phone Full-Screen Liquid Glass Lock Screen (412x915)
    {
        let mut s = DinoShell::new(412, 915);
        s.enroll_pin("482910");
        s.lock_now();
        for &d in b"4829" {
            let _ = s.handle_event(UiInputEvent::KeyChar(d));
        }
        snap(&s, out_dir, "21_lock_screen_phone");
    }

    // 22: Desktop Adaptive System Settings -> Security & Privacy
    {
        let mut s = DinoShell::new(1280, 800);
        s.windows[0].open = false;
        s.windows[1].open = false;
        s.enroll_pin("482910");
        s.set_attest_line("PCR0 OK · sig=a7f41e9c · vTPM2+FBE+eSE");
        s.open_or_focus_app(ShellApp::Settings);
        s.windows[s.win_count - 1].rect.x = 260;
        s.windows[s.win_count - 1].rect.y = 66;
        s.settings_category = SettingsCategory::Security;
        snap(&s, out_dir, "22_settings_security_desktop");
    }

    // 23: Desktop Adaptive System Settings -> Apps & Permissions
    {
        let mut s = DinoShell::new(1280, 800);
        s.windows[0].open = false;
        s.windows[1].open = false;
        s.open_or_focus_app(ShellApp::Settings);
        s.windows[s.win_count - 1].rect.x = 260;
        s.windows[s.win_count - 1].rect.y = 66;
        s.settings_category = SettingsCategory::Apps;
        s.app_perms[5].granted = false;
        snap(&s, out_dir, "23_settings_apps_desktop");
    }

    // 24: Desktop Adaptive System Settings -> About Device + Users
    {
        let mut s = DinoShell::new(1280, 800);
        s.windows[0].open = false;
        s.windows[1].open = false;
        s.open_or_focus_app(ShellApp::Settings);
        s.windows[s.win_count - 1].rect.x = 260;
        s.windows[s.win_count - 1].rect.y = 66;
        s.settings_category = SettingsCategory::About;
        snap(&s, out_dir, "24_settings_about_desktop");
    }

    // 25: Native Portrait Phone (412x915) — Settings Category List & About Phone
    {
        let mut s = DinoShell::new(412, 915);
        s.enroll_pin("482910");
        s.phone_app = Some(ShellApp::Settings);
        s.settings_mobile_detail = false;
        snap(&s, out_dir, "25_settings_phone_categories");
    }
}
