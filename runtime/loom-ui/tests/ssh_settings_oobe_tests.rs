use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    DinoShell, SettingsCategory, ShellAction, ShellApp, ShellMode, UiInputEvent,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    let _ = shell.handle_event(UiInputEvent::MouseMove { x, y });
    shell.handle_event(UiInputEvent::MouseButton {
        left: true,
        pressed: true,
    })
}

#[test]
fn oobe_ssh_defaults_off_supports_mode_pubkey_and_fingerprint_render() {
    let mut shell = DinoShell::new(1280, 800);
    assert!(!shell.ssh_enabled, "SSH Server must default OFF at boot");
    assert!(!shell.ssh_password_auth, "SSH auth mode must default Keys-Only");
    assert!(!shell.ssh_service_running);
    assert_eq!(shell.ssh_host_fp_str(), "FP: Pending (generates on enable)");

    shell.oobe_fullscreen = true;
    shell.setup_step = 3; // 4. Security

    let body = shell.oobe_body_rect();
    let pin_w = body.w * 56 / 100;
    let ssh_x = body.x + pin_w + 16;
    let ssh_y = body.y + 216;
    let ssh_w = body.w - pin_w - 16;

    // 1. Toggle SSH ON via header switch
    let act = tap(&mut shell, ssh_x + ssh_w - 24, ssh_y + 16);
    assert_eq!(
        act,
        ShellAction::ConfigureSsh {
            enabled: true,
            password_auth: false,
            pubkey: "",
        }
    );
    assert!(shell.ssh_enabled);

    // 2. Switch auth mode to Password+Keys
    let mw = (ssh_w - 26) / 2;
    let mode_act = tap(&mut shell, ssh_x + 16 + mw + 12, ssh_y + 48);
    assert_eq!(
        mode_act,
        ShellAction::ConfigureSsh {
            enabled: true,
            password_auth: true,
            pubkey: "",
        }
    );
    assert!(shell.ssh_password_auth);

    // 3. Focus authorized pubkey field & type SSH Ed25519 key (physical keyboard suppresses OSK)
    let _ = tap(&mut shell, ssh_x + 24, ssh_y + 78);
    assert!(shell.ssh_input_focused);
    assert!(!shell.osk_visible);
    for &b in b"ssh-ed25519 AAAAC3Nza" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(b));
    }
    assert_eq!(shell.ssh_pubkey_str(), "ssh-ed25519 AAAAC3Nza");

    // 4. Press Enter to blur & emit ConfigureSsh with the entered pubkey
    let enter_act = shell.handle_event(UiInputEvent::KeyEnter);
    assert_eq!(
        enter_act,
        ShellAction::ConfigureSsh {
            enabled: true,
            password_auth: true,
            pubkey: "ssh-ed25519 AAAAC3Nza",
        }
    );
    assert!(!shell.ssh_input_focused);

    // 5. Set SHA256 host key fingerprint and verify OOBE renders cleanly
    shell.set_ssh_host_fp("SHA256:abcd1234ef567890");
    assert_eq!(shell.ssh_host_fp_str(), "SHA256:abcd1234ef567890");

    let mut fb = vec![0u32; 1280 * 800];
    let mut scratch = vec![0u32; 1280 * 800];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 1280, 800, 1280, true);
    shell.render_composited_to_surface(&mut surf, &mut scratch);
    assert!(fb.iter().filter(|&&px| px != 0).count() > 1280 * 600);
}

#[test]
fn settings_security_remote_access_ssh_controls_and_phone_osk_work() {
    // 1. Desktop Settings -> Security -> Remote Access (SSH)
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Settings);
    assert_eq!(shell.settings_category, SettingsCategory::Security);
    assert!(!shell.ssh_enabled);

    let win_r = shell.windows[shell.win_count - 1].rect;
    let body = window_body_rect(win_r);
    let content_x = body.x + 178 + 14;
    let content_y = body.y + 28;
    let content_w = body.w - 178 - 14;
    let ssh_y = content_y + 356;

    // Enable SSH
    let toggle_act = tap(&mut shell, content_x + content_w - 28, ssh_y + 18);
    assert_eq!(
        toggle_act,
        ShellAction::ConfigureSsh {
            enabled: true,
            password_auth: false,
            pubkey: "",
        }
    );
    assert!(shell.ssh_enabled);

    // Switch to Password+Keys, then back to Keys-Only
    let _ = tap(&mut shell, content_x + 22 + 118 + 20, ssh_y + 48);
    assert!(shell.ssh_password_auth);
    let _ = tap(&mut shell, content_x + 30, ssh_y + 48);
    assert!(!shell.ssh_password_auth);

    // Focus pubkey box, enter key, tap Save Key
    let _ = tap(&mut shell, content_x + 40, ssh_y + 78);
    assert!(shell.ssh_input_focused);
    for &b in b"ssh-ed25519 TESTKEY" {
        let _ = shell.handle_event(UiInputEvent::KeyChar(b));
    }
    let save_act = tap(&mut shell, content_x + content_w - 40, ssh_y + 48);
    assert_eq!(
        save_act,
        ShellAction::ConfigureSsh {
            enabled: true,
            password_auth: false,
            pubkey: "ssh-ed25519 TESTKEY",
        }
    );
    assert!(!shell.ssh_input_focused);

    // Sync live service status + fingerprint from serviced/sshd
    shell.sync_ssh_status(true, false, true, Some("SHA256:LiveHostKeyFP99"));
    assert!(shell.ssh_service_running);
    assert_eq!(shell.ssh_host_fp_str(), "SHA256:LiveHostKeyFP99");

    // 2. Native Phone OOBE Step 3: tapping pubkey box auto-pops OSK cleanly (no physical keyboard)
    let mut phone = DinoShell::new_with_mode(412, 915, ShellMode::Phone);
    phone.oobe_fullscreen = true;
    phone.setup_step = 3;
    let pbody = phone.oobe_body_rect();
    let _ = tap(&mut phone, pbody.x + 40, pbody.y + 306 + 78);
    assert!(phone.ssh_input_focused);
    assert!(phone.osk_visible, "Phone without physical keyboard must show OSK for SSH key entry");
}
