use runtime_abi::syscall::{PERM_KIND_CAMERA, PERM_KIND_NET, PERM_OP_ALLOW, PERM_OP_REMOVE_DENY, PERM_OP_REVOKE};
use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    AppsSubTab, DinoShell, GrantCapKind, GrantFilterTab, ModernFrame, Rect, SettingsCategory,
    ShellAction, ShellApp, ShellMode, UiInputEvent,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    let _ = shell.handle_event(UiInputEvent::MouseMove { x, y });
    shell.handle_event(UiInputEvent::MouseButton {
        left: true,
        pressed: true,
    })
}

fn desktop_settings_rects(shell: &DinoShell) -> (Rect, Rect, Rect) {
    let win = shell.windows.iter().find(|w| w.open && w.app == ShellApp::Settings).unwrap();
    let body = window_body_rect(win.rect);
    let side_w = 178u32;
    let detail = Rect {
        x: body.x + side_w + 14,
        y: body.y,
        w: body.w.saturating_sub(side_w + 14),
        h: body.h,
    };
    let content = Rect {
        x: detail.x,
        y: detail.y + 28,
        w: detail.w,
        h: detail.h.saturating_sub(28),
    };
    (body, detail, content)
}

const SAMPLE_GRANTS_DB: &str = "\
# DinoForgeOS user grants
ssh_server_remote_access:enabled=false
firefox:net
firefox:path:users/admin/Downloads/
!deny:firefox:camera
vscode:dev:2
demo-app:audio
!deny:demo-app:listen:8080
";

#[test]
fn parses_live_grants_db_and_renders_all_six_capabilities_and_filter_counts() {
    let mut shell = DinoShell::new(1280, 800);
    shell.sync_live_grants_db(SAMPLE_GRANTS_DB);
    assert_eq!(shell.live_grants.counts(), (6, 4, 2));
    assert_eq!(shell.live_grants.entries[0].cap, GrantCapKind::Network);
    assert_eq!(shell.live_grants.entries[1].cap, GrantCapKind::Filesystem);
    assert_eq!(shell.live_grants.entries[2].cap, GrantCapKind::Camera);
    assert!(shell.live_grants.entries[2].denied);
    assert_eq!(shell.live_grants.entries[3].cap, GrantCapKind::GpuDma);
    assert_eq!(shell.live_grants.entries[4].cap, GrantCapKind::Audio);
    assert_eq!(shell.live_grants.entries[5].cap, GrantCapKind::ListenPort);

    shell.open_or_focus_app(ShellApp::Settings);
    shell.settings_category = SettingsCategory::Apps;
    shell.live_grants.sub_tab = AppsSubTab::LiveGrantsDb;
    let (_, _, content) = desktop_settings_rects(&shell);

    let mut frame = ModernFrame::new();
    shell.draw_settings_live_grants(&mut frame, content);
    let text_blob: Vec<&str> = frame.texts().iter().map(|t| t.text).collect();
    assert!(text_blob.contains(&"All (6)"));
    assert!(text_blob.contains(&"Approved (4)"));
    assert!(text_blob.contains(&"Denied (2)"));
    assert!(text_blob.contains(&"Network"));
    assert!(text_blob.contains(&"Filesystem"));
    assert!(text_blob.contains(&"Camera"));
    assert!(text_blob.contains(&"GPU/DMA"));
    assert!(text_blob.contains(&"Audio"));
    assert!(text_blob.contains(&"Listen Port"));
    assert!(text_blob.contains(&"Remove Deny"));
    assert!(text_blob.contains(&"Revoke"));
}

#[test]
fn filter_tabs_remove_deny_allow_and_revoke_emit_honest_actions() {
    let mut shell = DinoShell::new(1280, 800);
    shell.sync_live_grants_db(SAMPLE_GRANTS_DB);
    shell.open_or_focus_app(ShellApp::Settings);
    shell.settings_category = SettingsCategory::Apps;

    // Click `[Live grants.db]` subtab in Settings -> Apps header
    let (_, detail, content) = desktop_settings_rects(&shell);
    let _ = tap(&mut shell, detail.x + detail.w - 40, detail.y + 10);
    assert_eq!(shell.live_grants.sub_tab, AppsSubTab::LiveGrantsDb);

    // Click `[Denied (2)]` filter pill (3rd pill across `content.y + 20`)
    let pw = (content.w - 12) / 3;
    let deny_pill_x = content.x + (pw + 6) * 2 + pw / 2;
    let _ = tap(&mut shell, deny_pill_x, content.y + 30);
    assert_eq!(shell.live_grants.filter, GrantFilterTab::Denied);

    // Row 0 is `!deny:firefox:camera`; click `Remove Deny` (row_y = content.y + 52)
    let row0_y = content.y + 52 + 24;
    let remove_deny_x = content.x + content.w - 130;
    let act = tap(&mut shell, remove_deny_x, row0_y);
    match act {
        ShellAction::ManageAppGrant(cmd) => {
            assert_eq!(cmd.op, PERM_OP_REMOVE_DENY);
            assert_eq!(cmd.perm_kind, PERM_KIND_CAMERA);
            assert_eq!(cmd.app_id_str(), "firefox");
        }
        other => panic!("expected RemoveDeny ManageAppGrant, got {:?}", other),
    }
    // Crucially: Remove Deny MUST NOT silently add an Approved grant!
    assert_eq!(shell.live_grants.counts(), (5, 4, 1));

    // Remaining Denied row 0 is `!deny:demo-app:listen:8080`; click explicit `Allow`
    let allow_x = content.x + content.w - 30;
    let act2 = tap(&mut shell, allow_x, row0_y);
    match act2 {
        ShellAction::ManageAppGrant(cmd) => {
            assert_eq!(cmd.op, PERM_OP_ALLOW);
            assert_eq!(cmd.app_id_str(), "demo-app");
            assert_eq!(cmd.arg0, 8080);
        }
        other => panic!("expected Allow ManageAppGrant, got {:?}", other),
    }
    assert_eq!(shell.live_grants.counts(), (5, 5, 0));

    // Switch to `[Approved (5)]` filter pill and click `Revoke` on row 0 (`firefox:net`)
    let ok_pill_x = content.x + pw + 6 + pw / 2;
    let _ = tap(&mut shell, ok_pill_x, content.y + 30);
    assert_eq!(shell.live_grants.filter, GrantFilterTab::Approved);
    let revoke_x = content.x + content.w - 40;
    let act3 = tap(&mut shell, revoke_x, row0_y);
    match act3 {
        ShellAction::ManageAppGrant(cmd) => {
            assert_eq!(cmd.op, PERM_OP_REVOKE);
            assert_eq!(cmd.perm_kind, PERM_KIND_NET);
            assert_eq!(cmd.app_id_str(), "firefox");
        }
        other => panic!("expected Revoke ManageAppGrant, got {:?}", other),
    }
    assert_eq!(shell.live_grants.counts(), (4, 4, 0));
}

#[test]
fn live_grants_manager_renders_across_desktop_tablet_and_phone_form_factors() {
    for (w, h, mode) in [
        (1280, 800, ShellMode::Desktop),
        (1280, 720, ShellMode::Tablet),
        (412, 915, ShellMode::Phone),
    ] {
        let mut shell = DinoShell::new_with_mode(w, h, mode);
        shell.sync_live_grants_db(SAMPLE_GRANTS_DB);
        shell.open_or_focus_app(ShellApp::Settings);
        shell.settings_category = SettingsCategory::Apps;
        shell.settings_mobile_detail = true;
        shell.live_grants.sub_tab = AppsSubTab::LiveGrantsDb;

        let mut fb = vec![0u32; (w * h) as usize];
        let mut scratch = vec![0u32; (w * h) as usize];
        let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, w, h, w, true);
        shell.render_composited_to_surface(&mut surf, &mut scratch);
        let non_zero = fb.iter().filter(|&&px| px != 0).count();
        assert!(non_zero > (w * h / 2) as usize, "blank frame on {:?}", mode);

        if mode == ShellMode::Phone {
            // Verify compact Phone layout click on Denied filter pill (`body_y=88 -> detail_top=124 -> content_y=152`)
            let content_y = 88u32 + 36 + 28;
            let content_w = w - 28;
            let pw = (content_w - 12) / 3;
            let _ = tap(&mut shell, 14 + (pw + 6) * 2 + pw / 2, content_y + 30);
            assert_eq!(shell.live_grants.filter, GrantFilterTab::Denied);
        }
    }
}

#[test]
fn installed_apps_allow_button_emits_manage_app_grant_to_grants_db() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    assert!(shell.register_installed_app(
        "org.dinoforge.demo",
        "Demo Sandbox",
        "/apps/demo/app",
        16,
        0x34D399FF,
        "org.dinoforge",
        "NET · GPU",
        true,
    ));
    shell.installed_apps[0].granted = false;
    shell.open_or_focus_app(ShellApp::Settings);
    shell.settings_category = SettingsCategory::Apps;

    let win = shell.windows[shell.win_count - 1];
    let body = window_body_rect(win.rect);
    let content_x = body.x + 178 + 14;
    let content_y = body.y + 28;
    let content_w = body.w - 178 - 14;
    let dyn_y = content_y + 22 + 6 * 42 + 18 + 16;

    let act = tap(&mut shell, content_x + content_w - 40, dyn_y);
    match act {
        ShellAction::ManageAppGrant(cmd) => {
            assert_eq!(cmd.op, PERM_OP_ALLOW);
            assert_eq!(cmd.perm_kind, PERM_KIND_NET);
            assert_eq!(cmd.app_id_str(), "org.dinoforge.demo");
        }
        other => panic!("expected ManageAppGrant on [Allow], got {:?}", other),
    }
    assert!(shell.installed_apps[0].granted);
    assert_eq!(shell.live_grants.counts(), (1, 1, 0));
}
