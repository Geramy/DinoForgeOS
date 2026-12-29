//! Integration tests for the Liquid Glass `DinoForge Store` (`ShellApp::Store`):
//! - Verified Publisher Badges (`Source-Verified` OID `1.3.6.1.4.1.61337.1.3` vs `Signed-Binary` vs `UNVERIFIED`)
//! - Signed `elf_audit` capability summaries + non-auto-approving `PendingConsentQueue` modal gating
//! - One-tap install / upgrade / `<100ms` atomic generation rollback (`dino pkg ...`)
//! - Live download + `loomc` ISA progress rendering (`gfx1151`, `apple-m5-max-gpu`, `adreno_810`, `gm20b`)
//! - Offline `.dpk` + `.checkpoint` sideloading and Desktop / Tablet / Phone form-factor rendering

use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    DinoShell, LAYER_TOPBAR, LAYER_WIN_BASE, ModernFrame, PublisherTrust, ShellAction, ShellApp,
    ShellMode, StoreCap, StoreStage, StoreTab, UiInputEvent,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    shell.handle_event(UiInputEvent::TouchDown { x, y })
}

#[test]
fn store_publisher_badges_elf_audit_caps_and_non_auto_consent_gate() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Store);
    assert_eq!(shell.focused_app(), Some(ShellApp::Store));

    // Default package 0 (`Firefox Web`) is Source-Verified Tier-3 OID 1.3.6.1.4.1.61337.1.3
    let lid = shell.windows[shell.win_count - 1].layer_id;
    let mut frame = ModernFrame::new();
    shell.compose_layer_into(lid, &mut frame);
    assert!(
        frame
            .texts()
            .iter()
            .any(|t| t.text.contains("1.3.6.1.4.1.61337.1.3"))
    );
    assert!(
        frame
            .texts()
            .iter()
            .any(|t| t.text == "Source-Verified")
    );
    assert!(
        frame
            .texts()
            .iter()
            .any(|t| t.text == "Signed-Binary")
    );
    assert!(frame.texts().iter().any(|t| t.text == "UNVERIFIED"));
    assert!(frame.texts().iter().any(|t| t.text == "Network"));
    assert!(frame.texts().iter().any(|t| t.text == "Filesystem"));

    // Select package 1 (`Loom Studio`, not yet installed/consented):
    shell.store_select_package(1);
    assert!(!shell.store.selected_pkg().consent_granted);

    // Attempting Install MUST open PendingConsentQueue modal and NEVER auto-approve!
    let act = shell.store_trigger_install_or_upgrade();
    assert_eq!(act, ShellAction::Redraw);
    assert!(shell.pending_consent.is_some());
    assert_eq!(shell.store.selected_pkg().stage, StoreStage::AwaitingConsent);
    assert!(!shell.store.selected_pkg().consent_granted);

    // Clicking [Deny] rejects consent cleanly and keeps install blocked.
    let deny = shell.consent_deny_rect();
    let deny_act = tap(&mut shell, deny.x + deny.w / 2, deny.y + deny.h / 2);
    assert!(matches!(
        deny_act,
        ShellAction::DecideConsent { approve: false, .. }
    ));
    assert!(!shell.store.selected_pkg().consent_granted);

    // Trigger again, then explicitly click [Allow].
    assert_eq!(shell.store_trigger_install_or_upgrade(), ShellAction::Redraw);
    let allow = shell.consent_allow_rect();
    let allow_act = tap(&mut shell, allow.x + allow.w / 2, allow.y + allow.h / 2);
    assert!(matches!(
        allow_act,
        ShellAction::DecideConsent { approve: true, .. }
    ));
    assert!(shell.store.selected_pkg().consent_granted);

    // Now Install emits `dino pkg install org.dinoforge.loomstudio`!
    let inst_act = shell.store_trigger_install_or_upgrade();
    assert_eq!(
        inst_act,
        ShellAction::SpawnCommand("dino pkg install org.dinoforge.loomstudio")
    );
}

#[test]
fn store_upgrade_atomic_rollback_and_loomc_isa_progress() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Store);

    // Package 0 is installed at gen-4 with an upgrade available.
    assert_eq!(shell.store.packages[0].active_gen, 4);
    let up_act = shell.store_trigger_install_or_upgrade();
    assert_eq!(
        up_act,
        ShellAction::SpawnCommand("dino pkg upgrade org.mozilla.firefox")
    );
    assert_eq!(shell.store.packages[0].active_gen, 5);
    assert_eq!(shell.store.packages[0].previous_gen, 4);

    // Verify multi-ISA shader progress rendering (`apple-m5-max-gpu`, `adreno_810`, `gm20b`, `gfx1151`)
    for isa in ["gfx1151", "apple-m5-max-gpu", "adreno_810", "gm20b"] {
        shell.store_set_gpu_target(isa);
        shell.store_update_pipeline(0, StoreStage::CompilingLoom, 100, 72);
        let lid = shell.windows[shell.win_count - 1].layer_id;
        let mut frame = ModernFrame::new();
        shell.compose_layer_into(lid, &mut frame);
        assert!(frame.texts().iter().any(|t| t.text == isa));
    }

    // One-tap <100ms Atomic Rollback switches gen-5 -> gen-4 cleanly.
    let rb_act = shell.store_trigger_rollback();
    assert_eq!(
        rb_act,
        ShellAction::SpawnCommand("dino pkg rollback org.mozilla.firefox --gen 4")
    );
    assert_eq!(shell.store.packages[0].active_gen, 4);
    assert_eq!(shell.store.packages[0].stage, StoreStage::RolledBack);
    assert_eq!(shell.store.generations[0].switch_ms, 42);
    assert!(shell.store.generations[0].switch_ms < 100);
}

#[test]
fn store_offline_dpk_sideloading_and_all_form_factor_rendering() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Store);
    shell.store.active_tab = StoreTab::OfflineDpk;

    // Stage an offline .dpk + .checkpoint bundle (e.g. Nintendo Switch 1 gm20b handheld)
    shell.store_set_gpu_target("gm20b");
    let idx = shell.store_stage_offline_dpk(
        "org.nintendo.hbmenu",
        "Homebrew Loader",
        "/sdcard/hbmenu.dpk",
        "/sdcard/hbmenu.checkpoint",
        PublisherTrust::UnverifiedOffline,
        &[StoreCap::GpuLoom, StoreCap::Audio, StoreCap::Filesystem],
    );
    assert_eq!(shell.store.packages[idx].trust, PublisherTrust::UnverifiedOffline);
    assert!(shell.store.packages[idx].has_checkpoint);
    assert_eq!(shell.store.packages[idx].gpu_target_str(), "gm20b");

    // Must gate on explicit consent before offline .dpk install command runs.
    assert_eq!(shell.store_trigger_install_or_upgrade(), ShellAction::Redraw);
    let allow = shell.consent_allow_rect();
    let _ = tap(&mut shell, allow.x + allow.w / 2, allow.y + allow.h / 2);
    let cmd_act = shell.store_trigger_install_or_upgrade();
    assert_eq!(
        cmd_act,
        ShellAction::SpawnCommand(
            "dino pkg install --offline /sdcard/hbmenu.dpk --checkpoint /sdcard/hbmenu.checkpoint"
        )
    );

    // 1. Desktop rendering onto HardwareSurface
    let body = window_body_rect(shell.windows[shell.win_count - 1].rect);
    let (list_r, _) = (body, body);
    assert!(list_r.w > 200);
    let mut desk_fb = vec![0u32; 1280 * 800];
    let mut desk_scratch = vec![0u32; 1280 * 800];
    let mut desk_surf = HardwareSurface::new(desk_fb.as_mut_ptr(), 0, 1280, 800, 1280, true);
    shell.render_composited_to_surface(&mut desk_surf, &mut desk_scratch);
    assert!(desk_fb.iter().filter(|&&px| px != 0).count() > 1280 * 700);

    // 2. Tablet Split-View launching Store from Rail (`1280x800`)
    let mut tablet = DinoShell::new_with_mode(1280, 800, ShellMode::Tablet);
    let store_rail_r = tablet.tablet_rail_item_rect(6);
    let _ = tap(
        &mut tablet,
        store_rail_r.x + store_rail_r.w / 2,
        store_rail_r.y + store_rail_r.h / 2,
    );
    assert_eq!(tablet.tablet_primary, ShellApp::Store);
    let mut tab_frame = ModernFrame::new();
    tablet.compose_layer_into(LAYER_WIN_BASE, &mut tab_frame);
    assert!(
        tab_frame
            .texts()
            .iter()
            .any(|t| t.text == "DinoForge Store")
    );

    // 3. Native Portrait Phone (`412x915`) Home Grid launches Store cleanly
    let mut phone = DinoShell::new(412, 915);
    assert_eq!(phone.mode, ShellMode::Phone);
    let scr = phone.phone_screen_rect();
    let grid_y = scr.y + 62 + 92 + 112 + 36;
    let cell_w = (scr.w - 24) / 4;
    let _ = tap(&mut phone, scr.x + 12 + cell_w / 2, grid_y + 28);
    assert_eq!(phone.phone_app, Some(ShellApp::Store));
    let mut phone_fb = vec![0u32; 412 * 915];
    let mut phone_scratch = vec![0u32; 412 * 915];
    let mut phone_surf = HardwareSurface::new(phone_fb.as_mut_ptr(), 0, 412, 915, 412, true);
    phone.render_composited_to_surface(&mut phone_surf, &mut phone_scratch);
    assert!(phone_fb.iter().filter(|&&px| px != 0).count() > 412 * 800);

    // 4. Desktop DinoMenu -> "App Store (dino pkg)" opens Store window
    let mut menu_shell = DinoShell::new(1280, 800);
    let mut top_frame = ModernFrame::new();
    menu_shell.compose_layer_into(LAYER_TOPBAR, &mut top_frame);
    let dino_btn = menu_shell.menu_dino_rect();
    let _ = tap(
        &mut menu_shell,
        dino_btn.x + dino_btn.w / 2,
        dino_btn.y + dino_btn.h / 2,
    );
    let dm = menu_shell.dino_menu_rect();
    let _ = tap(&mut menu_shell, dm.x + dm.w / 2, dm.y + 48 + 2 * 34 + 12);
    assert_eq!(menu_shell.focused_app(), Some(ShellApp::Store));
}
