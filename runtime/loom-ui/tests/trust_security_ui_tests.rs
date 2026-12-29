use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::{
    SEC_ATTEST_FLAG_MEASURED_BOOT, SEC_ATTEST_FLAG_VERIFIED_BOOT, SEC_STATUS_FLAG_APPLE_SEP_PAC,
    SEC_STATUS_FLAG_BOOT_ENFORCING, SEC_STATUS_FLAG_DEV_MODE_ACTIVE, SEC_STATUS_FLAG_MEASURED_BOOT,
    SEC_STATUS_FLAG_SEV_SNP, SEC_STATUS_FLAG_TPM2, SEC_STATUS_FLAG_VERIFIED_BOOT,
};
use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::window_body_rect;
use runtime_loom_ui::{
    DinoShell, HwRootAnchor, ModernFrame, PKI_ROOT_CA_FP, PKI_TIERS, SecuritySubTab,
    SettingsCategory, ShellAction, ShellApp, ShellMode, UiInputEvent,
    BootVerifyUiState,
};

fn tap(shell: &mut DinoShell, x: u32, y: u32) -> ShellAction<'_> {
    let _ = shell.handle_event(UiInputEvent::MouseMove { x, y });
    shell.handle_event(UiInputEvent::MouseButton {
        left: true,
        pressed: true,
    })
}

fn collect_settings_texts<'a>(shell: &'a DinoShell, frame: &mut ModernFrame<'a>, body: runtime_loom_ui::Rect) {
    let side_w = 178u32;
    let detail = runtime_loom_ui::Rect {
        x: body.x + side_w + 14,
        y: body.y,
        w: body.w.saturating_sub(side_w + 14),
        h: body.h,
    };
    let content = runtime_loom_ui::Rect {
        x: detail.x,
        y: detail.y + 28,
        w: detail.w,
        h: detail.h.saturating_sub(28),
    };
    shell.draw_settings_trust_pki(frame, content);
}

#[test]
fn honest_boot_verify_and_hw_root_reflect_real_sec_flags_without_spoofing() {
    let mut shell = DinoShell::new(1280, 800);

    // 1. Default unattested state (zero flags) must honestly report EnforcingRejected + SoftwareUnattested
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::EnforcingRejected);
    assert_eq!(shell.trust.hw_anchor, HwRootAnchor::SoftwareUnattested);
    assert!(!shell.trust.dev_mode_enabled);

    // 2. Verified Boot + TPM2 Measured Boot flags -> Verified + Tpm2Measured
    shell.sync_trust_status(
        SEC_STATUS_FLAG_VERIFIED_BOOT | SEC_STATUS_FLAG_BOOT_ENFORCING | SEC_STATUS_FLAG_TPM2 | SEC_STATUS_FLAG_MEASURED_BOOT,
        Some(SEC_ATTEST_FLAG_VERIFIED_BOOT | SEC_ATTEST_FLAG_MEASURED_BOOT),
        0,
        5,
        TrustTier::Tier2System,
    );
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::Verified);
    assert_eq!(shell.trust.hw_anchor, HwRootAnchor::Tpm2Measured);
    assert!(!shell.trust.dev_mode_enabled);

    // 3. Apple SEP + PAC without Verified Boot -> EnforcingRejected + AppleSepPac
    shell.sync_trust_status(
        SEC_STATUS_FLAG_APPLE_SEP_PAC | SEC_STATUS_FLAG_BOOT_ENFORCING,
        None,
        1,
        8,
        TrustTier::Tier3VerifiedApp,
    );
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::EnforcingRejected);
    assert_eq!(shell.trust.hw_anchor, HwRootAnchor::AppleSepPac);
    assert_eq!(shell.trust.crl_revoked_count, 1);

    // 4. Developer Mode + AMD SEV-SNP -> UnlockedDev + AmdSevSnp
    shell.sync_trust_status(
        SEC_STATUS_FLAG_DEV_MODE_ACTIVE | SEC_STATUS_FLAG_SEV_SNP,
        None,
        0,
        8,
        TrustTier::UnlockedDevSandbox,
    );
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::UnlockedDev);
    assert_eq!(shell.trust.hw_anchor, HwRootAnchor::AmdSevSnp);
    assert!(shell.trust.dev_mode_enabled);
}

#[test]
fn settings_trust_pki_panel_renders_root_ca_all_five_oids_and_crl_status() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Settings);
    assert_eq!(shell.settings_category, SettingsCategory::Security);
    assert_eq!(shell.trust.security_tab, SecuritySubTab::VaultAndAccess);

    shell.sync_trust_status(
        SEC_STATUS_FLAG_VERIFIED_BOOT | SEC_STATUS_FLAG_BOOT_ENFORCING | SEC_STATUS_FLAG_TPM2,
        Some(SEC_ATTEST_FLAG_VERIFIED_BOOT),
        0,
        12,
        TrustTier::Tier2System,
    );

    // Switch via top-right "Boot & PKI" header pill
    let win_r = shell.windows[shell.win_count - 1].rect;
    let body = window_body_rect(win_r);
    let detail_x = body.x + 178 + 14;
    let detail_w = body.w - 178 - 14;
    let act = tap(&mut shell, detail_x + detail_w - 40, body.y + 10);
    assert_eq!(act, ShellAction::Redraw);
    assert_eq!(shell.trust.security_tab, SecuritySubTab::TrustAndPki);

    // Verify rendered text spans contain Root CA FP, all 5 Tier OIDs, CRL status, and Boot state
    let mut frame = ModernFrame::new();
    let content = runtime_loom_ui::Rect {
        x: detail_x,
        y: body.y + 28,
        w: detail_w,
        h: body.h - 28,
    };
    shell.draw_settings_trust_pki(&mut frame, content);
    let texts: Vec<&str> = frame.texts().iter().map(|t| t.text).collect();

    assert!(texts.iter().any(|s| s.contains(PKI_ROOT_CA_FP)));
    assert!(texts.iter().any(|s| s.contains("Verified")));
    assert!(texts.iter().any(|s| s.contains("TPM 2.0")));
    assert!(texts.iter().any(|s| s.contains("CRL: Active")));
    assert!(texts.iter().any(|s| s.contains("Tier-2 System")));
    for spec in PKI_TIERS {
        assert!(
            texts.iter().any(|s| *s == spec.oid),
            "missing PKI tier OID {} in {:?}",
            spec.oid,
            texts
        );
    }

    // Click CRL pill -> emits RunAttestation & increments crl_check_count
    let crl_x = content.x + content.w - 60;
    let crl_y = content.y + 88 + 10 + 34;
    let crl_act = tap(&mut shell, crl_x, crl_y);
    assert_eq!(crl_act, ShellAction::RunAttestation);
    assert_eq!(shell.trust.crl_check_count, 1);
    let _ = collect_settings_texts;
}

#[test]
fn developer_mode_toggle_requires_pending_consent_and_never_auto_approves() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Settings);
    shell.sync_trust_status(
        SEC_STATUS_FLAG_VERIFIED_BOOT | SEC_STATUS_FLAG_BOOT_ENFORCING,
        None,
        0,
        5,
        TrustTier::Tier2System,
    );
    shell.trust.security_tab = SecuritySubTab::TrustAndPki;

    let win_r = shell.windows[shell.win_count - 1].rect;
    let body = window_body_rect(win_r);
    let content_x = body.x + 178 + 14;
    let content_y = body.y + 28;
    let content_w = body.w - 178 - 14;

    // 1. Click Developer Mode toggle row: MUST open blocking consent modal & NOT flip flag yet!
    let dev_y = content_y + 88 + 10 + 224 + 10;
    let _ = tap(&mut shell, content_x + content_w - 30, dev_y + 20);
    assert!(!shell.trust.dev_mode_enabled, "Developer Mode must NEVER silently auto-approve");
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::Verified);
    let req1 = shell.pending_consent.expect("PendingConsentQueue modal must appear").req_id;

    // 2. Click Deny -> stays disabled, emits DecideConsent { approve: false }
    let deny_r = shell.consent_deny_rect();
    let deny_act = tap(&mut shell, deny_r.x + 16, deny_r.y + 12);
    assert_eq!(deny_act, ShellAction::DecideConsent { req_id: req1, approve: false });
    assert!(!shell.trust.dev_mode_enabled);
    assert!(shell.pending_consent.is_none());

    // 3. Request Developer Mode again, then explicitly click Allow -> flips to UnlockedDev!
    let _ = tap(&mut shell, content_x + content_w - 30, dev_y + 20);
    assert!(!shell.trust.dev_mode_enabled);
    let req2 = shell.pending_consent.expect("PendingConsentQueue modal must appear").req_id;
    let allow_r = shell.consent_allow_rect();
    let allow_act = tap(&mut shell, allow_r.x + 16, allow_r.y + 12);
    assert_eq!(allow_act, ShellAction::DecideConsent { req_id: req2, approve: true });
    assert!(shell.trust.dev_mode_enabled);
    assert_eq!(shell.trust.boot_verify, BootVerifyUiState::UnlockedDev);
    assert!(shell.pending_consent.is_none());
}

#[test]
fn trust_ui_renders_cleanly_on_desktop_and_phone_hardware_surface() {
    for (w, h, mode) in [(1280, 800, ShellMode::Desktop), (412, 915, ShellMode::Phone)] {
        let mut shell = DinoShell::new_with_mode(w, h, mode);
        shell.sync_trust_status(
            SEC_STATUS_FLAG_VERIFIED_BOOT | SEC_STATUS_FLAG_BOOT_ENFORCING | SEC_STATUS_FLAG_TPM2,
            Some(SEC_ATTEST_FLAG_VERIFIED_BOOT),
            2,
            10,
            TrustTier::Tier2System,
        );
        shell.open_or_focus_app(ShellApp::Settings);
        shell.settings_category = SettingsCategory::Security;
        shell.settings_mobile_detail = true;
        shell.trust.security_tab = SecuritySubTab::TrustAndPki;

        let mut fb = vec![0u32; (w * h) as usize];
        let mut scratch = vec![0u32; (w * h) as usize];
        let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, w, h, w, true);
        shell.render_composited_to_surface(&mut surf, &mut scratch);
        let non_zero = fb.iter().filter(|&&px| px != 0).count();
        assert!(non_zero > (w * h / 2) as usize);
    }
}
