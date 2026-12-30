//! Live telemetry setters, SSH/OSK helpers, and app buffer accessors for `DinoShell`.

use crate::elements::element::copy_str;
use crate::shell::apps::settings::UserProfileEntry;
use crate::shell::state::DinoShell;
use crate::shell::types::{DIRTY_ALL, SETUP_COUNTRIES, ShellMode};
use runtime_abi::elf_sig::TrustTier;

impl DinoShell {
    pub fn set_device_name(&mut self, text: &str) {
        self.device_name_len = copy_str(text, &mut self.device_name);
    }

    pub fn set_machine_id(&mut self, text: &str) {
        self.machine_id_len = copy_str(text, &mut self.machine_id);
    }

    pub fn set_attest_line(&mut self, text: &str) {
        self.attest_line_len = copy_str(text, &mut self.attest_line);
    }

    pub fn ssh_pubkey_str(&self) -> &str {
        core::str::from_utf8(&self.ssh_pubkey[..self.ssh_pubkey_len]).unwrap_or("")
    }

    pub fn ssh_host_fp_str(&self) -> &str {
        if self.ssh_host_fp_len == 0 {
            "FP: Pending (generates on enable)"
        } else {
            core::str::from_utf8(&self.ssh_host_fp[..self.ssh_host_fp_len])
                .unwrap_or("FP: Pending")
        }
    }

    pub fn set_ssh_pubkey(&mut self, text: &str) {
        self.ssh_pubkey_len = copy_str(text, &mut self.ssh_pubkey);
    }

    pub fn set_ssh_host_fp(&mut self, fp: &str) {
        self.ssh_host_fp_len = copy_str(fp.trim(), &mut self.ssh_host_fp);
    }

    pub fn sync_ssh_status(
        &mut self,
        enabled: bool,
        password_auth: bool,
        running: bool,
        fp: Option<&str>,
    ) {
        self.ssh_enabled = enabled;
        self.ssh_password_auth = password_auth;
        self.ssh_service_running = running;
        if let Some(fp_str) = fp
            && !fp_str.trim().is_empty()
        {
            self.set_ssh_host_fp(fp_str);
        }
    }

    /// Shows the on-screen Swype keyboard ONLY when appropriate:
    /// - Always when user enabled `Settings -> Display -> Always Show On-Screen Keyboard`
    /// - Automatically on Phone / Tablet when no physical hardware keyboard is attached
    /// - NEVER auto-pops on Desktop or when a physical keyboard is detected!
    pub fn request_osk_for_text_input(&mut self) {
        if self.osk_always_show || (!self.physical_keyboard_present && self.mode != ShellMode::Desktop)
        {
            self.set_osk_visible(true, false);
        }
    }

    /// Shows or hides the on-screen keyboard and triggers full keyboard-avoidance reflow.
    pub fn set_osk_visible(&mut self, visible: bool, manual: bool) {
        if self.osk_visible != visible || (visible && manual) {
            let changed = self.osk_visible != visible;
            self.osk_visible = visible;
            self.osk_pinned_manual = visible && manual;
            if changed {
                let osk_h = if visible { self.osk_rect().h } else { 0 };
                self.external_windows.notify_osk_height(osk_h, visible);
            }
            self.dirty_layers = DIRTY_ALL;
            self.full_damage = true;
        }
    }

    pub fn active_user_profile(&self) -> UserProfileEntry {
        self.user_profiles[self.active_user_idx.min(self.user_profile_count.saturating_sub(1))]
    }

    pub fn set_browser_url(&mut self, url: &str) {
        self.browser_url_len = copy_str(url, &mut self.browser_url);
    }

    pub fn set_browser_status(&mut self, status: &str) {
        self.browser_status_len = copy_str(status, &mut self.browser_status);
    }

    pub fn clear_browser_page(&mut self) {
        self.browser_page_title_len = 0;
        self.browser_page_line_count = 0;
    }

    pub fn set_browser_page(&mut self, status: &str, title: &str, lines: &[&str]) {
        self.browser_status_len = copy_str(status, &mut self.browser_status);
        self.browser_page_title_len = copy_str(title, &mut self.browser_page_title);
        self.browser_page_line_count = 0;
        for &line in lines.iter().take(self.browser_page_lines.len()) {
            let idx = self.browser_page_line_count;
            self.browser_page_line_lens[idx] = copy_str(line, &mut self.browser_page_lines[idx]);
            self.browser_page_line_count += 1;
        }
    }

    pub fn setup_country_name(&self) -> &'static str {
        SETUP_COUNTRIES[self.setup_country_idx.min(SETUP_COUNTRIES.len() - 1)].0
    }

    pub fn device_name_str(&self) -> &str {
        core::str::from_utf8(&self.device_name[..self.device_name_len]).unwrap_or("DinoForge")
    }

    /// Updates live CPU, RAM (EMC/LPDDR), and GPU telemetry shown in System Studio.
    pub fn sync_system_studio(&mut self, pwr: &runtime_abi::syscall::PowerStateAbi) {
        self.studio_telemetry.update_from_power_state(pwr);
        for i in 0..self.win_count {
            if self.windows[i].app == crate::shell::ShellApp::Monitor && self.windows[i].open {
                self.dirty_layers |= crate::shell::layer_dirty_bit(self.windows[i].layer_id);
            }
        }
    }

    pub fn set_clock(&mut self, text: &str) {
        self.clock_len = copy_str(text, &mut self.clock);
    }

    pub fn set_gpu_info(&mut self, text: &str) {
        self.gpu_line_len = copy_str(text, &mut self.gpu_line);
    }

    pub fn set_sec_chip(&mut self, text: &str) {
        self.sec_chip_len = copy_str(text, &mut self.sec_chip);
    }

    pub fn set_files(&mut self, entries: &[&str]) {
        self.file_count = 0;
        for &e in entries.iter().take(self.files.len()) {
            self.file_lens[self.file_count] = copy_str(e, &mut self.files[self.file_count]);
            self.file_count += 1;
        }
    }

    pub fn push_terminal_line(&mut self, line: &str) {
        if self.term_count == self.term_lines.len() {
            for i in 0..self.term_lines.len() - 1 {
                self.term_lines[i] = self.term_lines[i + 1];
                self.term_lens[i] = self.term_lens[i + 1];
            }
            self.term_count -= 1;
        }
        let slot = self.term_count;
        self.term_lens[slot] = copy_str(line, &mut self.term_lines[slot]);
        self.term_count += 1;
    }

    pub fn term_input_str(&self) -> &str {
        core::str::from_utf8(&self.term_input[..self.term_input_len]).unwrap_or("")
    }

    pub fn msg_draft_str(&self) -> &str {
        core::str::from_utf8(&self.msg_draft[..self.msg_draft_len]).unwrap_or("")
    }

    pub fn hovered_tl_layer(&self) -> Option<u32> {
        self.hovered_tl_layer
    }

    pub fn swipe_pt_len(&self) -> usize {
        self.swipe_pt_len
    }

    pub fn swype_candidates(&self) -> [Option<&'static str>; 3] {
        self.last_swype_cands
    }

    pub(crate) fn push_message(&mut self, text: &str, outgoing: bool) {
        if self.msg_count == self.msgs.len() {
            for i in 0..self.msgs.len() - 1 {
                self.msgs[i] = self.msgs[i + 1];
                self.msg_lens[i] = self.msg_lens[i + 1];
                self.msg_outgoing[i] = self.msg_outgoing[i + 1];
            }
            self.msg_count -= 1;
        }
        let slot = self.msg_count;
        self.msg_lens[slot] = copy_str(text, &mut self.msgs[slot]);
        self.msg_outgoing[slot] = outgoing;
        self.msg_count += 1;
    }

    /// Updates Verified Boot, Hardware Root, CRL, and active `TrustTier` strictly from
    /// real `SecStatusInfo.flags` / `SecAttestReport.flags` (never spoofed).
    pub fn sync_trust_status(
        &mut self,
        sec_flags: u32,
        attest_flags: Option<u32>,
        crl_revoked_count: u32,
        crl_serial_count: u32,
        active_process_tier: TrustTier,
    ) {
        self.trust.sync_from_sec_status(
            sec_flags,
            attest_flags,
            crl_revoked_count,
            crl_serial_count,
            active_process_tier,
        );
        self.dirty_layers |= DIRTY_ALL;
    }

    /// Opens an explicit `PendingConsentQueue` modal before altering Developer Mode.
    pub fn request_dev_mode_consent(&mut self, enable: bool) -> u32 {
        let req_id = self.trust.next_dev_consent_id;
        self.trust.next_dev_consent_id = self.trust.next_dev_consent_id.saturating_add(1);
        self.trust.pending_dev_mode_consent = Some((req_id, enable));
        let (cap_str, det_str) = if enable {
            (
                "Enable Developer Mode (Unsigned Code)",
                "Unsigned binaries run ONLY in UnlockedDevSandbox (zero Tier 0-2)",
            )
        } else {
            (
                "Disable Developer Mode (Enforcing Boot)",
                "Require PKI Tiers 0-3 signatures for all executables & DSOs",
            )
        };
        self.show_consent_prompt(req_id, "Security · Verified Boot", cap_str, det_str);
        req_id
    }

    /// Refreshes the live `grants.db` Settings model from kernel `PermListGrants` / `userd`.
    pub fn sync_live_grants_db(&mut self, grants_db_text: &str) {
        self.live_grants.sync_from_grants_db(grants_db_text);
        self.dirty_layers |= DIRTY_ALL;
    }
}
