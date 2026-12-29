//! Settings -> Security -> Verified Boot & 5-Tier PKI Trust UI panel.

use crate::elements::primitives::{contains, draw_card, draw_pill, draw_toggle_switch};
use crate::layout::Rect;
use crate::shell::apps::settings::trust_types::{
    BootVerifyUiState, PKI_ROOT_CA_FP, PKI_TIERS, trust_tier_label,
};
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

impl DinoShell {
    pub fn draw_settings_trust_pki<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let compact = r.w < 430;
        let t = &self.trust;

        // 1. Honest Boot Verification & Hardware Root Anchor Card
        let boot_h = if compact { 96 } else { 88 };
        let boot_card = Rect { x: r.x, y: r.y, w: r.w, h: boot_h };
        draw_card(f, boot_card, 14, 0x101A32E6, 0);
        f.push_text(
            boot_card.x + 14,
            boot_card.y + 10,
            0xF8FAFCFF,
            13,
            true,
            "Verified Boot & Hardware Root",
        );
        let (b_bg, b_fg) = t.boot_verify.badge_colors();
        let boot_pill = Rect {
            x: boot_card.x + boot_card.w.saturating_sub(if compact { 154 } else { 226 }),
            y: boot_card.y + 8,
            w: if compact { 142 } else { 214 },
            h: 22,
        };
        draw_pill(
            f,
            boot_pill,
            8,
            b_bg,
            b_fg,
            11,
            true,
            if compact { t.boot_verify.short_label() } else { t.boot_verify.label() },
        );
        f.push_text(
            boot_card.x + 14,
            boot_card.y + 37,
            0x94A3B8FF,
            11,
            false,
            t.hw_anchor.label(),
        );
        let proc_lbl = trust_tier_label(t.active_process_tier);
        let tier_pill = Rect { x: boot_card.x + 14, y: boot_card.y + 58, w: 158, h: 22 };
        let is_dev_proc = t.active_process_tier == TrustTier::UnlockedDevSandbox;
        draw_pill(
            f,
            tier_pill,
            8,
            if is_dev_proc { 0xFBBF2430 } else { 0x38BDF82C },
            if is_dev_proc { 0xFBBF24FF } else { 0x7DD3FCFF },
            11,
            true,
            proc_lbl,
        );
        if !compact {
            f.push_text(
                boot_card.x + 182,
                boot_card.y + 63,
                0xCBD5E1FF,
                11,
                false,
                "Active Session Sandbox Policy",
            );
        }

        // 2. 5-Tier PKI Hierarchy + Root CA + CRL Panel
        let pki_y = r.y + boot_h + 10;
        let pki_h = 224u32;
        let pki_card = Rect { x: r.x, y: pki_y, w: r.w, h: pki_h };
        draw_card(f, pki_card, 14, 0x0F1930E6, 0);
        f.push_text(
            pki_card.x + 14,
            pki_card.y + 10,
            0xF8FAFCFF,
            13,
            true,
            "5-Tier PKI Hierarchy · DinoForgeOS Root CA",
        );
        f.push_text(
            pki_card.x + 14,
            pki_card.y + 30,
            0x7DD3FCFF,
            11,
            false,
            PKI_ROOT_CA_FP,
        );
        let crl_pill = Rect {
            x: pki_card.x + pki_card.w.saturating_sub(if compact { 148 } else { 196 }),
            y: pki_card.y + 26,
            w: if compact { 136 } else { 184 },
            h: 22,
        };
        let crl_text = if t.crl_revoked_count > 0 {
            "CRL: Active · Revocations!"
        } else if t.crl_active {
            "CRL: Active · 0 Revoked"
        } else {
            "CRL: Pending Refresh"
        };
        draw_pill(
            f,
            crl_pill,
            8,
            if t.crl_revoked_count > 0 {
                0xFB718534
            } else if t.crl_active {
                0x34D3992E
            } else {
                0xFBBF2430
            },
            if t.crl_revoked_count > 0 {
                0xFDA4AFFF
            } else if t.crl_active {
                0x34D399FF
            } else {
                0xFBBF24FF
            },
            11,
            true,
            crl_text,
        );

        for (i, tier) in PKI_TIERS.iter().enumerate() {
            let row = Rect {
                x: pki_card.x + 12,
                y: pki_card.y + 56 + (i as u32) * 32,
                w: pki_card.w.saturating_sub(24),
                h: 28,
            };
            draw_card(f, row, 8, 0x152340D8, 0);
            let dot_col = if !tier.code_exec_allowed {
                0x38BDF8FF
            } else if t.boot_verify == BootVerifyUiState::UnlockedDev && tier.tier_num == 3 {
                0xFBBF24FF
            } else {
                0x34D399FF
            };
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: row.x + 10,
                y: row.y + 10,
                w: 8,
                h: 8,
                radius: 0,
                color0: dot_col,
                color1: 0,
            });
            f.push_text(row.x + 24, row.y + 7, 0xF8FAFCFF, 11, true, tier.short_name);
            f.push_text(row.x + 76, row.y + 7, 0x94A3B8FF, 11, false, tier.oid);
            if !compact {
                f.push_text(
                    row.x + 258,
                    row.y + 7,
                    if tier.code_exec_allowed { 0xCBD5E1FF } else { 0x7DD3FCFF },
                    11,
                    false,
                    tier.role,
                );
            }
        }

        // 3. Process TrustTier Badges & PendingConsentQueue-Gated Developer Mode
        let dev_y = pki_y + pki_h + 10;
        let dev_card = Rect { x: r.x, y: dev_y, w: r.w, h: 108 };
        if dev_card.y + dev_card.h > r.y + r.h + 16 {
            return;
        }
        draw_card(f, dev_card, 14, 0x111C34E6, 0);
        f.push_text(
            dev_card.x + 14,
            dev_card.y + 10,
            0xF8FAFCFF,
            13,
            true,
            "Developer Mode & Process TrustTiers",
        );
        draw_toggle_switch(
            f,
            dev_card.x + dev_card.w.saturating_sub(56),
            dev_card.y + 8,
            t.dev_mode_enabled,
        );
        f.push_text(
            dev_card.x + 14,
            dev_card.y + 34,
            if t.dev_mode_enabled { 0xFBBF24FF } else { 0x94A3B8FF },
            11,
            false,
            if t.dev_mode_enabled {
                "Active: Unsigned binaries confined to UnlockedDevSandbox"
            } else {
                "Gated via PendingConsentQueue (never auto-approved)"
            },
        );

        let tiers = [
            (TrustTier::Tier0Kernel, "T0"),
            (TrustTier::Tier1Driver, "T1"),
            (TrustTier::Tier2System, "T2 Sys"),
            (TrustTier::Tier3VerifiedApp, "T3 App"),
            (TrustTier::UnlockedDevSandbox, "DevSandbox"),
        ];
        let bw = (dev_card.w.saturating_sub(52)) / 5;
        for (i, &(tier, lbl)) in tiers.iter().enumerate() {
            let active = t.active_process_tier == tier;
            let br = Rect {
                x: dev_card.x + 14 + (i as u32) * (bw + 6),
                y: dev_card.y + 62,
                w: bw,
                h: 28,
            };
            let bg = if active {
                if tier == TrustTier::UnlockedDevSandbox { 0xFBBF2442 } else { 0x38BDF842 }
            } else {
                0x172540D4
            };
            let fg = if active { 0xFFFFFFFF } else { 0x94A3B8FF };
            draw_pill(f, br, 8, bg, fg, 11, active, lbl);
        }
    }

    pub(crate) fn click_settings_trust_pki(
        &mut self,
        r: Rect,
        x: u32,
        y: u32,
    ) -> ShellAction<'_> {
        let compact = r.w < 430;
        let boot_h = if compact { 96 } else { 88 };
        let pki_y = r.y + boot_h + 10;
        let pki_h = 224u32;

        let crl_pill = Rect {
            x: r.x + r.w.saturating_sub(if compact { 148 } else { 196 }),
            y: pki_y + 26,
            w: if compact { 136 } else { 184 },
            h: 22,
        };
        if contains(crl_pill, x, y) {
            self.trust.crl_check_count = self.trust.crl_check_count.saturating_add(1);
            return ShellAction::RunAttestation;
        }

        let dev_y = pki_y + pki_h + 10;
        let dev_header = Rect { x: r.x, y: dev_y, w: r.w, h: 46 };
        if contains(dev_header, x, y) {
            // NEVER silently flip Developer Mode: gate through PendingConsentQueue modal!
            self.request_dev_mode_consent(!self.trust.dev_mode_enabled);
            return ShellAction::Redraw;
        }
        ShellAction::Redraw
    }
}
