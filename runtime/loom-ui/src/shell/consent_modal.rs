//! Liquid Glass Interactive Permission Consent Modal (`LAYER_MENU`, z-order 15).
//!
//! Displays kernel `PendingConsentQueue` requests (e.g. Network DNS/TCP access, hardware DMA,
//! or filesystem path access) directly to the user with explicit `[Deny]` and `[Allow]` buttons.
//! Never auto-approves; emits `ShellAction::DecideConsent { req_id, approve }`.

use crate::elements::primitives::{contains, copy_str, draw_button, draw_card};
use crate::layout::Rect;
use crate::shell::apps::store_types::StoreStage;
use crate::shell::{DIRTY_ALL, DIRTY_MENU, DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_SHADOW, ICON_SECURITY, LoomGfxCmd};

#[derive(Debug, Clone, Copy)]
pub struct ConsentPromptState {
    pub req_id: u32,
    pub app: [u8; 32],
    pub app_len: usize,
    pub capability: [u8; 48],
    pub capability_len: usize,
    pub detail: [u8; 64],
    pub detail_len: usize,
}

impl ConsentPromptState {
    pub fn new(req_id: u32, app: &str, capability: &str, detail: &str) -> Self {
        let mut s = Self {
            req_id,
            app: [0; 32],
            app_len: 0,
            capability: [0; 48],
            capability_len: 0,
            detail: [0; 64],
            detail_len: 0,
        };
        s.app_len = copy_str(app, &mut s.app);
        s.capability_len = copy_str(capability, &mut s.capability);
        s.detail_len = copy_str(detail, &mut s.detail);
        s
    }

    pub fn app_str(&self) -> &str {
        core::str::from_utf8(&self.app[..self.app_len]).unwrap_or("App")
    }

    pub fn capability_str(&self) -> &str {
        core::str::from_utf8(&self.capability[..self.capability_len]).unwrap_or("System Capability")
    }

    pub fn detail_str(&self) -> &str {
        core::str::from_utf8(&self.detail[..self.detail_len]).unwrap_or("")
    }
}

impl DinoShell {
    pub fn show_consent_prompt(
        &mut self,
        req_id: u32,
        app: &str,
        capability: &str,
        detail: &str,
    ) {
        self.pending_consent = Some(ConsentPromptState::new(req_id, app, capability, detail));
        self.dirty_layers |= DIRTY_MENU;
        self.full_damage = true;
    }

    pub fn clear_consent_prompt(&mut self) {
        self.pending_consent = None;
        self.dirty_layers |= DIRTY_ALL;
        self.full_damage = true;
    }

    pub fn consent_modal_rect(&self) -> Rect {
        let w = 460u32.min(self.width.saturating_sub(32));
        let h = 228u32;
        Rect {
            x: self.width.saturating_sub(w) / 2,
            y: self.height.saturating_sub(h) / 2,
            w,
            h,
        }
    }

    pub fn consent_deny_rect(&self) -> Rect {
        let m = self.consent_modal_rect();
        let bw = (m.w.saturating_sub(52)) / 2;
        Rect {
            x: m.x + 20,
            y: m.y + m.h.saturating_sub(54),
            w: bw,
            h: 36,
        }
    }

    pub fn consent_allow_rect(&self) -> Rect {
        let m = self.consent_modal_rect();
        let bw = (m.w.saturating_sub(52)) / 2;
        Rect {
            x: m.x + 32 + bw,
            y: m.y + m.h.saturating_sub(54),
            w: bw,
            h: 36,
        }
    }

    pub(crate) fn draw_consent_modal<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let Some(ref prompt) = self.pending_consent else {
            return;
        };
        let m = self.consent_modal_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: m.x,
            y: m.y,
            w: m.w,
            h: m.h,
            radius: 22,
            color0: 0x000000A8,
            color1: 20,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: m.x,
            y: m.y,
            w: m.w,
            h: m.h,
            radius: 20,
            color0: 0x0E172CF0,
            color1: 0x162444EC,
        });

        // Header badge + Shield icon
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: m.x + 20,
            y: m.y + 18,
            w: 28,
            h: 28,
            radius: ICON_SECURITY,
            color0: 0x38BDF8FF,
            color1: 0x0EA5E9FF,
        });
        f.push_text(m.x + 58, m.y + 18, 0xF8FAFCFF, 16, true, "Sandbox Permission Request");
        f.push_text(m.x + 58, m.y + 39, 0x94A3B8FF, 11, false, "Explicit user approval required (never auto-granted)");

        // Capability detail card
        let card = Rect {
            x: m.x + 20,
            y: m.y + 68,
            w: m.w.saturating_sub(40),
            h: 90,
        };
        draw_card(f, card, 12, 0x091122EE, 0x1E293BAA);
        f.push_text(card.x + 14, card.y + 12, 0x38BDF8FF, 12, true, prompt.app_str());
        f.push_text(card.x + 14, card.y + 34, 0xF8FAFCFF, 14, true, prompt.capability_str());
        if prompt.detail_len > 0 {
            f.push_text(card.x + 14, card.y + 60, 0x94A3B8FF, 11, false, prompt.detail_str());
        }

        // Explicit [Deny] and [Allow] action buttons
        draw_button(
            f,
            self.consent_deny_rect(),
            12,
            0x1E293BF0,
            0x334155F0,
            0xE2E8F0FF,
            13,
            true,
            "Deny",
        );
        draw_button(
            f,
            self.consent_allow_rect(),
            12,
            0x0284C7FF,
            0x2563EBFF,
            0xFFFFFFFF,
            13,
            true,
            "Allow",
        );
    }

    pub(crate) fn handle_consent_click(&mut self, x: u32, y: u32) -> Option<ShellAction<'_>> {
        let prompt = self.pending_consent?;
        if contains(self.consent_allow_rect(), x, y) {
            if let Some((req_id, idx)) = self.store.pending_consent_pkg.take()
                && req_id == prompt.req_id
                && idx < self.store.pkg_count
            {
                self.store.packages[idx].consent_granted = true;
                self.store.packages[idx].stage = StoreStage::Idle;
            }
            if self.trust.apply_dev_mode_consent(prompt.req_id, true) {
                self.dirty_layers |= DIRTY_ALL;
            }
            self.clear_consent_prompt();
            return Some(ShellAction::DecideConsent {
                req_id: prompt.req_id,
                approve: true,
            });
        }
        if contains(self.consent_deny_rect(), x, y) {
            if let Some((req_id, idx)) = self.store.pending_consent_pkg.take()
                && req_id == prompt.req_id
                && idx < self.store.pkg_count
            {
                self.store.packages[idx].consent_granted = false;
                self.store.packages[idx].stage = StoreStage::Idle;
            }
            let _ = self.trust.apply_dev_mode_consent(prompt.req_id, false);
            self.clear_consent_prompt();
            return Some(ShellAction::DecideConsent {
                req_id: prompt.req_id,
                approve: false,
            });
        }
        // Modal is blocking: absorb clicks outside the buttons until user chooses Allow or Deny
        Some(ShellAction::Redraw)
    }
}
