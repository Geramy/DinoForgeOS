//! Settings -> Security -> Remote Access (OpenSSH Server, explicit `grants.db` opt-in).

use crate::elements::primitives::{contains, draw_card, draw_pill, draw_toggle_switch};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};

impl DinoShell {
    pub(crate) fn draw_settings_ssh_card<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let ssh_card = Rect {
            x: r.x,
            y: r.y + 356,
            w: r.w,
            h: 120,
        };
        if ssh_card.y + 64 > r.y + r.h + 4 {
            return;
        }
        draw_card(f, ssh_card, 14, 0x0F1C36E6, 0);
        f.push_text(
            ssh_card.x + 14,
            ssh_card.y + 10,
            0xF8FAFCFF,
            13,
            true,
            "Remote Access (SSH Server)",
        );
        let status_txt = if self.ssh_service_running {
            "sshd: Running"
        } else if self.ssh_enabled {
            "sshd: Enabled"
        } else {
            "sshd: Disabled"
        };
        let badge_r = Rect {
            x: ssh_card.x + ssh_card.w.saturating_sub(170),
            y: ssh_card.y + 8,
            w: 108,
            h: 22,
        };
        draw_pill(
            f,
            badge_r,
            8,
            if self.ssh_enabled { 0x34D39930 } else { 0x1E293BD8 },
            if self.ssh_enabled { 0x34D399FF } else { 0x94A3B8FF },
            11,
            true,
            status_txt,
        );
        draw_toggle_switch(
            f,
            ssh_card.x + ssh_card.w.saturating_sub(56),
            ssh_card.y + 7,
            self.ssh_enabled,
        );

        let mw = 118u32;
        let m0 = Rect {
            x: ssh_card.x + 14,
            y: ssh_card.y + 38,
            w: mw,
            h: 24,
        };
        let m1 = Rect {
            x: ssh_card.x + 22 + mw,
            y: ssh_card.y + 38,
            w: mw + 16,
            h: 24,
        };
        let save_r = Rect {
            x: ssh_card.x + ssh_card.w.saturating_sub(102),
            y: ssh_card.y + 38,
            w: 88,
            h: 24,
        };
        draw_pill(
            f,
            m0,
            8,
            if !self.ssh_password_auth { 0x34D39940 } else { 0x162440D4 },
            if !self.ssh_password_auth { 0xFFFFFFFF } else { 0x94A3B8FF },
            11,
            !self.ssh_password_auth,
            "Keys-Only",
        );
        draw_pill(
            f,
            m1,
            8,
            if self.ssh_password_auth { 0x38BDF844 } else { 0x162440D4 },
            if self.ssh_password_auth { 0xFFFFFFFF } else { 0x94A3B8FF },
            11,
            self.ssh_password_auth,
            "Password+Keys",
        );
        draw_pill(f, save_r, 8, 0x38BDF838, 0x7DD3FCFF, 11, true, "Save Key");

        let key_box = Rect {
            x: ssh_card.x + 14,
            y: ssh_card.y + 68,
            w: ssh_card.w.saturating_sub(28),
            h: 26,
        };
        draw_card(
            f,
            key_box,
            8,
            if self.ssh_input_focused { 0x13284AF2 } else { 0x091122F0 },
            0,
        );
        let ktxt = if self.ssh_pubkey_len > 0 {
            self.ssh_pubkey_str()
        } else {
            "Tap to add authorized ssh-ed25519 public key..."
        };
        f.push_text(
            key_box.x + 8,
            key_box.y + 6,
            if self.ssh_pubkey_len > 0 { 0xFFFFFFFF } else { 0x64748BFF },
            11,
            false,
            ktxt,
        );
        f.push_text(
            ssh_card.x + 14,
            ssh_card.y + 99,
            if self.ssh_enabled { 0x7DD3FCFF } else { 0x64748BFF },
            11,
            false,
            self.ssh_host_fp_str(),
        );
    }

    pub(crate) fn click_settings_ssh_card(
        &mut self,
        ssh_card: Rect,
        x: u32,
        y: u32,
    ) -> ShellAction<'_> {
        let mw = 118u32;
        let m0 = Rect {
            x: ssh_card.x + 14,
            y: ssh_card.y + 38,
            w: mw,
            h: 24,
        };
        let m1 = Rect {
            x: ssh_card.x + 22 + mw,
            y: ssh_card.y + 38,
            w: mw + 16,
            h: 24,
        };
        let save_r = Rect {
            x: ssh_card.x + ssh_card.w.saturating_sub(102),
            y: ssh_card.y + 38,
            w: 88,
            h: 24,
        };
        let key_box = Rect {
            x: ssh_card.x + 14,
            y: ssh_card.y + 68,
            w: ssh_card.w.saturating_sub(28),
            h: 26,
        };
        let header_row = Rect {
            x: ssh_card.x,
            y: ssh_card.y,
            w: ssh_card.w,
            h: 34,
        };
        if contains(key_box, x, y) {
            self.ssh_input_focused = true;
            self.request_osk_for_text_input();
            return ShellAction::Redraw;
        }
        self.ssh_input_focused = false;
        if contains(m0, x, y) {
            self.ssh_password_auth = false;
            return ShellAction::ConfigureSsh {
                enabled: self.ssh_enabled,
                password_auth: self.ssh_password_auth,
                pubkey: self.ssh_pubkey_str(),
            };
        }
        if contains(m1, x, y) {
            self.ssh_password_auth = true;
            return ShellAction::ConfigureSsh {
                enabled: self.ssh_enabled,
                password_auth: self.ssh_password_auth,
                pubkey: self.ssh_pubkey_str(),
            };
        }
        if contains(save_r, x, y) {
            return ShellAction::ConfigureSsh {
                enabled: self.ssh_enabled,
                password_auth: self.ssh_password_auth,
                pubkey: self.ssh_pubkey_str(),
            };
        }
        if contains(header_row, x, y) {
            self.ssh_enabled = !self.ssh_enabled;
            self.ssh_service_running = self.ssh_enabled;
            return ShellAction::ConfigureSsh {
                enabled: self.ssh_enabled,
                password_auth: self.ssh_password_auth,
                pubkey: self.ssh_pubkey_str(),
            };
        }
        ShellAction::Redraw
    }
}
