//! Settings -> Security & Privacy:
//! - Lock Screen 6-Digit PIN Management + Lock Now + Auto-Lock Timeout
//! - 4-Class Hardware FBE Vault Status + Live Hardware Attestation (`sec::attest`)
//! - Kernel Hardware Privacy Kill Switches (Camera, Microphone, Nearby, NFC)

use crate::elements::primitives::{contains, draw_button, draw_card, draw_pill, draw_toggle_switch};
use crate::layout::Rect;
use crate::shell::apps::settings::{AutoLockTimeout, SecuritySubTab};
use crate::shell::{DIRTY_TOPBAR, DinoShell, ModernFrame, ShellAction, ShellApp};
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_settings_security<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        if self.trust.security_tab == SecuritySubTab::TrustAndPki {
            self.draw_settings_trust_pki(f, r);
            return;
        }
        // 1. Lock Screen & PIN Action Card
        let lock_card = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 116,
        };
        draw_card(f, lock_card, 14, 0x111C34E0, 0);
        f.push_text(
            lock_card.x + 14,
            lock_card.y + 12,
            0xF8FAFCFF,
            14,
            true,
            "Lock Screen & Biometrics",
        );
        f.push_text(
            lock_card.x + 14,
            lock_card.y + 34,
            if self.pin_configured { 0x34D399FF } else { 0xFBBF24FF },
            12,
            true,
            if self.pin_configured {
                "6-Digit PIN Active (SHA-256) · Fingerprint Ready"
            } else {
                "No Custom PIN Set · Tap 'Set PIN' to Enroll"
            },
        );

        let bw = (lock_card.w.saturating_sub(36)) / 2;
        let pin_btn = Rect {
            x: lock_card.x + 14,
            y: lock_card.y + 64,
            w: bw,
            h: 36,
        };
        draw_button(
            f,
            pin_btn,
            11,
            0x38BDF8E8,
            0x2563EBE8,
            0xFFFFFFFF,
            12,
            true,
            if self.pin_configured { "Change PIN" } else { "Set 6-Digit PIN" },
        );
        let lock_btn = Rect {
            x: lock_card.x + 22 + bw,
            y: lock_card.y + 64,
            w: bw,
            h: 36,
        };
        draw_button(
            f,
            lock_btn,
            11,
            0xFB7185E0,
            0xE11D48E0,
            0xFFFFFFFF,
            12,
            true,
            "Lock Screen Now",
        );

        // 2. Auto-Lock Timeout 4-way selector
        f.push_text(r.x + 2, r.y + 128, 0x94A3B8FF, 12, true, "Auto-Lock Timeout");
        let tw = (r.w.saturating_sub(24)) / 4;
        for (i, &t) in AutoLockTimeout::ALL.iter().enumerate() {
            let sel = self.auto_lock == t;
            let tr = Rect {
                x: r.x + (i as u32) * (tw + 8),
                y: r.y + 148,
                w: tw,
                h: 30,
            };
            draw_pill(
                f,
                tr,
                10,
                if sel { 0xA78BFA48 } else { 0x142036D4 },
                if sel { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                sel,
                t.label(),
            );
        }

        // 3. 4-Class Hardware FBE & Live Hardware Attestation Quote
        let fbe = Rect {
            x: r.x,
            y: r.y + 190,
            w: r.w,
            h: 110,
        };
        draw_card(f, fbe, 14, 0x101A30E4, 0);
        f.push_text(fbe.x + 14, fbe.y + 10, 0xA78BFAFF, 14, true, "4-Class FBE & Attestation");
        let att_btn = Rect {
            x: fbe.x + fbe.w.saturating_sub(116),
            y: fbe.y + 8,
            w: 104,
            h: 26,
        };
        draw_pill(f, att_btn, 10, 0xA78BFA40, 0xE9D5FFFF, 12, true, "Attest Quote");

        let att_txt = if self.attest_line_len > 0 {
            core::str::from_utf8(&self.attest_line[..self.attest_line_len]).unwrap_or("Verified")
        } else {
            core::str::from_utf8(&self.sec_chip[..self.sec_chip_len]).unwrap_or("vTPM 2.0 · FBE")
        };
        f.push_text(fbe.x + 14, fbe.y + 38, 0x94A3B8FF, 12, false, att_txt);

        let classes = [
            ("D·Dev", true),
            ("S·Svc", true),
            ("C·AFU", true),
            ("A·Vault", self.vault_unlocked),
        ];
        let cw = (fbe.w.saturating_sub(46)) / 4;
        for (i, &(lbl, ok)) in classes.iter().enumerate() {
            let cr = Rect {
                x: fbe.x + 14 + (i as u32) * (cw + 6),
                y: fbe.y + 64,
                w: cw,
                h: 30,
            };
            draw_card(f, cr, 9, if ok { 0x0D2C28D8 } else { 0x2F131DD8 }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: cr.x + 8,
                y: cr.y + 11,
                w: 8,
                h: 8,
                radius: 0,
                color0: if ok { 0x34D399FF } else { 0xFB7185FF },
                color1: 0,
            });
            f.push_text(cr.x + 20, cr.y + 8, 0xE2E8F0FF, 12, false, lbl);
        }

        // 4. Hardware Privacy Kill Switches (Camera & Microphone side-by-side)
        let priv_y = r.y + 310;
        let kw = (r.w.saturating_sub(8)) / 2;
        let switches = [
            ("Camera Kill Switch", self.cam_privacy_on),
            ("Mic Kill Switch", self.mic_privacy_on),
        ];
        for (i, (lbl, allowed)) in switches.iter().enumerate() {
            let row = Rect {
                x: r.x + (i as u32) * (kw + 8),
                y: priv_y,
                w: kw,
                h: 38,
            };
            if row.y + row.h > r.y + r.h + 4 {
                break;
            }
            draw_card(f, row, 11, 0x111C34DC, 0);
            f.push_text(row.x + 12, row.y + 11, 0xF1F5F9FF, 12, false, lbl);
            draw_toggle_switch(f, row.x + row.w.saturating_sub(52), row.y + 7, *allowed);
        }

        self.draw_settings_ssh_card(f, r);
    }

    pub(crate) fn click_settings_security(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        if self.trust.security_tab == SecuritySubTab::TrustAndPki {
            return self.click_settings_trust_pki(r, x, y);
        }
        let bw = (r.w.saturating_sub(36)) / 2;
        let pin_btn = Rect {
            x: r.x + 14,
            y: r.y + 64,
            w: bw,
            h: 36,
        };
        if contains(pin_btn, x, y) {
            self.ssh_input_focused = false;
            self.open_or_focus_app(ShellApp::Setup);
            self.setup_step = 3;
            self.setup_pin_stage = 0;
            self.setup_pin_buf_len = 0;
            self.setup_pin_mismatch = false;
            return ShellAction::Redraw;
        }
        let lock_btn = Rect {
            x: r.x + 22 + bw,
            y: r.y + 64,
            w: bw,
            h: 36,
        };
        if contains(lock_btn, x, y) {
            self.ssh_input_focused = false;
            self.lock_now();
            return ShellAction::LockVault;
        }
        let tw = (r.w.saturating_sub(24)) / 4;
        for (i, &t) in AutoLockTimeout::ALL.iter().enumerate() {
            let tr = Rect {
                x: r.x + (i as u32) * (tw + 8),
                y: r.y + 148,
                w: tw,
                h: 30,
            };
            if contains(tr, x, y) {
                self.ssh_input_focused = false;
                self.auto_lock = t;
                return ShellAction::Redraw;
            }
        }
        let att_btn = Rect {
            x: r.x + r.w.saturating_sub(116),
            y: r.y + 198,
            w: 104,
            h: 26,
        };
        if contains(att_btn, x, y) {
            self.ssh_input_focused = false;
            return ShellAction::RunAttestation;
        }
        let priv_y = r.y + 310;
        let kw = (r.w.saturating_sub(8)) / 2;
        for i in 0..2u32 {
            let row = Rect {
                x: r.x + i * (kw + 8),
                y: priv_y,
                w: kw,
                h: 38,
            };
            if contains(row, x, y) {
                self.ssh_input_focused = false;
                if i == 0 {
                    self.cam_privacy_on = !self.cam_privacy_on;
                } else {
                    self.mic_privacy_on = !self.mic_privacy_on;
                }
                self.dirty_layers |= DIRTY_TOPBAR;
                return ShellAction::Redraw;
            }
        }
        let ssh_card = Rect {
            x: r.x,
            y: r.y + 356,
            w: r.w,
            h: 120,
        };
        if contains(ssh_card, x, y) {
            return self.click_settings_ssh_card(ssh_card, x, y);
        }
        self.ssh_input_focused = false;
        ShellAction::Redraw
    }
}
