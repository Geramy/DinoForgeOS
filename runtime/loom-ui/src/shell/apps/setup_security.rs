use crate::elements::primitives::{
    draw_card, draw_pill, draw_progress_bar, draw_toggle_switch,
};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ICON, ICON_FINGERPRINT, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_setup_step3_security<'a>(
        &'a self,
        f: &mut ModernFrame<'a>,
        body: Rect,
        compact: bool,
    ) {
        f.push_text(body.x, body.y + 36, 0xF8FAFCFF, 22, true, "Lock Screen PIN & Biometrics");
        let pin_status = if self.pin_configured && self.setup_pin_stage == 2 {
            "6-Digit PIN Enrolled · Hardware FBE Bound"
        } else if self.setup_pin_mismatch {
            "PINs did not match · Enter a 6-digit PIN again"
        } else if self.setup_pin_stage == 1 {
            "Confirm your 6-digit Lock Screen PIN"
        } else {
            "Create a 6-digit PIN (tap keypad or type digits)"
        };
        f.push_text(
            body.x,
            body.y + 64,
            if self.setup_pin_mismatch {
                0xFDA4AFFF
            } else if self.pin_configured && self.setup_pin_stage == 2 {
                0x34D399FF
            } else {
                0x94A3B8FF
            },
            12,
            self.setup_pin_mismatch || (self.pin_configured && self.setup_pin_stage == 2),
            pin_status,
        );

        let pin_w = if compact { body.w } else { body.w * 56 / 100 };
        let pin_box = Rect { x: body.x, y: body.y + 88, w: pin_w, h: 42 };
        draw_card(
            f,
            pin_box,
            12,
            if self.setup_pin_mismatch {
                0x2F131DE8
            } else if self.pin_configured && self.setup_pin_stage == 2 {
                0x0D2C28E8
            } else {
                0x0A1224F0
            },
            0,
        );
        let dot_d = 12u32;
        let dot_gap = 14u32;
        let dots_w = 6 * dot_d + 5 * dot_gap;
        let dx0 = pin_box.x + pin_box.w.saturating_sub(dots_w) / 2;
        let filled_n = if self.setup_pin_stage == 2 { 6 } else { self.setup_pin_buf_len };
        for i in 0..6usize {
            let filled = i < filled_n;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: dx0 + (i as u32) * (dot_d + dot_gap),
                y: pin_box.y + 15,
                w: dot_d,
                h: dot_d,
                radius: if filled { 0 } else { 2 },
                color0: if self.setup_pin_stage == 2 {
                    0x34D399FF
                } else if filled {
                    0x38BDF8FF
                } else {
                    0x64748BFF
                },
                color1: 0,
            });
        }

        let kp_labels = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "Clr", "0", "Del"];
        let kw = (pin_w.saturating_sub(16)) / 3;
        let kh = 34u32;
        for (i, &lbl) in kp_labels.iter().enumerate() {
            let r = (i / 3) as u32;
            let c = (i % 3) as u32;
            let kr = Rect { x: body.x + c * (kw + 8), y: body.y + 140 + r * (kh + 6), w: kw, h: kh };
            draw_pill(
                f,
                kr,
                10,
                if i == 9 || i == 11 { 0x162238D8 } else { 0x1B2B48E8 },
                0xF8FAFCFF,
                if i == 9 || i == 11 { 12 } else { 14 },
                true,
                lbl,
            );
        }

        if !compact {
            let fp_card = Rect {
                x: body.x + pin_w + 16,
                y: body.y + 88,
                w: body.w.saturating_sub(pin_w + 16),
                h: 120,
            };
            draw_card(f, fp_card, 14, 0x101B32E0, 0);
            f.push_text_centered(
                Rect { x: fp_card.x, y: fp_card.y + 8, w: fp_card.w, h: 18 },
                0xCBD5E1FF,
                12,
                true,
                "Optical Fingerprint",
            );
            let fp_r = Rect {
                x: fp_card.x + fp_card.w.saturating_sub(46) / 2,
                y: fp_card.y + 28,
                w: 46,
                h: 46,
            };
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: fp_r.x,
                y: fp_r.y,
                w: 46,
                h: 46,
                radius: 0,
                color0: 0x1E1B4BE0,
                color1: 0x0F172AE0,
            });
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: fp_r.x + 8,
                y: fp_r.y + 8,
                w: 30,
                h: 30,
                radius: ICON_FINGERPRINT,
                color0: 0xA78BFAFF,
                color1: 0x38BDF8FF,
            });
            draw_progress_bar(
                f,
                fp_card.x + 14,
                fp_card.y + 82,
                fp_card.w.saturating_sub(28),
                7,
                self.fp_progress as u32,
                0xA78BFAFF,
                0x38BDF8FF,
            );
            f.push_text_centered(
                Rect { x: fp_card.x, y: fp_card.y + 96, w: fp_card.w, h: 18 },
                if self.fp_progress >= 100 { 0x34D399FF } else { 0x94A3B8FF },
                11,
                self.fp_progress >= 100,
                if self.fp_progress >= 100 { "Fingerprint Ready" } else { "Tap sensor to enroll" },
            );
        }

        // Remote Access (SSH Server — strictly OFF by default!)
        let ssh_card = if !compact {
            Rect {
                x: body.x + pin_w + 16,
                y: body.y + 216,
                w: body.w.saturating_sub(pin_w + 16),
                h: 138,
            }
        } else {
            Rect { x: body.x, y: body.y + 306, w: body.w, h: 126 }
        };
        if ssh_card.y + ssh_card.h <= body.y + body.h.saturating_sub(48) {
            draw_card(f, ssh_card, 14, 0x0F1C36E6, 0);
            f.push_text(
                ssh_card.x + 10,
                ssh_card.y + 10,
                0xF8FAFCFF,
                12,
                true,
                "Enable Remote Access (SSH)",
            );
            draw_toggle_switch(
                f,
                ssh_card.x + ssh_card.w.saturating_sub(52),
                ssh_card.y + 6,
                self.ssh_enabled,
            );

            let mw = (ssh_card.w.saturating_sub(26)) / 2;
            let m0 = Rect { x: ssh_card.x + 10, y: ssh_card.y + 38, w: mw, h: 24 };
            let m1 = Rect { x: ssh_card.x + 16 + mw, y: ssh_card.y + 38, w: mw, h: 24 };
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
                "Pwd+Keys",
            );

            let key_box = Rect {
                x: ssh_card.x + 10,
                y: ssh_card.y + 68,
                w: ssh_card.w.saturating_sub(20),
                h: 28,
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
                "Optional ssh-ed25519 pubkey..."
            };
            f.push_text(
                key_box.x + 8,
                key_box.y + 7,
                if self.ssh_pubkey_len > 0 { 0xFFFFFFFF } else { 0x64748BFF },
                11,
                false,
                ktxt,
            );
            f.push_text(
                ssh_card.x + 10,
                ssh_card.y + 102,
                if self.ssh_enabled { 0x7DD3FCFF } else { 0x64748BFF },
                10,
                false,
                self.ssh_host_fp_str(),
            );
        }
    }
}
