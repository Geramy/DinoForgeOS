//! Security & Biometric Vault application (Class-A Vault lock/unlock + Optical Fingerprint).

use crate::elements::primitives::{contains, draw_button, draw_card, draw_progress_bar};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ICON, ICON_FINGERPRINT, ICON_LOCK, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_security_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let top = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: 132,
        };
        draw_card(f, top, 14, 0x111C32E0, 0);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: top.x + 16,
            y: top.y + 16,
            w: 30,
            h: 30,
            radius: ICON_LOCK,
            color0: if self.vault_unlocked { 0x34D399FF } else { 0xFB7185FF },
            color1: 0x0B1120FF,
        });
        f.push_text(
            top.x + 58,
            top.y + 16,
            0xF8FAFCFF,
            16,
            true,
            if self.vault_unlocked {
                "Class-A Vault Unlocked"
            } else {
                "Class-A Vault Sealed"
            },
        );
        f.push_text(
            top.x + 58,
            top.y + 40,
            0x94A3B8FF,
            12,
            false,
            "Measured Boot PCR0 + Hardware FBE + eSE Active",
        );
        f.push_text(top.x + 16, top.y + 68, 0xCBD5E1FF, 12, false, "Optical Fingerprint Enrollment");
        draw_progress_bar(
            f,
            top.x + 16,
            top.y + 90,
            top.w.saturating_sub(32),
            10,
            self.fp_progress as u32,
            0xA78BFAFF,
            0x38BDF8FF,
        );

        let fp_r = Rect {
            x: body.x + body.w / 2 - 44,
            y: body.y + 178,
            w: 88,
            h: 88,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: fp_r.x,
            y: fp_r.y,
            w: 88,
            h: 88,
            radius: 0,
            color0: 0x1E1B4BE0,
            color1: 0x0F172AE0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: fp_r.x + 14,
            y: fp_r.y + 14,
            w: 60,
            h: 60,
            radius: ICON_FINGERPRINT,
            color0: 0xA78BFAFF,
            color1: 0x38BDF8FF,
        });
        f.push_text_centered(
            Rect {
                x: body.x,
                y: fp_r.y + 96,
                w: body.w,
                h: 20,
            },
            0x94A3B8FF,
            12,
            false,
            "Tap optical sensor to scan biometric ridge",
        );

        let lock_r = Rect {
            x: body.x + body.w / 2 - 90,
            y: body.y + body.h.saturating_sub(48),
            w: 180,
            h: 38,
        };
        draw_button(
            f,
            lock_r,
            14,
            if self.vault_unlocked { 0xFB7185E0 } else { 0x34D399E0 },
            if self.vault_unlocked { 0xE11D48E0 } else { 0x059669E0 },
            0xFFFFFFFF,
            14,
            true,
            if self.vault_unlocked {
                "Lock Screen & Vault"
            } else {
                "Unlock Vault"
            },
        );
    }

    pub(crate) fn handle_security_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let fp_r = Rect {
            x: body.x + body.w / 2 - 44,
            y: body.y + 178,
            w: 88,
            h: 88,
        };
        if contains(fp_r, x, y) {
            self.fp_progress = if self.fp_progress >= 100 {
                25
            } else {
                (self.fp_progress + 25).min(100)
            };
            if self.fp_progress >= 100 {
                self.vault_unlocked = true;
            }
            return ShellAction::Redraw;
        }
        let lock_r = Rect {
            x: body.x + body.w / 2 - 90,
            y: body.y + body.h.saturating_sub(48),
            w: 180,
            h: 38,
        };
        if contains(lock_r, x, y) {
            if self.vault_unlocked {
                self.lock_now();
                return ShellAction::LockVault;
            }
            self.vault_unlocked = true;
            return ShellAction::UnlockVault;
        }
        ShellAction::Redraw
    }
}
