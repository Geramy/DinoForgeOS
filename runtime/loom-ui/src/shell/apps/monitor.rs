//! System Studio / Hardware Monitor app (Loom GPU Compute, FBE Vault, Power Profiles).

use crate::elements::primitives::{contains, draw_card, draw_pill, draw_progress_bar};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, PowerProfile, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_monitor_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let c1 = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: 148,
        };
        draw_card(f, c1, 14, 0x111C32E0, 0x0B1324E0);
        f.push_text(c1.x + 16, c1.y + 14, 0x38BDF8FF, 14, true, "Loom GPU Compute");
        let badge = Rect {
            x: c1.x + c1.w.saturating_sub(112),
            y: c1.y + 11,
            w: 98,
            h: 22,
        };
        draw_pill(f, badge, 11, 0x34D39930, 0x34D399FF, 12, true, "ZERO-COPY");

        let gpu = core::str::from_utf8(&self.gpu_line[..self.gpu_line_len]).unwrap_or("Loom GPU");
        f.push_text(c1.x + 16, c1.y + 40, 0xF8FAFCFF, 14, false, gpu);
        f.push_text(c1.x + 16, c1.y + 68, 0x94A3B8FF, 12, false, "Shader Engine");
        f.push_text(c1.x + c1.w.saturating_sub(48), c1.y + 68, 0x38BDF8FF, 12, true, "34%");
        draw_progress_bar(
            f,
            c1.x + 16,
            c1.y + 86,
            c1.w.saturating_sub(32),
            7,
            34,
            0x38BDF8FF,
            0x2DD4BFFF,
        );

        f.push_text(c1.x + 16, c1.y + 104, 0x94A3B8FF, 12, false, "Unified Memory (HHDM)");
        f.push_text(c1.x + c1.w.saturating_sub(68), c1.y + 104, 0x34D399FF, 12, true, "982 MiB");
        draw_progress_bar(
            f,
            c1.x + 16,
            c1.y + 122,
            c1.w.saturating_sub(32),
            7,
            42,
            0x34D399FF,
            0x10B981FF,
        );

        // Card 2: Hardware Security & 4-Class FBE
        let c2 = Rect {
            x: body.x,
            y: body.y + 164,
            w: body.w,
            h: 158,
        };
        draw_card(f, c2, 14, 0x111C32E0, 0x0B1324E0);
        f.push_text(c2.x + 16, c2.y + 14, 0xA78BFAFF, 14, true, "Hardware FBE Vault");
        let chip = core::str::from_utf8(&self.sec_chip[..self.sec_chip_len]).unwrap_or("vTPM 2.0");
        f.push_text(c2.x + 16, c2.y + 38, 0x94A3B8FF, 12, false, chip);

        let btn = Rect {
            x: c2.x + c2.w.saturating_sub(136),
            y: c2.y + 14,
            w: 122,
            h: 30,
        };
        draw_pill(
            f,
            btn,
            12,
            if self.vault_unlocked { 0xFB718540 } else { 0x34D39944 },
            if self.vault_unlocked { 0xFDA4AFFF } else { 0x6EE7B7FF },
            12,
            true,
            if self.vault_unlocked { "Lock Vault" } else { "Unlock Vault" },
        );

        let pills = [
            ("Class D · Device", true),
            ("Class S · Service", true),
            ("Class C · User AFU", true),
            ("Class A · Vault", self.vault_unlocked),
        ];
        let pw = (c2.w.saturating_sub(42)) / 2;
        for (i, (label, ok)) in pills.iter().enumerate() {
            let col = (i % 2) as u32;
            let row = (i / 2) as u32;
            let pr = Rect {
                x: c2.x + 16 + col * (pw + 10),
                y: c2.y + 66 + row * 40,
                w: pw,
                h: 32,
            };
            draw_card(f, pr, 10, if *ok { 0x0D2C28D0 } else { 0x2F131DD0 }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: pr.x + 10,
                y: pr.y + 12,
                w: 8,
                h: 8,
                radius: 0,
                color0: if *ok { 0x34D399FF } else { 0xFB7185FF },
                color1: 0,
            });
            f.push_text(
                pr.x + 24,
                pr.y + 9,
                if *ok { 0xE2E8F0FF } else { 0xFDA4AFFF },
                12,
                false,
                label,
            );
        }

        // Card 3: System Power Profile
        let c3 = Rect {
            x: body.x,
            y: body.y + 338,
            w: body.w,
            h: 86,
        };
        if c3.y + c3.h <= body.y + body.h + 12 {
            f.push_text(c3.x + 12, c3.y + 4, 0xCBD5E1FF, 14, true, "System Power Profile");
            let cw = (c3.w.saturating_sub(30)) / 4;
            for (i, &p) in PowerProfile::ALL.iter().enumerate() {
                let active = self.power == p;
                let cr = Rect {
                    x: c3.x + (i as u32) * (cw + 10),
                    y: c3.y + 32,
                    w: cw,
                    h: 42,
                };
                draw_pill(
                    f,
                    cr,
                    12,
                    if active {
                        (p.accent() & 0xFFFF_FF00) | 0x48
                    } else {
                        0x142036D8
                    },
                    if active { 0xFFFFFFFF } else { 0x94A3B8FF },
                    12,
                    active,
                    p.label(),
                );
            }
        }
    }

    pub(crate) fn handle_monitor_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let sec_y = body.y + 164;
        let btn = Rect {
            x: body.x + body.w.saturating_sub(136),
            y: sec_y + 14,
            w: 122,
            h: 30,
        };
        if contains(btn, x, y) {
            self.vault_unlocked = !self.vault_unlocked;
            return if self.vault_unlocked {
                ShellAction::UnlockVault
            } else {
                ShellAction::LockVault
            };
        }
        let pwr_y = body.y + 338;
        let cw = (body.w.saturating_sub(30)) / 4;
        for (i, &p) in PowerProfile::ALL.iter().enumerate() {
            let cr = Rect {
                x: body.x + (i as u32) * (cw + 10),
                y: pwr_y + 32,
                w: cw,
                h: 42,
            };
            if contains(cr, x, y) {
                self.power = p;
                return ShellAction::PowerModeChanged(p);
            }
        }
        ShellAction::Redraw
    }
}
