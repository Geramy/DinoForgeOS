//! 5G HD Voice Dialer application view & keypad input.

use crate::elements::primitives::{contains, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ICON, ICON_PHONE, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_dialer_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let disp = Rect {
            x: body.x + 8,
            y: body.y,
            w: body.w.saturating_sub(16),
            h: 66,
        };
        draw_card(f, disp, 14, 0x091122E8, 0);
        let num = if self.dial_len > 0 {
            core::str::from_utf8(&self.dial_buf[..self.dial_len]).unwrap_or("")
        } else {
            "Enter number"
        };
        f.push_text_centered(
            Rect {
                x: disp.x,
                y: disp.y + 4,
                w: disp.w,
                h: 36,
            },
            if self.dial_len > 0 { 0xFFFFFFFF } else { 0x64748BFF },
            22,
            true,
            num,
        );
        if self.in_call {
            f.push_text_centered(
                Rect {
                    x: disp.x,
                    y: disp.y + 42,
                    w: disp.w,
                    h: 20,
                },
                0x34D399FF,
                12,
                true,
                "5G HD Voice · Connected",
            );
        }

        let labels = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "*", "0", "#"];
        let pad_y = body.y + 80;
        let cell = 60u32.min((body.w.saturating_sub(36)) / 3);
        let grid_w = cell * 3 + 24;
        let gx = body.x + body.w.saturating_sub(grid_w) / 2;
        for (i, &lbl) in labels.iter().enumerate() {
            let r = (i / 3) as u32;
            let c = (i % 3) as u32;
            let kr = Rect {
                x: gx + c * (cell + 12),
                y: pad_y + r * (cell + 10),
                w: cell,
                h: cell,
            };
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: kr.x,
                y: kr.y,
                w: cell,
                h: cell,
                radius: 0,
                color0: 0x1A2742E0,
                color1: 0,
            });
            f.push_text_centered(kr, 0xF8FAFCFF, 22, true, lbl);
        }

        let act_y = pad_y + 4 * (cell + 10) + 4;
        let call_r = Rect {
            x: body.x + body.w / 2 - 26,
            y: act_y,
            w: 52,
            h: 52,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: call_r.x,
            y: call_r.y,
            w: 52,
            h: 52,
            radius: 0,
            color0: if self.in_call { 0xFB7185FF } else { 0x34D399FF },
            color1: if self.in_call { 0xE11D48FF } else { 0x059669FF },
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: call_r.x + 12,
            y: call_r.y + 12,
            w: 28,
            h: 28,
            radius: ICON_PHONE,
            color0: 0xFFFFFFFF,
            color1: 0xFFFFFFFF,
        });

        let mute_r = Rect {
            x: body.x + body.w / 2 - 94,
            y: act_y + 6,
            w: 44,
            h: 40,
        };
        draw_pill(
            f,
            mute_r,
            12,
            if self.muted { 0xFBBF2444 } else { 0x1A2742D0 },
            0xE2E8F0FF,
            12,
            true,
            if self.muted { "Muted" } else { "Mute" },
        );

        let del_r = Rect {
            x: body.x + body.w / 2 + 50,
            y: act_y + 6,
            w: 44,
            h: 40,
        };
        draw_pill(f, del_r, 12, 0x1A2742D0, 0xE2E8F0FF, 12, true, "Del");
    }

    pub(crate) fn handle_dialer_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let keys: [u8; 12] = [
            b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'*', b'0', b'#',
        ];
        let pad_y = body.y + 80;
        let cell = 60u32.min((body.w.saturating_sub(36)) / 3);
        let grid_w = cell * 3 + 24;
        let gx = body.x + body.w.saturating_sub(grid_w) / 2;
        for (i, &ch) in keys.iter().enumerate() {
            let r = (i / 3) as u32;
            let c = (i % 3) as u32;
            let kr = Rect {
                x: gx + c * (cell + 12),
                y: pad_y + r * (cell + 10),
                w: cell,
                h: cell,
            };
            if contains(kr, x, y) {
                if self.dial_len < self.dial_buf.len() {
                    self.dial_buf[self.dial_len] = ch;
                    self.dial_len += 1;
                }
                return ShellAction::Redraw;
            }
        }
        let act_y = pad_y + 4 * (cell + 10) + 4;
        let call_r = Rect {
            x: body.x + body.w / 2 - 26,
            y: act_y,
            w: 52,
            h: 52,
        };
        if contains(call_r, x, y) {
            if self.in_call {
                self.in_call = false;
                return ShellAction::Hangup;
            } else if self.dial_len > 0 {
                self.in_call = true;
                let n = core::str::from_utf8(&self.dial_buf[..self.dial_len]).unwrap_or("");
                return ShellAction::Dial(n);
            }
        }
        let del_r = Rect {
            x: body.x + body.w / 2 + 50,
            y: act_y + 6,
            w: 44,
            h: 40,
        };
        if contains(del_r, x, y) && self.dial_len > 0 {
            self.dial_len -= 1;
            return ShellAction::Redraw;
        }
        let mute_r = Rect {
            x: body.x + body.w / 2 - 94,
            y: act_y + 6,
            w: 44,
            h: 40,
        };
        if contains(mute_r, x, y) {
            self.muted = !self.muted;
            return ShellAction::Redraw;
        }
        ShellAction::Redraw
    }
}
