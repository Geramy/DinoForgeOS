//! Full-Screen Liquid Glass First-Boot Initial Setup Walkthrough (`oobe_fullscreen`).

use crate::elements::primitives::{contains, draw_card};
use crate::layout::Rect;
use crate::shell::{
    DIRTY_ALL, DinoShell, ModernFrame, ShellAction,
};
use runtime_abi::syscall::{
    GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, ICON_DINO,
    ICON_KEYBOARD, LoomGfxCmd,
};

impl DinoShell {
    pub fn oobe_card_rect(&self) -> Rect {
        if self.is_native_phone() {
            let y = if self.osk_visible { 32 } else { 44 };
            let limit_bottom = if self.osk_visible {
                self.osk_rect().y.saturating_sub(10)
            } else {
                self.height.saturating_sub(28)
            };
            Rect {
                x: 12,
                y,
                w: self.width.saturating_sub(24),
                h: limit_bottom.saturating_sub(y),
            }
        } else {
            let cw = 640u32.min(self.width.saturating_sub(64));
            if self.osk_visible {
                let limit_bottom = self.osk_rect().y.saturating_sub(14);
                let y = 20u32;
                let ch = 500u32.min(limit_bottom.saturating_sub(y)).max(320);
                Rect {
                    x: self.width.saturating_sub(cw) / 2,
                    y,
                    w: cw,
                    h: ch,
                }
            } else {
                let ch = 500u32.min(self.height.saturating_sub(96));
                Rect {
                    x: self.width.saturating_sub(cw) / 2,
                    y: self.height.saturating_sub(ch) / 2,
                    w: cw,
                    h: ch,
                }
            }
        }
    }

    pub fn oobe_body_rect(&self) -> Rect {
        let c = self.oobe_card_rect();
        Rect {
            x: c.x + 24,
            y: c.y + 68,
            w: c.w.saturating_sub(48),
            h: c.h.saturating_sub(88),
        }
    }

    pub(crate) fn draw_oobe_fullscreen<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let c = self.oobe_card_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: c.x,
            y: c.y,
            w: c.w,
            h: c.h,
            radius: 26,
            color0: 0x000000B8,
            color1: 24,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: c.x,
            y: c.y,
            w: c.w,
            h: c.h,
            radius: 26,
            color0: 0x0B1426E0,
            color1: 0xFFFFFF18,
        });

        // Header brand bar
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: c.x + 24,
            y: c.y + 18,
            w: 24,
            h: 24,
            radius: ICON_DINO,
            color0: 0x38BDF8FF,
            color1: 0x34D399FF,
        });
        f.push_text(c.x + 56, c.y + 20, 0xF8FAFCFF, 16, true, "DinoForge OS Setup");
        let kb_pill = self.oobe_kb_pill_rect();
        if !self.is_native_phone() {
            f.push_text(
                kb_pill.x.saturating_sub(154),
                c.y + 23,
                0x7DD3FCFF,
                12,
                true,
                "Unified Desktop · Mobile",
            );
        }
        draw_card(
            f,
            kb_pill,
            14,
            if self.osk_visible { 0x38BDF848 } else { 0x14223AD0 },
            0,
        );
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: kb_pill.x + 7,
            y: kb_pill.y + 5,
            w: 20,
            h: 20,
            radius: ICON_KEYBOARD,
            color0: if self.osk_visible { 0xFFFFFFFF } else { 0x94A3B8FF },
            color1: 0x38BDF8FF,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: c.x + 1,
            y: c.y + 54,
            w: c.w.saturating_sub(2),
            h: 1,
            radius: 0,
            color0: 0xFFFFFF1C,
            color1: 0,
        });

        let body = self.oobe_body_rect();
        self.draw_setup_body(f, body);
    }

    pub fn oobe_kb_pill_rect(&self) -> Rect {
        let c = self.oobe_card_rect();
        Rect {
            x: c.x + c.w.saturating_sub(50),
            y: c.y + 13,
            w: 34,
            h: 30,
        }
    }

    pub(crate) fn handle_oobe_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        if contains(self.oobe_kb_pill_rect(), x, y) {
            let next = !self.osk_visible;
            self.set_osk_visible(next, next);
            return ShellAction::Redraw;
        }
        let body = self.oobe_body_rect();
        if !contains(self.oobe_card_rect(), x, y) {
            if self.osk_visible {
                self.set_osk_visible(false, false);
                return ShellAction::Redraw;
            }
            return ShellAction::None;
        }
        self.dirty_layers = DIRTY_ALL;
        self.full_damage = true;
        self.handle_setup_click(body, x, y)
    }
}
