//! Floating frosted-glass Desktop Dock (`draw_desktop_dock` + hover tooltips + active/minimized dots).

use crate::elements::primitives::{
    contains, draw_app_squircle, draw_installed_app_squircle, draw_pill,
};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellApp};
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT,
    GFX_OP_SHADOW, ICON_KEYBOARD, LoomGfxCmd,
};
use runtime_loom_gfx::measure_text;

impl DinoShell {
    /// Index of the Swype Keyboard toggle button in the Desktop Dock.
    #[inline]
    pub fn dock_osk_idx(&self) -> usize {
        let (_, pinned_n) = self.dock_pinned_slots();
        ShellApp::DOCK_APPS.len() + pinned_n
    }

    pub fn dock_rect(&self) -> Rect {
        // 9 built-in squircles + [divider + pinned installed apps] + divider + 1 keyboard squircle
        let (_, pinned_n) = self.dock_pinned_slots();
        let total = (ShellApp::DOCK_APPS.len() + pinned_n + 1) as u32;
        let extra_div = if pinned_n > 0 { 24 } else { 12 };
        let w = total * 46 + (total - 1) * 10 + 26 + extra_div;
        let h = 64;
        Rect {
            x: self.width.saturating_sub(w) / 2,
            y: self.height.saturating_sub(h + 12),
            w,
            h,
        }
    }

    pub fn dock_item_rect(&self, idx: usize) -> Rect {
        let d = self.dock_rect();
        let (_, pinned_n) = self.dock_pinned_slots();
        let builtin_n = ShellApp::DOCK_APPS.len();
        let extra = if pinned_n == 0 {
            if idx >= builtin_n { 12 } else { 0 }
        } else if idx >= builtin_n + pinned_n {
            24
        } else if idx >= builtin_n {
            12
        } else {
            0
        };
        Rect {
            x: d.x + 13 + (idx as u32) * 56 + extra,
            y: d.y + 9,
            w: 46,
            h: 46,
        }
    }

    pub(crate) fn draw_desktop_dock<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let dock = self.dock_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: dock.x,
            y: dock.y,
            w: dock.w,
            h: dock.h,
            radius: 22,
            color0: 0x00000090,
            color1: 18,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: dock.x,
            y: dock.y,
            w: dock.w,
            h: dock.h,
            radius: 22,
            color0: 0x0C1528D4,
            color1: 0xFFFFFF1E,
        });

        let mut hovered_tip: Option<(Rect, &'a str)> = None;
        for (i, &app) in ShellApp::DOCK_APPS.iter().enumerate() {
            let r = self.dock_item_rect(i);
            let hovered = contains(r, self.cursor_x, self.cursor_y);
            let draw_r = if hovered {
                hovered_tip = Some((r, app.title()));
                Rect {
                    x: r.x.saturating_sub(2),
                    y: r.y.saturating_sub(6),
                    w: r.w + 4,
                    h: r.h + 4,
                }
            } else {
                r
            };
            draw_app_squircle(f, draw_r, app);

            // Indicator dot: electric cyan if open & visible, warm amber if minimized to dock!
            let mut open_state = 0u8;
            for wi in 0..self.win_count {
                if self.windows[wi].open && self.windows[wi].app == app {
                    open_state = if self.windows[wi].minimized { 2 } else { 1 };
                }
            }
            if open_state > 0 {
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_CIRCLE,
                    x: r.x + r.w / 2 - 2,
                    y: dock.y + dock.h - 7,
                    w: 5,
                    h: 5,
                    radius: 0,
                    color0: if open_state == 2 { 0xFBBF24FF } else { 0x38BDF8FF },
                    color1: 0,
                });
            }
        }

        let builtin_n = ShellApp::DOCK_APPS.len();
        let (pinned_slots, pinned_n) = self.dock_pinned_slots();

        // Dynamically discovered pinned apps (separated by a subtle glass divider)
        if pinned_n > 0 {
            let div_app_x = dock.x + 13 + (builtin_n as u32) * 56 + 1;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_RECT,
                x: div_app_x,
                y: dock.y + 14,
                w: 1,
                h: dock.h.saturating_sub(28),
                radius: 0,
                color0: 0xFFFFFF26,
                color1: 0,
            });
            for p in 0..pinned_n {
                let slot = &self.installed_apps[pinned_slots[p]];
                let r = self.dock_item_rect(builtin_n + p);
                let hovered = contains(r, self.cursor_x, self.cursor_y);
                let draw_r = if hovered {
                    hovered_tip = Some((r, slot.title_str()));
                    Rect {
                        x: r.x.saturating_sub(2),
                        y: r.y.saturating_sub(6),
                        w: r.w + 4,
                        h: r.h + 4,
                    }
                } else {
                    r
                };
                draw_installed_app_squircle(f, draw_r, slot.icon_id, slot.accent_rgba);
            }
        }

        // Subtle glass divider before Keyboard toggle
        let osk_idx = builtin_n + pinned_n;
        let kr = self.dock_item_rect(osk_idx);
        let div_x = kr.x.saturating_sub(11);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: div_x,
            y: dock.y + 14,
            w: 1,
            h: dock.h.saturating_sub(28),
            radius: 0,
            color0: 0xFFFFFF26,
            color1: 0,
        });

        // Swype Keyboard toggle squircle
        let khov = contains(kr, self.cursor_x, self.cursor_y);
        if khov {
            hovered_tip = Some((kr, "Swype Keyboard"));
        }
        let ky = if khov { kr.y.saturating_sub(5) } else { kr.y };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: kr.x,
            y: ky,
            w: kr.w,
            h: kr.h,
            radius: 12,
            color0: if self.osk_visible { 0x0284C7FF } else { 0x334155FF },
            color1: 0x1E293BFF,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: kr.x + 9,
            y: ky + 9,
            w: 28,
            h: 28,
            radius: ICON_KEYBOARD,
            color0: 0xFFFFFFFF,
            color1: 0x38BDF8FF,
        });

        if let Some((ir, label)) = hovered_tip {
            let tw = measure_text(label, 12, true) + 20;
            let tip = Rect {
                x: (ir.x + ir.w / 2).saturating_sub(tw / 2),
                y: dock.y.saturating_sub(32),
                w: tw,
                h: 24,
            };
            draw_pill(f, tip, 9, 0x0B1222F0, 0xF8FAFCFF, 12, true, label);
        }
    }
}
