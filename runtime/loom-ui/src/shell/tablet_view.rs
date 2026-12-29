//! Adaptive Tablet & Touch-Laptop Mode (`ShellMode::Tablet`):
//! Floating Liquid Glass Navigation Rail (`48x48` touch targets) + Canonical Dual-Pane Split View.

use crate::elements::primitives::{
    contains, draw_app_squircle, draw_installed_app_squircle, draw_pill,
};
use crate::layout::Rect;
use crate::shell::{
    DIRTY_TOPBAR, DinoShell, LAYER_WIN_BASE, ModernFrame, ShellAction, ShellApp, layer_dirty_bit,
};
use runtime_abi::syscall::{
    GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW,
    ICON_KEYBOARD, LoomGfxCmd,
};

pub(crate) const TABLET_RAIL_APPS: [ShellApp; 8] = [
    ShellApp::Browser,
    ShellApp::Nearby,
    ShellApp::Terminal,
    ShellApp::Monitor,
    ShellApp::Messages,
    ShellApp::Camera,
    ShellApp::Store,
    ShellApp::Settings,
];

impl DinoShell {
    pub fn tablet_rail_rect(&self) -> Rect {
        Rect {
            x: 14,
            y: 48,
            w: 68,
            h: self.height.saturating_sub(62),
        }
    }

    pub fn tablet_rail_item_rect(&self, idx: usize) -> Rect {
        let rail = self.tablet_rail_rect();
        Rect {
            x: rail.x + 10,
            y: rail.y + 14 + (idx as u32) * 62,
            w: 48,
            h: 48,
        }
    }

    /// Rect of a dynamically discovered installed app squircle in the Tablet Navigation Rail,
    /// returning `None` if the screen is too short to fit it cleanly above the OSK button.
    pub fn tablet_installed_item_rect(&self, idx: usize) -> Option<Rect> {
        let rail = self.tablet_rail_rect();
        let osk = self.tablet_osk_btn_rect();
        let base_y = rail.y + 14 + (TABLET_RAIL_APPS.len() as u32) * 62 + 12;
        let y = base_y + (idx as u32) * 56;
        if y + 48 + 10 <= osk.y {
            Some(Rect {
                x: rail.x + 10,
                y,
                w: 48,
                h: 48,
            })
        } else {
            None
        }
    }

    pub fn tablet_osk_btn_rect(&self) -> Rect {
        let rail = self.tablet_rail_rect();
        Rect {
            x: rail.x + 10,
            y: rail.y + rail.h.saturating_sub(62),
            w: 48,
            h: 48,
        }
    }

    pub fn tablet_panes(&self) -> (Rect, Rect) {
        let rail = self.tablet_rail_rect();
        let left_x = rail.x + rail.w + 14;
        let avail_w = self.width.saturating_sub(left_x + 14);
        let avail_h = if self.osk_visible {
            self.osk_rect().y.saturating_sub(58).max(260)
        } else {
            self.height.saturating_sub(62)
        };
        let gap = 16u32;
        let primary_w = ((avail_w.saturating_sub(gap)) * 54) / 100;
        let secondary_w = avail_w.saturating_sub(primary_w + gap);
        let p0 = Rect {
            x: left_x,
            y: 48,
            w: primary_w,
            h: avail_h,
        };
        let p1 = Rect {
            x: left_x + primary_w + gap,
            y: 48,
            w: secondary_w,
            h: avail_h,
        };
        (p0, p1)
    }

    pub(crate) fn draw_tablet_mode<'a>(&'a self, f: &mut ModernFrame<'a>) {
        // 1. Floating Liquid Glass Adaptive Navigation Rail (M3 Expressive + iPadOS 26)
        let rail = self.tablet_rail_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: rail.x,
            y: rail.y,
            w: rail.w,
            h: rail.h,
            radius: 24,
            color0: 0x00000084,
            color1: 18,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: rail.x,
            y: rail.y,
            w: rail.w,
            h: rail.h,
            radius: 24,
            color0: 0x0D162ADC,
            color1: 0xFFFFFF1E,
        });

        for (i, &app) in TABLET_RAIL_APPS.iter().enumerate() {
            let r = self.tablet_rail_item_rect(i);
            let is_primary = app == self.tablet_primary;
            let is_secondary = app == self.tablet_secondary;
            if is_primary || is_secondary {
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ROUNDED_RECT,
                    x: rail.x + 2,
                    y: r.y + 10,
                    w: 4,
                    h: 28,
                    radius: 2,
                    color0: if is_primary { 0x38BDF8FF } else { 0x34D399FF },
                    color1: 0,
                });
            }
            draw_app_squircle(f, r, app);
        }

        // Dynamically discovered installed apps inside the Tablet Navigation Rail
        if self.installed_app_count > 0 && self.tablet_installed_item_rect(0).is_some() {
            let div_y = rail.y + 14 + (TABLET_RAIL_APPS.len() as u32) * 62 + 2;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_RECT,
                x: rail.x + 14,
                y: div_y,
                w: rail.w.saturating_sub(28),
                h: 1,
                radius: 0,
                color0: 0xFFFFFF26,
                color1: 0,
            });
            for i in 0..self.installed_app_count {
                let Some(r) = self.tablet_installed_item_rect(i) else {
                    break;
                };
                let slot = &self.installed_apps[i];
                draw_installed_app_squircle(f, r, slot.icon_id, slot.accent_rgba);
            }
        }

        // Bottom Swype OSK toggle inside rail
        let kr = self.tablet_osk_btn_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: kr.x,
            y: kr.y,
            w: kr.w,
            h: kr.h,
            radius: 14,
            color0: if self.osk_visible { 0x0284C7FF } else { 0x1E293BE8 },
            color1: 0x0F172AE8,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: kr.x + 10,
            y: kr.y + 10,
            w: 28,
            h: 28,
            radius: ICON_KEYBOARD,
            color0: 0xFFFFFFFF,
            color1: 0x38BDF8FF,
        });

        // 2. Canonical Split-View Dual-Pane Workspace (Primary + Supporting Pane)
        let (p0, p1) = self.tablet_panes();
        self.draw_tablet_pane(f, p0, self.tablet_primary, !self.tablet_focus_right, "Primary");
        self.draw_tablet_pane(f, p1, self.tablet_secondary, self.tablet_focus_right, "Split Pane");

        // Central Tactile Split-Handle Pill
        let handle_x = p0.x + p0.w + 5;
        let handle_y = p0.y + p0.h / 2 - 28;
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: handle_x,
            y: handle_y,
            w: 6,
            h: 56,
            radius: 3,
            color0: 0xE0F2FE66,
            color1: 0,
        });
    }

    fn draw_tablet_pane<'a>(
        &'a self,
        f: &mut ModernFrame<'a>,
        pane: Rect,
        app: ShellApp,
        focused: bool,
        role_badge: &'static str,
    ) {
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: pane.x,
            y: pane.y,
            w: pane.w,
            h: pane.h,
            radius: 22,
            color0: if focused { 0x0000009C } else { 0x00000060 },
            color1: 18,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: pane.x,
            y: pane.y,
            w: pane.w,
            h: pane.h,
            radius: 22,
            color0: if focused { 0x0C1528DE } else { 0x091120CE },
            color1: if focused { 0xFFFFFF22 } else { 0xFFFFFF10 },
        });

        // Touch-ergonomic 44px pane header
        let (_, _, ic0, ic1) = app.squircle_theme();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: pane.x + 16,
            y: pane.y + 13,
            w: 18,
            h: 18,
            radius: app.icon_id(),
            color0: ic0,
            color1: ic1,
        });
        f.push_text(pane.x + 42, pane.y + 14, 0xF8FAFCFF, 16, true, app.title());
        let badge_r = Rect {
            x: pane.x + pane.w.saturating_sub(96),
            y: pane.y + 11,
            w: 82,
            h: 22,
        };
        draw_pill(
            f,
            badge_r,
            11,
            if focused { 0x38BDF838 } else { 0xFFFFFF14 },
            if focused { 0x7DD3FCFF } else { 0x94A3B8FF },
            12,
            focused,
            role_badge,
        );
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: pane.x + 1,
            y: pane.y + 44,
            w: pane.w.saturating_sub(2),
            h: 1,
            radius: 0,
            color0: 0xFFFFFF18,
            color1: 0,
        });

        let body = Rect {
            x: pane.x + 16,
            y: pane.y + 56,
            w: pane.w.saturating_sub(32),
            h: pane.h.saturating_sub(72),
        };
        self.draw_app_body(f, app, body);
    }

    pub(crate) fn handle_tablet_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        let rail = self.tablet_rail_rect();
        if contains(rail, x, y) {
            for (i, &app) in TABLET_RAIL_APPS.iter().enumerate() {
                if contains(self.tablet_rail_item_rect(i), x, y) {
                    if self.tablet_focus_right {
                        self.tablet_secondary = app;
                    } else {
                        self.tablet_primary = app;
                    }
                    self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE);
                    return ShellAction::Redraw;
                }
            }
            for i in 0..self.installed_app_count {
                if let Some(r) = self.tablet_installed_item_rect(i)
                    && contains(r, x, y)
                {
                    return ShellAction::LaunchApp(self.installed_apps[i].exec_path_str());
                }
            }
            if contains(self.tablet_osk_btn_rect(), x, y) {
                let next = !self.osk_visible;
                self.set_osk_visible(next, next);
                return ShellAction::Redraw;
            }
            return ShellAction::Redraw;
        }

        let (p0, p1) = self.tablet_panes();
        if contains(p0, x, y) {
            self.tablet_focus_right = false;
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE);
            let body = Rect {
                x: p0.x + 16,
                y: p0.y + 56,
                w: p0.w.saturating_sub(32),
                h: p0.h.saturating_sub(72),
            };
            return self.handle_app_click(self.tablet_primary, body, x, y);
        }
        if contains(p1, x, y) {
            self.tablet_focus_right = true;
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE);
            let body = Rect {
                x: p1.x + 16,
                y: p1.y + 56,
                w: p1.w.saturating_sub(32),
                h: p1.h.saturating_sub(72),
            };
            return self.handle_app_click(self.tablet_secondary, body, x, y);
        }
        ShellAction::Redraw
    }
}
