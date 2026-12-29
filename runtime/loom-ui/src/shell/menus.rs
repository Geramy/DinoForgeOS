//! Interactive Liquid Glass Dropdown Menus (`DinoMenu` & `ControlCenter`).

use crate::elements::primitives::{contains, draw_card};
use crate::layout::Rect;
use crate::shell::{DIRTY_ALL, DIRTY_MENU, DIRTY_TOPBAR, DinoShell, ModernFrame, ShellAction, ShellApp};
use runtime_abi::syscall::{
    GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, ICON_DINO,
    ICON_KEYBOARD, ICON_LOCK, ICON_NEARBY, ICON_SETTINGS, ICON_SETUP, LoomGfxCmd,
};

/// Active top-level floating Liquid Glass menu overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuOpen {
    None,
    DinoMenu,
    ControlCenter,
}

impl DinoShell {
    pub fn dino_menu_rect(&self) -> Rect {
        Rect {
            x: 12,
            y: 42,
            w: 244,
            h: 296,
        }
    }

    pub fn control_center_rect(&self) -> Rect {
        let w = 316u32.min(self.width.saturating_sub(24));
        Rect {
            x: self.width.saturating_sub(w + 12),
            y: 42,
            w,
            h: 356,
        }
    }

    pub fn active_menu_rect(&self) -> Option<Rect> {
        if self.pending_consent.is_some() {
            return Some(self.consent_modal_rect());
        }
        match self.open_menu {
            MenuOpen::None => None,
            MenuOpen::DinoMenu => Some(self.dino_menu_rect()),
            MenuOpen::ControlCenter => Some(self.control_center_rect()),
        }
    }

    pub(crate) fn draw_active_menu<'a>(&'a self, f: &mut ModernFrame<'a>) {
        if self.pending_consent.is_some() {
            self.draw_consent_modal(f);
            return;
        }
        match self.open_menu {
            MenuOpen::None => {}
            MenuOpen::DinoMenu => self.draw_dino_menu(f),
            MenuOpen::ControlCenter => self.draw_control_center(f),
        }
    }

    fn draw_dino_menu<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let m = self.dino_menu_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: m.x,
            y: m.y,
            w: m.w,
            h: m.h,
            radius: 20,
            color0: 0x000000AC,
            color1: 20,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: m.x,
            y: m.y,
            w: m.w,
            h: m.h,
            radius: 20,
            color0: 0x0D162ADC,
            color1: 0xFFFFFF22,
        });

        // Header badge
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: m.x + 14,
            y: m.y + 12,
            w: 18,
            h: 18,
            radius: ICON_DINO,
            color0: 0x38BDF8FF,
            color1: 0x34D399FF,
        });
        f.push_text(m.x + 38, m.y + 14, 0xF8FAFCFF, 14, true, "DinoForge OS 2.2");
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: m.x + 12,
            y: m.y + 40,
            w: m.w.saturating_sub(24),
            h: 1,
            radius: 0,
            color0: 0xFFFFFF1C,
            color1: 0,
        });

        let items: [(&str, u32, u32); 7] = [
            ("Initial Setup Walkthrough", ICON_SETUP, 0xEC4899FF),
            ("Open All Apps (10)", ICON_DINO, 0x38BDF8FF),
            ("App Store (dino pkg)", ICON_DINO, 0x0EA5E9FF),
            ("Nearby & Tap Pay", ICON_NEARBY, 0x2DD4BFFF),
            ("Swype Keyboard", ICON_KEYBOARD, 0xA78BFAFF),
            ("System Settings", ICON_SETTINGS, 0x94A3B8FF),
            ("Lock Screen & Vault", ICON_LOCK, 0xFB7185FF),
        ];

        for (i, &(label, icon, accent)) in items.iter().enumerate() {
            let row = Rect {
                x: m.x + 10,
                y: m.y + 48 + (i as u32) * 34,
                w: m.w.saturating_sub(20),
                h: 30,
            };
            let hovered = contains(row, self.cursor_x, self.cursor_y);
            if hovered {
                draw_card(f, row, 10, 0x38BDF844, 0);
            }
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: row.x + 8,
                y: row.y + 6,
                w: 17,
                h: 17,
                radius: icon,
                color0: accent,
                color1: 0xFFFFFFFF,
            });
            f.push_text(
                row.x + 32,
                row.y + 8,
                if hovered { 0xFFFFFFFF } else { 0xE2E8F0FF },
                12,
                hovered,
                label,
            );
        }
    }

    pub(crate) fn handle_menu_click(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        match self.open_menu {
            MenuOpen::None => ShellAction::None,
            MenuOpen::DinoMenu => {
                let m = self.dino_menu_rect();
                if !contains(m, x, y) {
                    self.open_menu = MenuOpen::None;
                    self.dirty_layers |= DIRTY_MENU | DIRTY_TOPBAR;
                    return ShellAction::Redraw;
                }
                for i in 0..7u32 {
                    let row = Rect {
                        x: m.x + 10,
                        y: m.y + 48 + i * 34,
                        w: m.w.saturating_sub(20),
                        h: 30,
                    };
                    if contains(row, x, y) {
                        self.open_menu = MenuOpen::None;
                        self.dirty_layers = DIRTY_ALL;
                        self.full_damage = true;
                        match i {
                            0 => {
                                self.oobe_fullscreen = true;
                                self.setup_step = 0;
                            }
                            1 => {
                                self.oobe_fullscreen = false;
                                self.open_all_windows_cascaded();
                            }
                            2 => {
                                self.oobe_fullscreen = false;
                                self.open_or_focus_app(ShellApp::Store);
                            }
                            3 => {
                                self.oobe_fullscreen = false;
                                self.open_or_focus_app(ShellApp::Nearby);
                            }
                            4 => {
                                let next = !self.osk_visible;
                                self.set_osk_visible(next, next);
                            }
                            5 => {
                                self.oobe_fullscreen = false;
                                self.open_or_focus_app(ShellApp::Settings);
                            }
                            6 => {
                                self.lock_now();
                                return ShellAction::LockVault;
                            }
                            _ => {}
                        }
                        return ShellAction::Redraw;
                    }
                }
                ShellAction::Redraw
            }
            MenuOpen::ControlCenter => self.handle_control_center_click(x, y),
        }
    }
}
