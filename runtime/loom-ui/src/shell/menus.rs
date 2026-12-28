//! Interactive Liquid Glass Dropdown Menus (`DinoMenu` & `ControlCenter`).

use crate::elements::primitives::{contains, draw_card, draw_pill, draw_progress_bar, draw_toggle_switch};
use crate::layout::Rect;
use crate::shell::{
    DIRTY_ALL, DIRTY_MENU, DIRTY_TOPBAR, DinoShell, ModernFrame, PowerProfile, ShellAction,
    ShellApp,
};
use runtime_abi::syscall::{
    GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, ICON_DINO,
    ICON_KEYBOARD, ICON_LOCK, ICON_NEARBY, ICON_NFC, ICON_SETTINGS, ICON_SETUP, ICON_SIGNAL,
    ICON_WIFI, LoomGfxCmd,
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
            h: 258,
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

        let items: [(&str, u32, u32); 6] = [
            ("Initial Setup Walkthrough", ICON_SETUP, 0xEC4899FF),
            ("Open All Apps (10)", ICON_DINO, 0x38BDF8FF),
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

    fn draw_control_center<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let cc = self.control_center_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: cc.x,
            y: cc.y,
            w: cc.w,
            h: cc.h,
            radius: 22,
            color0: 0x000000B0,
            color1: 20,
        });
        f.push_cmd(LoomGfxCmd {
            op: if self.glass_blur {
                GFX_OP_GLASS_PANEL
            } else {
                GFX_OP_ROUNDED_RECT
            },
            x: cc.x,
            y: cc.y,
            w: cc.w,
            h: cc.h,
            radius: 22,
            color0: 0x0C1528DA,
            color1: 0xFFFFFF22,
        });

        f.push_text(cc.x + 16, cc.y + 14, 0xF8FAFCFF, 14, true, "Control Center");
        f.push_text(
            cc.x + cc.w.saturating_sub(116),
            cc.y + 15,
            0x38BDF8FF,
            12,
            true,
            self.device_name_str(),
        );

        // 2x2 Expressive Connectivity Tiles (touch-friendly 56px tall targets!)
        let tiles: [(&str, &str, bool, u32, u32); 4] = [
            ("Wi-Fi 7", "Casa Murga", self.wifi_on, ICON_WIFI, 0x38BDF8FF),
            ("5G NR", "Telcel MX", self.cellular_5g, ICON_SIGNAL, 0x34D399FF),
            ("NFC Pay", "Armed 4829", self.nfc_tap_armed, ICON_NFC, 0x2DD4BFFF),
            ("Nearby", "4 Peers", self.nearby_enabled, ICON_NEARBY, 0xA78BFAFF),
        ];
        let tw = (cc.w.saturating_sub(42)) / 2;
        for (i, &(title, sub, on, icon, accent)) in tiles.iter().enumerate() {
            let col = (i % 2) as u32;
            let row = (i / 2) as u32;
            let tr = Rect {
                x: cc.x + 16 + col * (tw + 10),
                y: cc.y + 42 + row * 64,
                w: tw,
                h: 56,
            };
            let bg = if on {
                (accent & 0xFFFF_FF00) | 0x3A
            } else {
                0x132036D0
            };
            draw_card(f, tr, 15, bg, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: tr.x + 12,
                y: tr.y + 16,
                w: 22,
                h: 22,
                radius: icon,
                color0: if on { accent } else { 0x64748BFF },
                color1: 0xFFFFFFFF,
            });
            f.push_text(tr.x + 42, tr.y + 11, 0xF8FAFCFF, 14, true, title);
            f.push_text(
                tr.x + 42,
                tr.y + 30,
                if on { 0xCBD5E1FF } else { 0x64748BFF },
                12,
                false,
                if on { sub } else { "Off" },
            );
        }

        // Power Mode 4-way pill bar
        let py = cc.y + 178;
        f.push_text(cc.x + 16, py, 0x94A3B8FF, 12, true, "Power Profile");
        let pw = (cc.w.saturating_sub(50)) / 4;
        for (i, &p) in PowerProfile::ALL.iter().enumerate() {
            let active = self.power == p;
            let pr = Rect {
                x: cc.x + 16 + (i as u32) * (pw + 6),
                y: py + 20,
                w: pw,
                h: 30,
            };
            draw_pill(
                f,
                pr,
                11,
                if active {
                    (p.accent() & 0xFFFF_FF00) | 0x50
                } else {
                    0x142036D4
                },
                if active { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                active,
                p.label(),
            );
        }

        // Display Brightness & Audio Volume Sliders
        let sy = cc.y + 240;
        f.push_text(cc.x + 16, sy, 0xCBD5E1FF, 12, false, "Display Brightness");
        draw_progress_bar(
            f,
            cc.x + 16,
            sy + 18,
            cc.w.saturating_sub(32),
            12,
            self.brightness_pct as u32,
            0x38BDF8FF,
            0xE0F2FEFF,
        );

        let vy = cc.y + 278;
        f.push_text(cc.x + 16, vy, 0xCBD5E1FF, 12, false, "Spatial Audio Volume");
        draw_progress_bar(
            f,
            cc.x + 16,
            vy + 18,
            cc.w.saturating_sub(32),
            12,
            self.volume_pct as u32,
            0xA78BFAFF,
            0x38BDF8FF,
        );

        // Liquid Glass Accessibility Toggle
        let gy = cc.y + 318;
        f.push_text(cc.x + 16, gy + 4, 0xE2E8F0FF, 12, true, "Liquid Glass Refraction");
        draw_toggle_switch(f, cc.x + cc.w.saturating_sub(60), gy, self.glass_blur);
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
                for i in 0..6u32 {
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
                                self.open_or_focus_app(ShellApp::Nearby);
                            }
                            3 => {
                                let next = !self.osk_visible;
                                self.set_osk_visible(next, next);
                            }
                            4 => {
                                self.oobe_fullscreen = false;
                                self.open_or_focus_app(ShellApp::Settings);
                            }
                            5 => {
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
            MenuOpen::ControlCenter => {
                let cc = self.control_center_rect();
                if !contains(cc, x, y) {
                    self.open_menu = MenuOpen::None;
                    self.dirty_layers |= DIRTY_MENU | DIRTY_TOPBAR;
                    return ShellAction::Redraw;
                }
                let tw = (cc.w.saturating_sub(42)) / 2;
                for i in 0..4usize {
                    let col = (i % 2) as u32;
                    let row = (i / 2) as u32;
                    let tr = Rect {
                        x: cc.x + 16 + col * (tw + 10),
                        y: cc.y + 42 + row * 64,
                        w: tw,
                        h: 56,
                    };
                    if contains(tr, x, y) {
                        match i {
                            0 => self.wifi_on = !self.wifi_on,
                            1 => self.cellular_5g = !self.cellular_5g,
                            2 => {
                                self.nfc_tap_armed = !self.nfc_tap_armed;
                                self.nfc_enabled = self.nfc_tap_armed;
                            }
                            3 => self.nearby_enabled = !self.nearby_enabled,
                            _ => {}
                        }
                        self.dirty_layers |= DIRTY_MENU | DIRTY_TOPBAR;
                        return ShellAction::Redraw;
                    }
                }
                let py = cc.y + 178;
                let pw = (cc.w.saturating_sub(50)) / 4;
                for (i, &p) in PowerProfile::ALL.iter().enumerate() {
                    let pr = Rect {
                        x: cc.x + 16 + (i as u32) * (pw + 6),
                        y: py + 20,
                        w: pw,
                        h: 30,
                    };
                    if contains(pr, x, y) {
                        self.power = p;
                        self.dirty_layers |= DIRTY_MENU | DIRTY_TOPBAR;
                        return ShellAction::PowerModeChanged(p);
                    }
                }
                let slider_w = cc.w.saturating_sub(32).max(1);
                let bright_r = Rect {
                    x: cc.x + 16,
                    y: cc.y + 252,
                    w: slider_w,
                    h: 22,
                };
                if contains(bright_r, x, y) {
                    self.brightness_pct = (((x - bright_r.x) * 100) / slider_w).clamp(15, 100) as u8;
                    self.dirty_layers |= DIRTY_MENU;
                    return ShellAction::Redraw;
                }
                let vol_r = Rect {
                    x: cc.x + 16,
                    y: cc.y + 290,
                    w: slider_w,
                    h: 22,
                };
                if contains(vol_r, x, y) {
                    self.volume_pct = (((x - vol_r.x) * 100) / slider_w).clamp(0, 100) as u8;
                    self.dirty_layers |= DIRTY_MENU;
                    return ShellAction::Redraw;
                }
                let glass_r = Rect {
                    x: cc.x + 16,
                    y: cc.y + 314,
                    w: slider_w,
                    h: 32,
                };
                if contains(glass_r, x, y) {
                    self.glass_blur = !self.glass_blur;
                    self.dirty_layers = DIRTY_ALL;
                    self.full_damage = true;
                    return ShellAction::Redraw;
                }
                ShellAction::Redraw
            }
        }
    }
}
