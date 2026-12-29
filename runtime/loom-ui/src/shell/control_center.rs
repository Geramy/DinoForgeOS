//! Interactive Liquid Glass Control Center overlay (`MenuOpen::ControlCenter`).

use crate::elements::primitives::{
    contains, draw_card, draw_pill, draw_progress_bar, draw_toggle_switch,
};
use crate::layout::Rect;
use crate::shell::{
    DIRTY_ALL, DIRTY_MENU, DIRTY_TOPBAR, DinoShell, MenuOpen, ModernFrame, PowerProfile,
    ShellAction,
};
use runtime_abi::syscall::{
    GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, ICON_NEARBY, ICON_NFC,
    ICON_SIGNAL, ICON_WIFI, LoomGfxCmd,
};

impl DinoShell {
    pub(crate) fn draw_control_center<'a>(&'a self, f: &mut ModernFrame<'a>) {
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

        let gy = cc.y + 318;
        f.push_text(cc.x + 16, gy + 4, 0xE2E8F0FF, 12, true, "Liquid Glass Refraction");
        draw_toggle_switch(f, cc.x + cc.w.saturating_sub(60), gy, self.glass_blur);
    }

    pub(crate) fn handle_control_center_click(&mut self, x: u32, y: u32) -> ShellAction<'_> {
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
