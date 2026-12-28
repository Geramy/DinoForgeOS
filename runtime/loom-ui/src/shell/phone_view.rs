//! Smartphone view supporting BOTH:
//! - Native Portrait Mobile Hardware (`height > width`, e.g., Motorola Edge 70 Fusion `412x915` edge-to-edge)
//! - Desktop Phone Simulator (`width >= height`, framed titanium chassis over Aurora wallpaper)
//!
//! Includes Dynamic Island Live Activity, Expressive Hero Clock, Dual Liquid Glass Widgets,
//! 4x2 App Squircle Grid, Floating Liquid Glass Mobile Dock, and Home Gesture Bar.

use crate::elements::primitives::{
    draw_app_squircle, draw_card, draw_installed_app_squircle, draw_pill, draw_progress_bar,
};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellApp};
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_GLASS_PANEL, GFX_OP_ICON, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, ICON_BACK,
    ICON_BATTERY, ICON_KEYBOARD, ICON_NFC, ICON_SIGNAL, ICON_WIFI, LoomGfxCmd,
};

pub(crate) const PHONE_GRID_APPS: [ShellApp; 8] = [
    ShellApp::Browser,
    ShellApp::Messages,
    ShellApp::Camera,
    ShellApp::Nearby,
    ShellApp::Terminal,
    ShellApp::Files,
    ShellApp::Security,
    ShellApp::Settings,
];

pub(crate) const PHONE_DOCK_FAVS: [ShellApp; 4] = [
    ShellApp::Dialer,
    ShellApp::Browser,
    ShellApp::Camera,
    ShellApp::Nearby,
];

impl DinoShell {
    /// Returns `true` when running on a native portrait mobile screen (e.g. `412x915` Edge 70 Fusion).
    #[inline]
    pub const fn is_native_phone(&self) -> bool {
        self.height > self.width
    }

    pub fn phone_chassis_rect(&self) -> Rect {
        if self.is_native_phone() {
            return Rect {
                x: 0,
                y: 0,
                w: self.width,
                h: self.height,
            };
        }
        let ph = self.height.saturating_sub(62).min(726);
        let pw = (ph * 52 / 100).clamp(352, 396);
        Rect {
            x: self.width.saturating_sub(pw) / 2,
            y: 44 + self.height.saturating_sub(62 + ph) / 2,
            w: pw,
            h: ph,
        }
    }

    pub fn phone_screen_rect(&self) -> Rect {
        if self.is_native_phone() {
            return Rect {
                x: 0,
                y: 0,
                w: self.width,
                h: self.height,
            };
        }
        let c = self.phone_chassis_rect();
        Rect {
            x: c.x + 10,
            y: c.y + 10,
            w: c.w.saturating_sub(20),
            h: c.h.saturating_sub(20),
        }
    }

    pub(crate) fn draw_phone_mode<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let native = self.is_native_phone();
        let ch = self.phone_chassis_rect();
        let scr = self.phone_screen_rect();

        if !native {
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_SHADOW,
                x: ch.x,
                y: ch.y,
                w: ch.w,
                h: ch.h,
                radius: 42,
                color0: 0x000000B8,
                color1: 24,
            });
            // Brushed titanium bezel + internal Aurora-tinted glass canvas
            draw_card(f, ch, 42, 0x3B4963FF, 0x111A2DFF);
            draw_card(f, scr, 34, 0x070E1FF0, 0x0F2242F0);
        }

        // Top Mobile Status Bar & Dynamic Island Live Activity
        let sb_y = scr.y + if native { 14 } else { 10 };
        f.push_text(scr.x + 22, sb_y + 2, 0xF8FAFCFF, 12, true, "21:58");

        let island_w = if self.nfc_tap_armed { 112 } else { 88 };
        let island = Rect {
            x: scr.x + (scr.w.saturating_sub(island_w)) / 2,
            y: sb_y.saturating_sub(2),
            w: island_w,
            h: 24,
        };
        draw_card(f, island, 12, 0x02050CFF, 0);
        // Camera lens + live NFC glow indicator inside Dynamic Island
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: island.x + 10,
            y: island.y + 7,
            w: 10,
            h: 10,
            radius: 0,
            color0: 0x1E3A8AFF,
            color1: 0,
        });
        if self.nfc_tap_armed {
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: island.x + island.w.saturating_sub(24),
                y: island.y + 4,
                w: 16,
                h: 16,
                radius: ICON_NFC,
                color0: 0x34D399FF,
                color1: 0x38BDF8FF,
            });
            f.push_text(island.x + 28, island.y + 5, 0xA7F3D0FF, 12, true, "Pay");
        }

        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: scr.x + scr.w - 78,
            y: sb_y,
            w: 16,
            h: 16,
            radius: ICON_SIGNAL,
            color0: 0x34D399FF,
            color1: 0x38BDF8FF,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: scr.x + scr.w - 56,
            y: sb_y,
            w: 16,
            h: 16,
            radius: ICON_WIFI,
            color0: 0x38BDF8FF,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: scr.x + scr.w - 34,
            y: sb_y,
            w: 22,
            h: 16,
            radius: ICON_BATTERY,
            color0: 0xF8FAFCFF,
            color1: 0x34D399FF,
        });

        if let Some(app) = self.phone_app {
            // Translucent Liquid Glass App Navigation Header
            let hdr_y = scr.y + if native { 48 } else { 42 };
            let back_pill = Rect {
                x: scr.x + 12,
                y: hdr_y,
                w: 76,
                h: 30,
            };
            draw_card(f, back_pill, 15, 0x14223AD0, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: back_pill.x + 8,
                y: back_pill.y + 6,
                w: 18,
                h: 18,
                radius: ICON_BACK,
                color0: 0x38BDF8FF,
                color1: 0,
            });
            f.push_text(back_pill.x + 28, back_pill.y + 8, 0x7DD3FCFF, 12, true, "Home");

            f.push_text_centered(
                Rect {
                    x: scr.x,
                    y: hdr_y + 2,
                    w: scr.w,
                    h: 26,
                },
                0xFFFFFFFF,
                16,
                true,
                app.title(),
            );

            let kb_pill = Rect {
                x: scr.x + scr.w - 46,
                y: hdr_y,
                w: 34,
                h: 30,
            };
            draw_card(
                f,
                kb_pill,
                15,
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

            let osk_reserve = if self.osk_visible { 236 } else { 0 };
            let body_y = hdr_y + 40;
            let body = Rect {
                x: scr.x + 14,
                y: body_y,
                w: scr.w.saturating_sub(28),
                h: (scr.y + scr.h).saturating_sub(body_y + 28 + osk_reserve),
            };
            self.draw_app_body(f, app, body);
        } else {
            // Expressive Hero Clock & Location Date
            let clk_y = scr.y + if native { 62 } else { 48 };
            f.push_text_centered(
                Rect {
                    x: scr.x,
                    y: clk_y,
                    w: scr.w,
                    h: 54,
                },
                0xF8FAFCFF,
                46,
                true,
                "21:58",
            );
            f.push_text_centered(
                Rect {
                    x: scr.x,
                    y: clk_y + 56,
                    w: scr.w,
                    h: 20,
                },
                0xCBD5E1FF,
                12,
                false,
                "Saturday, Dec 26 · La Paz, MX",
            );

            // Liquid Glass Hardware & Radio Status Widget
            let wid = Rect {
                x: scr.x + 16,
                y: clk_y + 92,
                w: scr.w.saturating_sub(32),
                h: 112,
            };
            f.push_cmd(LoomGfxCmd {
                op: if self.glass_blur {
                    GFX_OP_GLASS_PANEL
                } else {
                    GFX_OP_ROUNDED_RECT
                },
                x: wid.x,
                y: wid.y,
                w: wid.w,
                h: wid.h,
                radius: 22,
                color0: 0x101E38D6,
                color1: 0xFFFFFF1E,
            });
            f.push_text(wid.x + 16, wid.y + 14, 0x7DD3FCFF, 14, true, self.device_name_str());
            draw_pill(
                f,
                Rect {
                    x: wid.x + wid.w.saturating_sub(84),
                    y: wid.y + 12,
                    w: 70,
                    h: 22,
                },
                11,
                0x34D39938,
                0x34D399FF,
                12,
                true,
                "5G NR",
            );
            f.push_text(
                wid.x + 16,
                wid.y + 40,
                0xE2E8F0FF,
                12,
                false,
                "Snapdragon 7s Gen 3 · Adreno 810",
            );
            f.push_text(
                wid.x + 16,
                wid.y + 62,
                0x34D399FF,
                12,
                true,
                "NFC Pay Armed · 4 Nearby Devices",
            );
            draw_progress_bar(
                f,
                wid.x + 16,
                wid.y + 88,
                wid.w.saturating_sub(32),
                7,
                88,
                0x34D399FF,
                0x38BDF8FF,
            );

            // 4x2 Continuous-Squircle App Grid + Row 3 for Dynamically Discovered Installed Apps
            let grid_y = wid.y + wid.h + if native { 36 } else { 22 };
            let row_step = if native { 104 } else { 92 };
            let cell_w = (scr.w.saturating_sub(24)) / 4;
            for (i, &app) in PHONE_GRID_APPS.iter().enumerate() {
                let col = (i % 4) as u32;
                let row = (i / 4) as u32;
                let ir = Rect {
                    x: scr.x + 12 + col * cell_w + (cell_w.saturating_sub(58)) / 2,
                    y: grid_y + row * row_step,
                    w: 58,
                    h: 58,
                };
                draw_app_squircle(f, ir, app);
                f.push_text_centered(
                    Rect {
                        x: scr.x + 12 + col * cell_w,
                        y: ir.y + 64,
                        w: cell_w,
                        h: 16,
                    },
                    0xE2E8F0FF,
                    12,
                    false,
                    app.short_label(),
                );
            }

            let dyn_count = self.installed_app_count.min(4);
            let dyn_row_y = grid_y + 2 * row_step;
            let mdock_top = scr.y + scr.h.saturating_sub(106);
            if dyn_count > 0 && dyn_row_y + 82 <= mdock_top {
                for i in 0..dyn_count {
                    let slot = &self.installed_apps[i];
                    let col = i as u32;
                    let ir = Rect {
                        x: scr.x + 12 + col * cell_w + (cell_w.saturating_sub(58)) / 2,
                        y: dyn_row_y,
                        w: 58,
                        h: 58,
                    };
                    draw_installed_app_squircle(f, ir, slot.icon_id, slot.accent_rgba);
                    f.push_text_centered(
                        Rect {
                            x: scr.x + 12 + col * cell_w,
                            y: ir.y + 64,
                            w: cell_w,
                            h: 16,
                        },
                        0xE2E8F0FF,
                        12,
                        false,
                        slot.title_str(),
                    );
                }
            }

            // Floating Liquid Glass Mobile Dock (4 favorites)
            let mdock = Rect {
                x: scr.x + 16,
                y: scr.y + scr.h.saturating_sub(106),
                w: scr.w.saturating_sub(32),
                h: 74,
            };
            f.push_cmd(LoomGfxCmd {
                op: if self.glass_blur {
                    GFX_OP_GLASS_PANEL
                } else {
                    GFX_OP_ROUNDED_RECT
                },
                x: mdock.x,
                y: mdock.y,
                w: mdock.w,
                h: mdock.h,
                radius: 26,
                color0: 0x101E38D6,
                color1: 0xFFFFFF1E,
            });
            let slot_w = (mdock.w.saturating_sub(16)) / 4;
            for (i, &app) in PHONE_DOCK_FAVS.iter().enumerate() {
                let ir = Rect {
                    x: mdock.x + 8 + (i as u32) * slot_w + (slot_w.saturating_sub(52)) / 2,
                    y: mdock.y + 11,
                    w: 52,
                    h: 52,
                };
                draw_app_squircle(f, ir, app);
            }
        }

        // Home Gesture Bar
        let hb_w = scr.w * 36 / 100;
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: scr.x + (scr.w - hb_w) / 2,
            y: scr.y + scr.h.saturating_sub(14),
            w: hb_w,
            h: 5,
            radius: 3,
            color0: 0xFFFFFFCC,
            color1: 0,
        });
    }
}
