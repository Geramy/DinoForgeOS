//! Phone Home Screen widgets, 4x2 app squircle grid, dynamic installed apps row, and dock.

use crate::elements::primitives::{
    draw_app_squircle, draw_installed_app_squircle, draw_pill, draw_progress_bar,
};
use crate::layout::Rect;
use crate::shell::phone_view::{PHONE_DOCK_FAVS, PHONE_GRID_APPS};
use crate::shell::{DinoShell, ModernFrame};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_phone_home<'a>(
        &'a self,
        f: &mut ModernFrame<'a>,
        scr: Rect,
        native: bool,
    ) {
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
}
