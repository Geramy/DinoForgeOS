//! Liquid Glass Full-Bleed Top Menu Bar (`draw_top_bar` + hit rects).
//! Clean production OS chrome: form factor (`Desktop` / `Tablet` / `Phone`) is determined solely
//! at boot from the compiled machine profile / `config/devices.toml` — never a top-bar button!

use crate::layout::Rect;
use crate::shell::menus::MenuOpen;
use crate::shell::{DinoShell, ModernFrame, ShellMode};
use runtime_abi::syscall::{
    GFX_OP_ICON, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, ICON_BATTERY, ICON_BOLT, ICON_DINO, ICON_NFC,
    ICON_SIGNAL, ICON_WIFI, LoomGfxCmd,
};

impl DinoShell {
    pub fn top_bar_rect(&self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            w: self.width,
            h: 36,
        }
    }

    pub fn menu_dino_rect(&self) -> Rect {
        Rect {
            x: 8,
            y: 5,
            w: 118,
            h: 26,
        }
    }

    pub fn menu_setup_rect(&self) -> Rect {
        Rect {
            x: 132,
            y: 5,
            w: 54,
            h: 26,
        }
    }

    pub fn menu_open_all_rect(&self) -> Rect {
        Rect {
            x: 190,
            y: 5,
            w: 72,
            h: 26,
        }
    }

    pub fn menu_nearby_rect(&self) -> Rect {
        Rect {
            x: 266,
            y: 5,
            w: 62,
            h: 26,
        }
    }

    pub fn power_pill_rect(&self) -> Rect {
        Rect {
            x: self.width.saturating_sub(270),
            y: 6,
            w: 82,
            h: 24,
        }
    }

    pub fn nfc_bar_rect(&self) -> Rect {
        Rect {
            x: self.width.saturating_sub(180),
            y: 6,
            w: 28,
            h: 24,
        }
    }

    pub fn control_center_trigger_rect(&self) -> Rect {
        Rect {
            x: self.width.saturating_sub(146),
            y: 4,
            w: 138,
            h: 28,
        }
    }

    pub(crate) fn draw_top_bar<'a>(&'a self, f: &mut ModernFrame<'a>) {
        let bar = self.top_bar_rect();
        // Translucent Liquid Glass top bar (alpha=0xC8 lets Aurora shimmer smoothly through)
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: bar.x,
            y: bar.y,
            w: bar.w,
            h: bar.h.saturating_sub(1),
            radius: 0,
            color0: 0x070C1AC8,
            color1: 0x0A1226CC,
        });
        // Subtle bottom glass hairline
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: bar.x,
            y: bar.h.saturating_sub(1),
            w: bar.w,
            h: 1,
            radius: 0,
            color0: 0xFFFFFF14,
            color1: 0,
        });

        // Left: DinoForge System Menu Pill
        let dr = self.menu_dino_rect();
        let dino_active = self.open_menu == MenuOpen::DinoMenu || self.last_menu_hover == 4;
        if dino_active {
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: dr.x,
                y: dr.y,
                w: dr.w,
                h: dr.h,
                radius: 9,
                color0: if self.open_menu == MenuOpen::DinoMenu {
                    0x38BDF848
                } else {
                    0xFFFFFF20
                },
                color1: 0,
            });
        }
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: 15,
            y: 9,
            w: 18,
            h: 18,
            radius: ICON_DINO,
            color0: 0x38BDF8FF,
            color1: 0x34D399FF,
        });
        f.push_text(38, 11, 0xF8FAFCFF, 14, true, "DinoForge");

        let menu_items = [
            (self.menu_setup_rect(), "Setup", 1u8),
            (self.menu_open_all_rect(), "Open All", 2u8),
            (self.menu_nearby_rect(), "Nearby", 3u8),
        ];
        for (mr, label, id) in menu_items {
            let hov = self.last_menu_hover == id;
            if hov {
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ROUNDED_RECT,
                    x: mr.x,
                    y: mr.y,
                    w: mr.w,
                    h: mr.h,
                    radius: 8,
                    color0: 0xFFFFFF24,
                    color1: 0,
                });
            }
            f.push_text_centered(
                mr,
                if hov { 0xFFFFFFFF } else { 0xCBD5E1FF },
                12,
                hov,
                label,
            );
        }

        // Subtle vertical divider + active app indicator
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: 336,
            y: 11,
            w: 1,
            h: 14,
            radius: 0,
            color0: 0xFFFFFF24,
            color1: 0,
        });
        let active_name = if self.oobe_fullscreen {
            "Initial Setup"
        } else {
            match self.mode {
                ShellMode::Phone => self
                    .phone_app
                    .map_or(self.device_name_str(), |a| a.title()),
                ShellMode::Tablet => {
                    if self.tablet_focus_right {
                        self.tablet_secondary.title()
                    } else {
                        self.tablet_primary.title()
                    }
                }
                ShellMode::Desktop => self.focused_app().map_or("Desktop", |a| a.title()),
            }
        };
        f.push_text(346, 12, 0x7DD3FCFF, 12, true, active_name);

        // Center: Clean clock
        let clk = core::str::from_utf8(&self.clock[..self.clock_len]).unwrap_or("21:58");
        f.push_text_centered(bar, 0xF8FAFCFF, 12, true, clk);

        // Right: Power Mode Pill
        let pp = self.power_pill_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: pp.x,
            y: pp.y,
            w: pp.w,
            h: pp.h,
            radius: 12,
            color0: 0xFFFFFF14,
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: pp.x + 7,
            y: pp.y + 4,
            w: 15,
            h: 15,
            radius: ICON_BOLT,
            color0: self.power.accent(),
            color1: self.power.accent(),
        });
        f.push_text(pp.x + 24, pp.y + 6, 0xE2E8F0FF, 12, false, self.power.label());

        // NFC Tap-to-Pay Status Pill
        let nr = self.nfc_bar_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: nr.x,
            y: nr.y,
            w: nr.w,
            h: nr.h,
            radius: 9,
            color0: if self.nfc_tap_armed {
                0x34D39930
            } else {
                0xFFFFFF12
            },
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: nr.x + 6,
            y: nr.y + 4,
            w: 16,
            h: 16,
            radius: ICON_NFC,
            color0: if self.nfc_tap_armed {
                0x34D399FF
            } else {
                0x64748BFF
            },
            color1: 0x38BDF8FF,
        });

        // Right Hardware Control Center Cluster (Wi-Fi, 5G, Battery + 88%)
        let cc_tr = self.control_center_trigger_rect();
        if self.open_menu == MenuOpen::ControlCenter || self.last_menu_hover == 5 {
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: cc_tr.x,
                y: cc_tr.y,
                w: cc_tr.w,
                h: cc_tr.h,
                radius: 10,
                color0: if self.open_menu == MenuOpen::ControlCenter {
                    0x38BDF844
                } else {
                    0xFFFFFF20
                },
                color1: 0,
            });
        }
        let rx = self.width.saturating_sub(138);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: rx,
            y: 10,
            w: 16,
            h: 16,
            radius: ICON_WIFI,
            color0: if self.wifi_on { 0x38BDF8FF } else { 0x475569FF },
            color1: 0,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: rx + 26,
            y: 10,
            w: 16,
            h: 16,
            radius: ICON_SIGNAL,
            color0: if self.cellular_5g {
                0x34D399FF
            } else {
                0x475569FF
            },
            color1: 0x38BDF8FF,
        });
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: rx + 52,
            y: 10,
            w: 24,
            h: 16,
            radius: ICON_BATTERY,
            color0: 0xE2E8F0FF,
            color1: if self.charging { 0x34D399FF } else { 0x38BDF8FF },
        });
        f.push_text(rx + 84, 12, 0xE2E8F0FF, 12, true, "88%");
    }
}
