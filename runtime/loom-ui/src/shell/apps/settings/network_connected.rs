//! Settings -> Network & Internet + Connected Devices (NFC, Nearby, USB4/TB5).

use crate::elements::primitives::{contains, draw_button, draw_card, draw_toggle_switch};
use crate::layout::Rect;
use crate::shell::{DIRTY_TOPBAR, DinoShell, ModernFrame, SETUP_WIFIS, ShellAction, ShellApp};
use runtime_abi::syscall::{GFX_OP_ICON, ICON_CHECK, ICON_WIFI, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_settings_network<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let toggles = [
            ("Wi-Fi 7 Radio (802.11be)", self.wifi_on),
            ("5G Cellular Modem (QMI + eSIM)", self.cellular_5g),
            ("Airplane Mode (RF Kill)", self.airplane_mode),
        ];
        for (i, (lbl, on)) in toggles.iter().enumerate() {
            let row = Rect {
                x: r.x,
                y: r.y + (i as u32) * 46,
                w: r.w,
                h: 38,
            };
            draw_card(f, row, 11, 0x111C34DC, 0);
            f.push_text(row.x + 12, row.y + 11, 0xF1F5F9FF, 14, false, lbl);
            draw_toggle_switch(f, row.x + row.w.saturating_sub(56), row.y + 7, *on);
        }

        // Saved / Scanned Wi-Fi 7 Networks
        let net_y = r.y + 146;
        f.push_text(r.x + 2, net_y, 0x94A3B8FF, 12, true, "Wi-Fi Networks");
        for (i, (ssid, meta)) in SETUP_WIFIS.iter().enumerate() {
            let row = Rect {
                x: r.x,
                y: net_y + 20 + (i as u32) * 46,
                w: r.w,
                h: 40,
            };
            if row.y + row.h > r.y + r.h {
                break;
            }
            let sel = self.wifi_on && i == self.setup_wifi_idx;
            draw_card(f, row, 11, if sel { 0x183454E4 } else { 0x0F192ED4 }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: row.x + 10,
                y: row.y + 10,
                w: 18,
                h: 18,
                radius: ICON_WIFI,
                color0: if sel { 0x38BDF8FF } else { 0x64748BFF },
                color1: 0,
            });
            f.push_text(row.x + 36, row.y + 5, 0xF8FAFCFF, 12, sel, ssid);
            f.push_text(row.x + 36, row.y + 21, 0x94A3B8FF, 12, false, meta);
            if sel {
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ICON,
                    x: row.x + row.w.saturating_sub(28),
                    y: row.y + 11,
                    w: 16,
                    h: 16,
                    radius: ICON_CHECK,
                    color0: 0x34D399FF,
                    color1: 0,
                });
            }
        }

        // Hardware Offload & VPP Status Card
        let vpp_y = net_y + 166;
        if vpp_y + 54 <= r.y + r.h {
            let vc = Rect {
                x: r.x,
                y: vpp_y,
                w: r.w,
                h: 52,
            };
            draw_card(f, vc, 12, 0x0D1B2FE0, 0);
            f.push_text(vc.x + 12, vc.y + 8, 0x34D399FF, 12, true, "VPP & Protocol Studio Active");
            f.push_text(
                vc.x + 12,
                vc.y + 27,
                0x94A3B8FF,
                12,
                false,
                "NIC HW Checksum + TSO + Zero-Copy Fallback",
            );
        }
    }

    pub(crate) fn click_settings_network(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        for i in 0..3u32 {
            let row = Rect {
                x: r.x,
                y: r.y + i * 46,
                w: r.w,
                h: 38,
            };
            if contains(row, x, y) {
                match i {
                    0 => {
                        self.wifi_on = !self.wifi_on;
                        if self.wifi_on {
                            self.airplane_mode = false;
                        }
                    }
                    1 => {
                        self.cellular_5g = !self.cellular_5g;
                        if self.cellular_5g {
                            self.airplane_mode = false;
                        }
                    }
                    2 => {
                        self.airplane_mode = !self.airplane_mode;
                        if self.airplane_mode {
                            self.wifi_on = false;
                            self.cellular_5g = false;
                        } else {
                            self.wifi_on = true;
                            self.cellular_5g = true;
                        }
                    }
                    _ => {}
                }
                self.dirty_layers |= DIRTY_TOPBAR;
                return ShellAction::Redraw;
            }
        }
        let net_y = r.y + 146;
        for i in 0..SETUP_WIFIS.len() {
            let row = Rect {
                x: r.x,
                y: net_y + 20 + (i as u32) * 46,
                w: r.w,
                h: 40,
            };
            if contains(row, x, y) {
                self.setup_wifi_idx = i;
                self.wifi_on = true;
                self.airplane_mode = false;
                self.dirty_layers |= DIRTY_TOPBAR;
                return ShellAction::Redraw;
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn draw_settings_connected<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let rows = [
            ("NFC Contactless Tap-to-Pay (SN220)", self.nfc_enabled),
            ("Nearby iPhone & Android Radar", self.nearby_enabled),
            ("Require Auth for Tap-to-Pay", self.nfc_require_auth),
            ("USB4 / Thunderbolt 5 PCIe Tunnel", self.usb4_tunnel_on),
        ];
        for (i, (lbl, on)) in rows.iter().enumerate() {
            let row = Rect {
                x: r.x,
                y: r.y + (i as u32) * 48,
                w: r.w,
                h: 40,
            };
            draw_card(f, row, 11, 0x111C34DC, 0);
            f.push_text(row.x + 12, row.y + 12, 0xF1F5F9FF, 14, false, lbl);
            draw_toggle_switch(f, row.x + row.w.saturating_sub(56), row.y + 8, *on);
        }

        let card = Rect {
            x: r.x,
            y: r.y + 202,
            w: r.w,
            h: 88,
        };
        draw_card(f, card, 14, 0x0F2540E0, 0x1B1A44E0);
        f.push_text(card.x + 14, card.y + 12, 0x38BDF8FF, 14, true, "Cross-Platform Discovery");
        f.push_text(
            card.x + 14,
            card.y + 36,
            0xCBD5E1FF,
            12,
            false,
            "Apple Continuity BLE · Android Fast Pair · UWB",
        );
        f.push_text(
            card.x + 14,
            card.y + 58,
            0x34D399FF,
            12,
            true,
            "DinoPay eSE Card •••• 4829 Ready",
        );

        let btn = Rect {
            x: r.x,
            y: r.y + 304,
            w: r.w,
            h: 38,
        };
        if btn.y + btn.h <= r.y + r.h {
            draw_button(
                f,
                btn,
                12,
                0x06B6D4FF,
                0x0284C7FF,
                0xFFFFFFFF,
                14,
                true,
                "Open Nearby & Tap Pay Hub ->",
            );
        }
    }

    pub(crate) fn click_settings_connected(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        for i in 0..4u32 {
            let row = Rect {
                x: r.x,
                y: r.y + i * 48,
                w: r.w,
                h: 40,
            };
            if contains(row, x, y) {
                match i {
                    0 => {
                        self.nfc_enabled = !self.nfc_enabled;
                        self.nfc_tap_armed = self.nfc_enabled;
                    }
                    1 => self.nearby_enabled = !self.nearby_enabled,
                    2 => self.nfc_require_auth = !self.nfc_require_auth,
                    3 => self.usb4_tunnel_on = !self.usb4_tunnel_on,
                    _ => {}
                }
                self.dirty_layers |= DIRTY_TOPBAR;
                return ShellAction::Redraw;
            }
        }
        let btn = Rect {
            x: r.x,
            y: r.y + 304,
            w: r.w,
            h: 38,
        };
        if contains(btn, x, y) {
            self.open_or_focus_app(ShellApp::Nearby);
        }
        ShellAction::Redraw
    }
}
