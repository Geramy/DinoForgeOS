//! Nearby & Tap Pay hub: NXP SN220 NFC EMV Contactless Card + Nearby iPhone/Android/Mac radar.

use crate::elements::primitives::{contains, draw_button, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, NEARBY_PEERS, ShellAction};
use runtime_abi::syscall::{GFX_OP_CIRCLE, GFX_OP_ICON, ICON_CARD, LoomGfxCmd};

impl DinoShell {
    pub(crate) fn draw_nearby_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        // 1. Sleek Metallic Gradient Contactless DinoPay EMV Card (NXP SN220 NFC + eSE)
        let card = Rect {
            x: body.x,
            y: body.y,
            w: body.w,
            h: 148,
        };
        draw_card(f, card, 16, 0x0F2942FF, 0x1E1B4BFF);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ICON,
            x: card.x + 16,
            y: card.y + 14,
            w: 24,
            h: 24,
            radius: ICON_CARD,
            color0: 0x38BDF8FF,
            color1: 0xFBBF24FF,
        });
        f.push_text(card.x + 48, card.y + 17, 0xF8FAFCFF, 14, true, "DinoPay · NFC eSE");

        let arm_r = Rect {
            x: card.x + card.w.saturating_sub(110),
            y: card.y + 14,
            w: 96,
            h: 24,
        };
        draw_pill(
            f,
            arm_r,
            12,
            if self.nfc_tap_armed { 0x34D39938 } else { 0xFB718538 },
            if self.nfc_tap_armed { 0x34D399FF } else { 0xFDA4AFFF },
            12,
            true,
            if self.nfc_tap_armed { "NFC Armed" } else { "Disarmed" },
        );

        f.push_text(card.x + 16, card.y + 52, 0xF8FAFCFF, 22, true, "•••• •••• •••• 4829");
        f.push_text(
            card.x + 16,
            card.y + 82,
            0x94A3B8FF,
            12,
            false,
            if self.nfc_tap_count > 0 {
                "EMV Contactless ARQC Approved (9000)"
            } else {
                "Hold near reader · ISO 14443-4 HCE"
            },
        );
        f.push_text(card.x + 16, card.y + 114, 0x38BDF8FF, 12, true, self.device_name_str());

        let tap_btn = Rect {
            x: card.x + card.w.saturating_sub(140),
            y: card.y + 106,
            w: 126,
            h: 32,
        };
        draw_button(
            f,
            tap_btn,
            12,
            0x34D399FF,
            0x059669FF,
            0x041B14FF,
            12,
            true,
            if self.nfc_tap_armed { "Tap to Pay" } else { "Arm Card" },
        );

        // 2. Nearby iPhone / Android / Mac Radar (BLE 5.4 + UWB + Wi-Fi Aware)
        f.push_text(
            body.x + 2,
            body.y + 162,
            0xF1F5F9FF,
            14,
            true,
            "Nearby Devices (BLE 5.4 · UWB · Wi-Fi Aware)",
        );

        let list_y = body.y + 186;
        for (i, peer) in NEARBY_PEERS.iter().enumerate() {
            let row = Rect {
                x: body.x,
                y: list_y + (i as u32) * 52,
                w: body.w,
                h: 44,
            };
            if row.y + row.h > body.y + body.h {
                break;
            }
            let sel = i == self.nearby_selected;
            draw_card(f, row, 12, if sel { 0x162946E0 } else { 0x101A2EE0 }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: row.x + 12,
                y: row.y + 14,
                w: 14,
                h: 14,
                radius: 0,
                color0: peer.accent,
                color1: 0,
            });
            f.push_text(row.x + 34, row.y + 6, 0xF8FAFCFF, 14, true, peer.name);
            f.push_text(row.x + 34, row.y + 24, 0x94A3B8FF, 12, false, peer.detail);

            let send_btn = Rect {
                x: row.x + row.w.saturating_sub(76),
                y: row.y + 8,
                w: 66,
                h: 28,
            };
            draw_pill(f, send_btn, 10, 0x38BDF838, 0x38BDF8FF, 12, true, "Share");
        }
    }

    pub(crate) fn handle_nearby_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let tap_btn = Rect {
            x: body.x + body.w.saturating_sub(140),
            y: body.y + 104,
            w: 126,
            h: 32,
        };
        if contains(tap_btn, x, y) {
            if !self.nfc_tap_armed {
                self.nfc_tap_armed = true;
                return ShellAction::Redraw;
            }
            self.nfc_tap_count = self.nfc_tap_count.saturating_add(1);
            return ShellAction::NfcTapPay { last4: "4829" };
        }
        let arm_r = Rect {
            x: body.x + body.w.saturating_sub(110),
            y: body.y + 14,
            w: 96,
            h: 24,
        };
        if contains(arm_r, x, y) {
            self.nfc_tap_armed = !self.nfc_tap_armed;
            return ShellAction::Redraw;
        }
        let list_y = body.y + 186;
        for (i, peer) in NEARBY_PEERS.iter().enumerate() {
            let row = Rect {
                x: body.x,
                y: list_y + (i as u32) * 52,
                w: body.w,
                h: 44,
            };
            if contains(row, x, y) {
                self.nearby_selected = i;
                let send_btn = Rect {
                    x: row.x + row.w.saturating_sub(76),
                    y: row.y + 8,
                    w: 66,
                    h: 28,
                };
                if contains(send_btn, x, y) {
                    self.nearby_ping_sent = self.nearby_ping_sent.saturating_add(1);
                    return ShellAction::NearbyShare { peer: peer.name };
                }
                return ShellAction::Redraw;
            }
        }
        ShellAction::Redraw
    }
}
