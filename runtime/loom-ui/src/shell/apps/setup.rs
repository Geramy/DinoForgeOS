//! 5-Step First-Startup User Setup Guide (Country & Language, Device & User, Wi-Fi Network,
//! 5G + Nearby + NFC + Fingerprint Security, and Ready Summary).
//! Runs automatically on first boot across Desktop, Laptop, Tablet, and Phone form factors!

use crate::elements::primitives::{
    draw_button, draw_card, draw_pill, draw_toggle_switch,
};
use crate::layout::Rect;
use crate::phone::PhoneLanguage;
use crate::shell::{
    DinoShell, ModernFrame, SETUP_COUNTRIES, SETUP_WIFIS,
};
use runtime_abi::syscall::{
    GFX_OP_ICON, ICON_CHECK, ICON_WIFI, LoomGfxCmd,
};

impl DinoShell {
    pub(crate) fn draw_setup_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        let compact = body.w < 420;
        let steps = if compact {
            ["1.Region", "2.Wi-Fi", "3.Radios", "4.Sec", "5.Done"]
        } else {
            ["1. Region", "2. Wi-Fi", "3. Radios", "4. Security", "5. Ready"]
        };
        let gap = 5u32;
        let sw = (body.w.saturating_sub(gap * 4)) / 5;
        for (i, &lbl) in steps.iter().enumerate() {
            let active = i as u8 == self.setup_step;
            let done = (i as u8) < self.setup_step;
            let sr = Rect {
                x: body.x + (i as u32) * (sw + gap),
                y: body.y,
                w: sw,
                h: 26,
            };
            draw_pill(
                f,
                sr,
                10,
                if active {
                    0x38BDF84C
                } else if done {
                    0x34D39930
                } else {
                    0x142036CC
                },
                if active {
                    0xFFFFFFFF
                } else if done {
                    0x34D399FF
                } else {
                    0x64748BFF
                },
                12,
                active,
                lbl,
            );
        }

        let country = SETUP_COUNTRIES[self.setup_country_idx.min(SETUP_COUNTRIES.len() - 1)];

        match self.setup_step {
            0 => {
                f.push_text(body.x, body.y + 38, 0xF8FAFCFF, 22, true, "Welcome to DinoForge OS");
                f.push_text(
                    body.x,
                    body.y + 66,
                    0x94A3B8FF,
                    12,
                    false,
                    "Choose your country, language, and device name.",
                );

                // Country / Region selector pills (automatically sets timezone!)
                f.push_text(body.x, body.y + 90, 0xCBD5E1FF, 12, true, "Country / Region");
                f.push_text(
                    body.x + body.w.saturating_sub(156),
                    body.y + 90,
                    0x7DD3FCFF,
                    12,
                    false,
                    country.1,
                );
                let cw = (body.w.saturating_sub(16)) / 3;
                for (i, &(cname, _, _)) in SETUP_COUNTRIES.iter().take(3).enumerate() {
                    let cr = Rect {
                        x: body.x + (i as u32) * (cw + 8),
                        y: body.y + 110,
                        w: cw,
                        h: 32,
                    };
                    let sel = self.setup_country_idx == i;
                    draw_pill(
                        f,
                        cr,
                        10,
                        if sel { 0x38BDF844 } else { 0x142036D4 },
                        if sel { 0xFFFFFFFF } else { 0xCBD5E1FF },
                        12,
                        sel,
                        cname,
                    );
                }

                // Language selector
                f.push_text(body.x, body.y + 152, 0xCBD5E1FF, 12, true, "System Language");
                let l0 = Rect {
                    x: body.x,
                    y: body.y + 172,
                    w: (body.w.saturating_sub(10)) / 2,
                    h: 36,
                };
                let l1 = Rect {
                    x: body.x + (body.w + 10) / 2,
                    y: body.y + 172,
                    w: (body.w.saturating_sub(10)) / 2,
                    h: 36,
                };
                let en = self.language == PhoneLanguage::English;
                draw_pill(
                    f,
                    l0,
                    12,
                    if en { 0x38BDF844 } else { 0x132036D0 },
                    0xFFFFFFFF,
                    14,
                    en,
                    "English (US)",
                );
                draw_pill(
                    f,
                    l1,
                    12,
                    if !en { 0x38BDF844 } else { 0x132036D0 },
                    0xFFFFFFFF,
                    14,
                    !en,
                    "Español (MX)",
                );

                // Device Name box + presets
                f.push_text(body.x, body.y + 218, 0xCBD5E1FF, 12, true, "Device Name");
                let name_box = Rect {
                    x: body.x,
                    y: body.y + 238,
                    w: body.w,
                    h: 36,
                };
                draw_card(f, name_box, 12, 0x0A1224F0, 0);
                f.push_text(
                    name_box.x + 14,
                    name_box.y + 10,
                    0xFFFFFFFF,
                    14,
                    true,
                    self.device_name_str(),
                );

                let presets = ["DinoForge Edge 70", "DinoForge Pro", "La Paz Mobile"];
                let pw = (body.w.saturating_sub(16)) / 3;
                for (i, &name) in presets.iter().enumerate() {
                    let pr = Rect {
                        x: body.x + (i as u32) * (pw + 8),
                        y: body.y + 282,
                        w: pw,
                        h: 30,
                    };
                    let sel = self.device_name_str() == name;
                    draw_pill(
                        f,
                        pr,
                        10,
                        if sel { 0x38BDF838 } else { 0x152238D0 },
                        if sel { 0xFFFFFFFF } else { 0xCBD5E1FF },
                        12,
                        sel,
                        name,
                    );
                }
            }
            1 => {
                f.push_text(body.x, body.y + 42, 0xF8FAFCFF, 22, true, "Connect to Wi-Fi");
                for (i, (ssid, meta)) in SETUP_WIFIS.iter().enumerate() {
                    let row = Rect {
                        x: body.x,
                        y: body.y + 78 + (i as u32) * 52,
                        w: body.w,
                        h: 44,
                    };
                    let sel = i == self.setup_wifi_idx;
                    draw_card(f, row, 12, if sel { 0x1A3554EE } else { 0x111C32D8 }, 0);
                    f.push_cmd(LoomGfxCmd {
                        op: GFX_OP_ICON,
                        x: row.x + 12,
                        y: row.y + 12,
                        w: 20,
                        h: 20,
                        radius: ICON_WIFI,
                        color0: if sel { 0x38BDF8FF } else { 0x64748BFF },
                        color1: 0,
                    });
                    f.push_text(row.x + 42, row.y + 6, 0xF8FAFCFF, 14, sel, ssid);
                    f.push_text(row.x + 42, row.y + 24, 0x94A3B8FF, 12, false, meta);
                    if sel {
                        f.push_cmd(LoomGfxCmd {
                            op: GFX_OP_ICON,
                            x: row.x + row.w - 30,
                            y: row.y + 12,
                            w: 18,
                            h: 18,
                            radius: ICON_CHECK,
                            color0: 0x34D399FF,
                            color1: 0,
                        });
                    }
                }
                let pass_r = Rect {
                    x: body.x,
                    y: body.y + 246,
                    w: body.w,
                    h: 38,
                };
                draw_card(f, pass_r, 12, 0x0A1224F0, 0);
                let ptxt = if self.wifi_pass_len > 0 {
                    core::str::from_utf8(&self.wifi_pass[..self.wifi_pass_len]).unwrap_or("")
                } else {
                    "Tap to enter WPA3 passphrase..."
                };
                f.push_text(
                    pass_r.x + 14,
                    pass_r.y + 11,
                    if self.wifi_pass_len > 0 { 0xFFFFFFFF } else { 0x64748BFF },
                    14,
                    false,
                    ptxt,
                );
            }
            2 => {
                f.push_text(body.x, body.y + 42, 0xF8FAFCFF, 22, true, "5G, Nearby & NFC Tap Pay");
                let rows = [
                    ("5G Embedded eSIM Profile", self.setup_esim),
                    ("Nearby iPhone & Android Radar (BLE + UWB)", self.nearby_enabled),
                    ("NFC Contactless Tap-to-Pay (NXP SN220)", self.nfc_enabled),
                ];
                for (i, (lbl, on)) in rows.iter().enumerate() {
                    let row = Rect {
                        x: body.x,
                        y: body.y + 84 + (i as u32) * 58,
                        w: body.w,
                        h: 48,
                    };
                    draw_card(f, row, 12, 0x111C32E0, 0);
                    f.push_text(row.x + 14, row.y + 16, 0xF1F5F9FF, 14, false, lbl);
                    draw_toggle_switch(f, row.x + row.w.saturating_sub(58), row.y + 11, *on);
                }
            }
            3 => self.draw_setup_step3_security(f, body, compact),
            _ => {
                f.push_text(body.x, body.y + 42, 0x34D399FF, 22, true, "All Set & Ready!");
                let card = Rect {
                    x: body.x,
                    y: body.y + 82,
                    w: body.w,
                    h: 244,
                };
                draw_card(f, card, 14, 0x111C32E0, 0);
                let val_x = card.x + if compact { 112 } else { 140 };
                f.push_text(card.x + 16, card.y + 16, 0x94A3B8FF, 12, false, "Region");
                f.push_text(val_x, card.y + 15, 0xF8FAFCFF, 14, true, country.0);
                f.push_text(card.x + 16, card.y + 48, 0x94A3B8FF, 12, false, "Language");
                f.push_text(val_x, card.y + 47, 0x7DD3FCFF, 14, true, self.language.label());
                f.push_text(card.x + 16, card.y + 80, 0x94A3B8FF, 12, false, "Device");
                f.push_text(val_x, card.y + 79, 0xF8FAFCFF, 14, true, self.device_name_str());
                f.push_text(card.x + 16, card.y + 112, 0x94A3B8FF, 12, false, "Wi-Fi");
                f.push_text(
                    val_x,
                    card.y + 111,
                    0x38BDF8FF,
                    14,
                    true,
                    SETUP_WIFIS[self.setup_wifi_idx].0,
                );
                f.push_text(card.x + 16, card.y + 144, 0x94A3B8FF, 12, false, "Nearby & NFC");
                f.push_text(
                    val_x,
                    card.y + 143,
                    0x34D399FF,
                    14,
                    true,
                    "iPhone · Android · DinoPay",
                );
                f.push_text(card.x + 16, card.y + 176, 0x94A3B8FF, 12, false, "Security");
                f.push_text(
                    val_x,
                    card.y + 175,
                    0xA78BFAFF,
                    14,
                    true,
                    if self.pin_configured {
                        "6-Digit PIN + FBE + Fingerprint"
                    } else {
                        "4-Class FBE + Fingerprint"
                    },
                );
                f.push_text(card.x + 16, card.y + 208, 0x94A3B8FF, 12, false, "Remote SSH");
                f.push_text(
                    val_x,
                    card.y + 207,
                    if self.ssh_enabled { 0x34D399FF } else { 0x94A3B8FF },
                    14,
                    true,
                    if !self.ssh_enabled {
                        "Disabled (Local Only)"
                    } else if self.ssh_password_auth {
                        "Enabled (Password + Keys)"
                    } else {
                        "Enabled (Keys-Only)"
                    },
                );
            }
        }

        // Bottom wizard navigation bar
        let foot_y = body.y + body.h.saturating_sub(44);
        if self.setup_step > 0 {
            let back_r = Rect {
                x: body.x,
                y: foot_y,
                w: 96,
                h: 36,
            };
            draw_pill(f, back_r, 12, 0x1E293BE0, 0xE2E8F0FF, 14, false, "Back");
        }
        let next_r = Rect {
            x: body.x + body.w.saturating_sub(148),
            y: foot_y,
            w: 148,
            h: 36,
        };
        draw_button(
            f,
            next_r,
            12,
            0x38BDF8FF,
            0x2563EBFF,
            0xFFFFFFFF,
            14,
            true,
            if self.setup_step < 4 {
                "Continue"
            } else {
                "Finish Setup"
            },
        );
    }
}
