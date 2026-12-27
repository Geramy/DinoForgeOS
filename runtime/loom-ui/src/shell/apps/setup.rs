//! 5-Step First-Startup User Setup Guide (Country & Language, Device & User, Wi-Fi Network,
//! 5G + Nearby + NFC + Fingerprint Security, and Ready Summary).
//! Runs automatically on first boot across Desktop, Laptop, Tablet, and Phone form factors!

use crate::elements::primitives::{
    contains, draw_button, draw_card, draw_pill, draw_progress_bar, draw_toggle_switch,
};
use crate::layout::Rect;
use crate::phone::PhoneLanguage;
use crate::shell::{
    DIRTY_DOCK, DIRTY_TOPBAR, DinoShell, ModernFrame, SETUP_COUNTRIES, SETUP_WIFIS, ShellAction,
    ShellApp, ShellMode,
};
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_ICON, ICON_CHECK, ICON_FINGERPRINT, ICON_WIFI, LoomGfxCmd,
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

                let presets = ["Geramy's Edge 70", "DinoForge Pro", "La Paz Mobile"];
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
            3 => {
                f.push_text(body.x, body.y + 36, 0xF8FAFCFF, 22, true, "Lock Screen PIN & Biometrics");
                let pin_status = if self.pin_configured && self.setup_pin_stage == 2 {
                    "6-Digit PIN Enrolled · Hardware FBE Bound"
                } else if self.setup_pin_mismatch {
                    "PINs did not match · Enter a 6-digit PIN again"
                } else if self.setup_pin_stage == 1 {
                    "Confirm your 6-digit Lock Screen PIN"
                } else {
                    "Create a 6-digit PIN (tap keypad or type digits)"
                };
                f.push_text(
                    body.x,
                    body.y + 64,
                    if self.setup_pin_mismatch {
                        0xFDA4AFFF
                    } else if self.pin_configured && self.setup_pin_stage == 2 {
                        0x34D399FF
                    } else {
                        0x94A3B8FF
                    },
                    12,
                    self.setup_pin_mismatch || (self.pin_configured && self.setup_pin_stage == 2),
                    pin_status,
                );

                // 6-digit PIN indicator pill box
                let pin_w = if compact { body.w } else { body.w * 56 / 100 };
                let pin_box = Rect {
                    x: body.x,
                    y: body.y + 88,
                    w: pin_w,
                    h: 42,
                };
                draw_card(
                    f,
                    pin_box,
                    12,
                    if self.setup_pin_mismatch {
                        0x2F131DE8
                    } else if self.pin_configured && self.setup_pin_stage == 2 {
                        0x0D2C28E8
                    } else {
                        0x0A1224F0
                    },
                    0,
                );
                let dot_d = 12u32;
                let dot_gap = 14u32;
                let dots_w = 6 * dot_d + 5 * dot_gap;
                let dx0 = pin_box.x + pin_box.w.saturating_sub(dots_w) / 2;
                let filled_n = if self.setup_pin_stage == 2 {
                    6
                } else {
                    self.setup_pin_buf_len
                };
                for i in 0..6usize {
                    let filled = i < filled_n;
                    f.push_cmd(LoomGfxCmd {
                        op: GFX_OP_CIRCLE,
                        x: dx0 + (i as u32) * (dot_d + dot_gap),
                        y: pin_box.y + 15,
                        w: dot_d,
                        h: dot_d,
                        radius: if filled { 0 } else { 2 },
                        color0: if self.setup_pin_stage == 2 {
                            0x34D399FF
                        } else if filled {
                            0x38BDF8FF
                        } else {
                            0x64748BFF
                        },
                        color1: 0,
                    });
                }

                // Compact 3x4 PIN setup keypad (`1..9`, `Clr`, `0`, `Del`)
                let kp_labels = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "Clr", "0", "Del"];
                let kw = (pin_w.saturating_sub(16)) / 3;
                let kh = 34u32;
                for (i, &lbl) in kp_labels.iter().enumerate() {
                    let r = (i / 3) as u32;
                    let c = (i % 3) as u32;
                    let kr = Rect {
                        x: body.x + c * (kw + 8),
                        y: body.y + 140 + r * (kh + 6),
                        w: kw,
                        h: kh,
                    };
                    draw_pill(
                        f,
                        kr,
                        10,
                        if i == 9 || i == 11 { 0x162238D8 } else { 0x1B2B48E8 },
                        0xF8FAFCFF,
                        if i == 9 || i == 11 { 12 } else { 14 },
                        true,
                        lbl,
                    );
                }

                // Right column (or compact lower strip): Optical Fingerprint Enrollment card
                if !compact {
                    let fp_card = Rect {
                        x: body.x + pin_w + 16,
                        y: body.y + 88,
                        w: body.w.saturating_sub(pin_w + 16),
                        h: 206,
                    };
                    draw_card(f, fp_card, 16, 0x101B32E0, 0);
                    f.push_text_centered(
                        Rect {
                            x: fp_card.x,
                            y: fp_card.y + 12,
                            w: fp_card.w,
                            h: 20,
                        },
                        0xCBD5E1FF,
                        12,
                        true,
                        "Optical Fingerprint",
                    );
                    let fp_r = Rect {
                        x: fp_card.x + fp_card.w.saturating_sub(80) / 2,
                        y: fp_card.y + 42,
                        w: 80,
                        h: 80,
                    };
                    f.push_cmd(LoomGfxCmd {
                        op: GFX_OP_CIRCLE,
                        x: fp_r.x,
                        y: fp_r.y,
                        w: 80,
                        h: 80,
                        radius: 0,
                        color0: 0x1E1B4BE0,
                        color1: 0x0F172AE0,
                    });
                    f.push_cmd(LoomGfxCmd {
                        op: GFX_OP_ICON,
                        x: fp_r.x + 14,
                        y: fp_r.y + 14,
                        w: 52,
                        h: 52,
                        radius: ICON_FINGERPRINT,
                        color0: 0xA78BFAFF,
                        color1: 0x38BDF8FF,
                    });
                    draw_progress_bar(
                        f,
                        fp_card.x + 16,
                        fp_card.y + 138,
                        fp_card.w.saturating_sub(32),
                        8,
                        self.fp_progress as u32,
                        0xA78BFAFF,
                        0x38BDF8FF,
                    );
                    f.push_text_centered(
                        Rect {
                            x: fp_card.x,
                            y: fp_card.y + 158,
                            w: fp_card.w,
                            h: 20,
                        },
                        if self.fp_progress >= 100 { 0x34D399FF } else { 0x94A3B8FF },
                        12,
                        self.fp_progress >= 100,
                        if self.fp_progress >= 100 {
                            "Fingerprint Ready"
                        } else {
                            "Tap sensor to enroll"
                        },
                    );
                }
            }
            _ => {
                f.push_text(body.x, body.y + 42, 0x34D399FF, 22, true, "All Set & Ready!");
                let card = Rect {
                    x: body.x,
                    y: body.y + 82,
                    w: body.w,
                    h: 214,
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

    pub(crate) fn handle_setup_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let foot_y = body.y + body.h.saturating_sub(44);
        let back_r = Rect {
            x: body.x,
            y: foot_y,
            w: 96,
            h: 36,
        };
        let next_r = Rect {
            x: body.x + body.w.saturating_sub(148),
            y: foot_y,
            w: 148,
            h: 36,
        };
        if self.setup_step > 0 && contains(back_r, x, y) {
            self.setup_step -= 1;
            return ShellAction::Redraw;
        }
        if contains(next_r, x, y) {
            if self.setup_step < 4 {
                self.setup_step += 1;
                if self.setup_step >= 2 && self.osk_visible {
                    self.set_osk_visible(false, false);
                }
                return ShellAction::Redraw;
            }
            if self.osk_visible {
                self.set_osk_visible(false, false);
            }
            self.oobe_fullscreen = false;
            if self.mode == ShellMode::Phone {
                self.phone_app = None;
            } else {
                for i in 0..self.win_count {
                    if self.windows[i].app == ShellApp::Setup {
                        self.windows[i].open = false;
                    }
                }
            }
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK;
            return ShellAction::CompleteSetup;
        }

        match self.setup_step {
            0 => {
                // Country / Region pills
                let cw = (body.w.saturating_sub(16)) / 3;
                for i in 0..3 {
                    let cr = Rect {
                        x: body.x + (i as u32) * (cw + 8),
                        y: body.y + 110,
                        w: cw,
                        h: 32,
                    };
                    if contains(cr, x, y) {
                        self.setup_country_idx = i;
                        return ShellAction::Redraw;
                    }
                }
                // Language buttons
                let lang_en = Rect {
                    x: body.x,
                    y: body.y + 172,
                    w: (body.w.saturating_sub(10)) / 2,
                    h: 36,
                };
                let lang_es = Rect {
                    x: body.x + (body.w + 10) / 2,
                    y: body.y + 172,
                    w: (body.w.saturating_sub(10)) / 2,
                    h: 36,
                };
                if contains(lang_en, x, y) {
                    self.language = PhoneLanguage::English;
                    return ShellAction::Redraw;
                } else if contains(lang_es, x, y) {
                    self.language = PhoneLanguage::Espanol;
                    return ShellAction::Redraw;
                }
                // Name input box
                let name_box = Rect {
                    x: body.x,
                    y: body.y + 238,
                    w: body.w,
                    h: 36,
                };
                if contains(name_box, x, y) {
                    self.request_osk_for_text_input();
                    return ShellAction::Redraw;
                }
                // Presets
                let presets = ["Geramy's Edge 70", "DinoForge Pro", "La Paz Mobile"];
                let pw = (body.w.saturating_sub(16)) / 3;
                for (i, &name) in presets.iter().enumerate() {
                    let pr = Rect {
                        x: body.x + (i as u32) * (pw + 8),
                        y: body.y + 282,
                        w: pw,
                        h: 30,
                    };
                    if contains(pr, x, y) {
                        self.set_device_name(name);
                        return ShellAction::Redraw;
                    }
                }
            }
            1 => {
                for i in 0..SETUP_WIFIS.len() {
                    let row = Rect {
                        x: body.x,
                        y: body.y + 78 + (i as u32) * 52,
                        w: body.w,
                        h: 44,
                    };
                    if contains(row, x, y) {
                        self.setup_wifi_idx = i;
                        self.wifi_on = true;
                        return ShellAction::Redraw;
                    }
                }
                let pass_r = Rect {
                    x: body.x,
                    y: body.y + 246,
                    w: body.w,
                    h: 38,
                };
                if contains(pass_r, x, y) {
                    self.request_osk_for_text_input();
                }
            }
            2 => {
                for i in 0..3u32 {
                    let row = Rect {
                        x: body.x,
                        y: body.y + 84 + i * 58,
                        w: body.w,
                        h: 48,
                    };
                    if contains(row, x, y) {
                        match i {
                            0 => self.setup_esim = !self.setup_esim,
                            1 => self.nearby_enabled = !self.nearby_enabled,
                            2 => {
                                self.nfc_enabled = !self.nfc_enabled;
                                self.nfc_tap_armed = self.nfc_enabled;
                            }
                            _ => {}
                        }
                        return ShellAction::Redraw;
                    }
                }
            }
            3 => {
                let compact = body.w < 420;
                let pin_w = if compact { body.w } else { body.w * 56 / 100 };
                let kw = (pin_w.saturating_sub(16)) / 3;
                let kh = 34u32;
                let keys: [u8; 12] = [
                    b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'C', b'0', 0x08,
                ];
                for (i, &ch) in keys.iter().enumerate() {
                    let r = (i / 3) as u32;
                    let c = (i % 3) as u32;
                    let kr = Rect {
                        x: body.x + c * (kw + 8),
                        y: body.y + 140 + r * (kh + 6),
                        w: kw,
                        h: kh,
                    };
                    if contains(kr, x, y) {
                        if ch == b'C' {
                            self.setup_pin_stage = 0;
                            self.setup_pin_buf_len = 0;
                            self.setup_pin_mismatch = false;
                            return ShellAction::Redraw;
                        }
                        if ch == 0x08 {
                            return self.handle_setup_pin_backspace();
                        }
                        return self.handle_setup_pin_digit(ch);
                    }
                }
                if !compact {
                    let fp_card = Rect {
                        x: body.x + pin_w + 16,
                        y: body.y + 88,
                        w: body.w.saturating_sub(pin_w + 16),
                        h: 206,
                    };
                    if contains(fp_card, x, y) {
                        self.fp_progress = if self.fp_progress >= 100 {
                            25
                        } else {
                            (self.fp_progress + 25).min(100)
                        };
                        return ShellAction::Redraw;
                    }
                }
            }
            _ => {}
        }
        ShellAction::Redraw
    }
}
