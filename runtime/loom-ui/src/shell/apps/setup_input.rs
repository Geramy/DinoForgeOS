use crate::elements::primitives::contains;
use crate::layout::Rect;
use crate::phone::PhoneLanguage;
use crate::shell::{
    DIRTY_DOCK, DIRTY_TOPBAR, DinoShell, SETUP_WIFIS, ShellAction, ShellApp, ShellMode,
};

impl DinoShell {
    pub(crate) fn handle_setup_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let foot_y = body.y + body.h.saturating_sub(44);
        let back_r = Rect { x: body.x, y: foot_y, w: 96, h: 36 };
        let next_r = Rect { x: body.x + body.w.saturating_sub(148), y: foot_y, w: 148, h: 36 };
        if self.setup_step > 0 && contains(back_r, x, y) {
            self.ssh_input_focused = false;
            self.setup_step -= 1;
            return ShellAction::Redraw;
        }
        if contains(next_r, x, y) {
            self.ssh_input_focused = false;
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
                let name_box = Rect { x: body.x, y: body.y + 238, w: body.w, h: 36 };
                if contains(name_box, x, y) {
                    self.request_osk_for_text_input();
                    return ShellAction::Redraw;
                }
                let presets = ["DinoForge Edge 70", "DinoForge Pro", "La Paz Mobile"];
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
                let pass_r = Rect { x: body.x, y: body.y + 246, w: body.w, h: 38 };
                if contains(pass_r, x, y) {
                    self.request_osk_for_text_input();
                }
            }
            2 => {
                for i in 0..3u32 {
                    let row = Rect { x: body.x, y: body.y + 84 + i * 58, w: body.w, h: 48 };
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
                        self.ssh_input_focused = false;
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
                        h: 120,
                    };
                    if contains(fp_card, x, y) {
                        self.ssh_input_focused = false;
                        self.fp_progress = if self.fp_progress >= 100 {
                            25
                        } else {
                            (self.fp_progress + 25).min(100)
                        };
                        return ShellAction::Redraw;
                    }
                }
                let ssh_card = if !compact {
                    Rect {
                        x: body.x + pin_w + 16,
                        y: body.y + 216,
                        w: body.w.saturating_sub(pin_w + 16),
                        h: 138,
                    }
                } else {
                    Rect { x: body.x, y: body.y + 306, w: body.w, h: 126 }
                };
                if contains(ssh_card, x, y) {
                    let mw = (ssh_card.w.saturating_sub(26)) / 2;
                    let m0 = Rect { x: ssh_card.x + 10, y: ssh_card.y + 38, w: mw, h: 24 };
                    let m1 = Rect { x: ssh_card.x + 16 + mw, y: ssh_card.y + 38, w: mw, h: 24 };
                    let key_box = Rect {
                        x: ssh_card.x + 10,
                        y: ssh_card.y + 68,
                        w: ssh_card.w.saturating_sub(20),
                        h: 28,
                    };
                    let header_row = Rect { x: ssh_card.x, y: ssh_card.y, w: ssh_card.w, h: 34 };
                    if contains(key_box, x, y) {
                        self.ssh_input_focused = true;
                        self.request_osk_for_text_input();
                        return ShellAction::Redraw;
                    }
                    self.ssh_input_focused = false;
                    if contains(m0, x, y) {
                        self.ssh_password_auth = false;
                        return ShellAction::ConfigureSsh {
                            enabled: self.ssh_enabled,
                            password_auth: self.ssh_password_auth,
                            pubkey: self.ssh_pubkey_str(),
                        };
                    }
                    if contains(m1, x, y) {
                        self.ssh_password_auth = true;
                        return ShellAction::ConfigureSsh {
                            enabled: self.ssh_enabled,
                            password_auth: self.ssh_password_auth,
                            pubkey: self.ssh_pubkey_str(),
                        };
                    }
                    if contains(header_row, x, y) {
                        self.ssh_enabled = !self.ssh_enabled;
                        self.ssh_service_running = self.ssh_enabled;
                        return ShellAction::ConfigureSsh {
                            enabled: self.ssh_enabled,
                            password_auth: self.ssh_password_auth,
                            pubkey: self.ssh_pubkey_str(),
                        };
                    }
                    return ShellAction::Redraw;
                }
            }
            _ => {}
        }
        ShellAction::Redraw
    }
}
