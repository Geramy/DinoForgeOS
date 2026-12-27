//! First-Boot Setup Wizard (OOBE) state machine, geometry, touch handling, and rendering.

use crate::UiFrame;
use crate::layout::Rect;
use crate::phone::render::{draw_button, draw_option_card};
use crate::phone::{
    DEFAULT_WIFI_NETWORKS, DirtyRect, PIN_LENGTH, PhoneAction, PhoneApp, PhoneLanguage,
    PhoneSession, SimMode, rect_contains,
};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, LoomGfxCmd};

/// First-Boot Setup Wizard (OOBE) state machine steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobeStep {
    Welcome,
    Language,
    WifiSetup,
    CellularSetup,
    SecuritySetup,
    Complete,
}

impl PhoneSession {
    /// Primary action button rect for all OOBE wizard screens (non-overlapping with OSK).
    pub fn oobe_primary_button_rect(&self) -> Rect {
        let content = self.content_rect();
        let pad_x = (self.width / 12).clamp(16, 120);
        let btn_w = self.width.saturating_sub(pad_x * 2);
        let btn_h = ((content.h as u64 * 8) / 100).clamp(32, 190) as u32;
        let y = match self.oobe_step {
            OobeStep::WifiSetup | OobeStep::SecuritySetup => {
                let kb = self.keyboard_rect();
                kb.y.saturating_sub(btn_h + (content.h / 45).max(8))
            }
            _ => content.y + ((content.h as u64 * 78) / 100) as u32,
        };
        Rect {
            x: pad_x,
            y,
            w: btn_w,
            h: btn_h,
        }
    }

    /// Option card rect (`idx` in `0..2`) used on `Language` and `CellularSetup` OOBE screens.
    pub fn oobe_option_rect(&self, idx: usize) -> Rect {
        let ws = self.workspace_rect();
        let pad_x = (ws.w / 12).clamp(16, 120);
        let card_w = ws.w.saturating_sub(pad_x * 2);
        let card_h = ((ws.h as u64 * 12) / 100).clamp(36, 280) as u32;
        let gap = ((ws.h as u64 * 3) / 100).clamp(8, 72) as u32;
        let top_y = ws.y + ((ws.h as u64 * 26) / 100) as u32;
        Rect {
            x: ws.x + pad_x,
            y: top_y + (idx as u32) * (card_h + gap),
            w: card_w,
            h: card_h,
        }
    }

    /// Wi-Fi SSID row rect (`idx` in `0..3`) on `OobeStep::WifiSetup`.
    pub fn oobe_wifi_row_rect(&self, idx: usize) -> Rect {
        let ws = self.workspace_rect();
        let pad_x = (ws.w / 16).clamp(12, 84);
        let row_w = ws.w.saturating_sub(pad_x * 2);
        let row_h = ((ws.h as u64 * 7) / 100).clamp(26, 160) as u32;
        let gap = ((ws.h as u64 * 15) / 1000).clamp(4, 34) as u32;
        let top_y = ws.y + ((ws.h as u64 * 13) / 100) as u32;
        Rect {
            x: ws.x + pad_x,
            y: top_y + (idx as u32) * (row_h + gap),
            w: row_w,
            h: row_h,
        }
    }

    /// Goodix under-display optical fingerprint enrollment pad rect on `OobeStep::SecuritySetup`.
    pub fn oobe_fingerprint_sensor_rect(&self) -> Rect {
        let content = self.content_rect();
        let size = ((content.h as u64 * 17) / 100)
            .min((self.width as u64 * 36) / 100)
            .clamp(48, 360) as u32;
        let y = content.y + ((content.h as u64 * 27) / 100) as u32;
        Rect {
            x: (self.width.saturating_sub(size)) / 2,
            y,
            w: size,
            h: size,
        }
    }

    pub(crate) fn handle_oobe_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        match self.oobe_step {
            OobeStep::Welcome => {
                if rect_contains(self.oobe_primary_button_rect(), x, y) {
                    self.oobe_step = OobeStep::Language;
                    self.sync_keyboard_geometry();
                    self.mark_full_dirty();
                    return PhoneAction::Redraw;
                }
                PhoneAction::None
            }
            OobeStep::Language => {
                let r0 = self.oobe_option_rect(0);
                let r1 = self.oobe_option_rect(1);
                if rect_contains(r0, x, y) {
                    self.language = PhoneLanguage::English;
                    self.mark_dirty(DirtyRect::from_rect(r0).union(DirtyRect::from_rect(r1)));
                    return PhoneAction::Redraw;
                }
                if rect_contains(r1, x, y) {
                    self.language = PhoneLanguage::Espanol;
                    self.mark_dirty(DirtyRect::from_rect(r0).union(DirtyRect::from_rect(r1)));
                    return PhoneAction::Redraw;
                }
                if rect_contains(self.oobe_primary_button_rect(), x, y) {
                    self.oobe_step = OobeStep::WifiSetup;
                    self.sync_keyboard_geometry();
                    self.mark_full_dirty();
                    return PhoneAction::Redraw;
                }
                PhoneAction::None
            }
            OobeStep::WifiSetup => {
                for i in 0..DEFAULT_WIFI_NETWORKS.len() {
                    let row = self.oobe_wifi_row_rect(i);
                    if rect_contains(row, x, y) {
                        self.selected_wifi_idx = i;
                        self.mark_dirty(DirtyRect::from_rect(row));
                        return PhoneAction::Redraw;
                    }
                }
                if rect_contains(self.oobe_primary_button_rect(), x, y) {
                    return self.complete_wifi_step();
                }
                if self.is_osk_shown()
                    && let Some(key) = self.keyboard.hit_test(x, y)
                {
                    return self.handle_osk_key(key);
                }
                PhoneAction::None
            }
            OobeStep::CellularSetup => {
                let r0 = self.oobe_option_rect(0);
                let r1 = self.oobe_option_rect(1);
                if rect_contains(r0, x, y) {
                    self.sim_mode = SimMode::PhysicalSim;
                    self.status.signal_bars = 5;
                    self.mark_dirty(DirtyRect::from_rect(r0).union(DirtyRect::from_rect(r1)));
                    return PhoneAction::Redraw;
                }
                if rect_contains(r1, x, y) {
                    self.sim_mode = SimMode::Esim;
                    self.status.signal_bars = 5;
                    self.mark_dirty(DirtyRect::from_rect(r0).union(DirtyRect::from_rect(r1)));
                    return PhoneAction::Redraw;
                }
                if rect_contains(self.oobe_primary_button_rect(), x, y) {
                    self.cellular_active = true;
                    self.status.signal_bars = 5;
                    self.oobe_step = OobeStep::SecuritySetup;
                    self.sync_keyboard_geometry();
                    self.mark_full_dirty();
                    return PhoneAction::ActivateCellular(self.sim_mode);
                }
                PhoneAction::None
            }
            OobeStep::SecuritySetup => {
                let fp_rect = self.oobe_fingerprint_sensor_rect();
                if rect_contains(fp_rect, x, y) {
                    self.fingerprint_progress =
                        self.fingerprint_progress.saturating_add(25).min(100);
                    self.mark_dirty(
                        DirtyRect::from_rect(fp_rect)
                            .union(DirtyRect::from_rect(self.oobe_primary_button_rect())),
                    );
                    return PhoneAction::Redraw;
                }
                let primary = self.oobe_primary_button_rect();
                if rect_contains(primary, x, y) {
                    if self.pin_len == PIN_LENGTH && self.fingerprint_progress >= 100 {
                        self.oobe_step = OobeStep::Complete;
                        self.active_app = PhoneApp::Home;
                        self.sync_keyboard_geometry();
                        self.mark_full_dirty();
                        return PhoneAction::OobeCompleted;
                    }
                    self.mark_dirty(DirtyRect::from_rect(primary));
                    return PhoneAction::Redraw;
                }
                if self.is_osk_shown()
                    && let Some(key) = self.keyboard.hit_test(x, y)
                {
                    return self.handle_osk_key(key);
                }
                PhoneAction::None
            }
            OobeStep::Complete => PhoneAction::None,
        }
    }

    pub(crate) fn complete_wifi_step(&mut self) -> PhoneAction<'_> {
        self.status.wifi_connected = true;
        self.oobe_step = OobeStep::CellularSetup;
        self.sync_keyboard_geometry();
        self.mark_full_dirty();
        let ssid = DEFAULT_WIFI_NETWORKS[self.selected_wifi_idx % DEFAULT_WIFI_NETWORKS.len()].ssid;
        let passphrase =
            core::str::from_utf8(&self.wifi_pass_buf[..self.wifi_pass_len]).unwrap_or("");
        PhoneAction::ConnectWifi { ssid, passphrase }
    }

    pub(crate) fn render_oobe<'a>(&'a self, f: &mut UiFrame<'a>) {
        let content = self.content_rect();
        let pad = (self.width / 14).clamp(12, 80);
        let title_y = content.y + ((content.h as u64 * 4) / 100) as u32;

        match self.oobe_step {
            OobeStep::Welcome => {
                let hero = Rect {
                    x: pad,
                    y: content.y + ((content.h as u64 * 16) / 100) as u32,
                    w: self.width.saturating_sub(pad * 2),
                    h: ((content.h as u64 * 46) / 100) as u32,
                };
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_GLASS_PANEL,
                    x: hero.x,
                    y: hero.y,
                    w: hero.w,
                    h: hero.h,
                    radius: 24,
                    color0: 0x0F1C2EE0,
                    color1: 0x64DFDFFF,
                });
                f.push_text(hero.x + 20, hero.y + 30, 0x7BF1A8FF, "DINOFORGE OS MOBILE");
                f.push_text(hero.x + 20, hero.y + 60, 0xFFFFFFFF, "WELCOME TO EDGE 70 FUSION");
                f.push_text(hero.x + 20, hero.y + 90, 0x90E0EFFF, "FIRST-BOOT SETUP WIZARD");
                draw_button(f, self.oobe_primary_button_rect(), 0x2A9D8FF0, "GET STARTED");
            }
            OobeStep::Language => {
                f.push_text(pad, title_y, 0xE0FBFBFF, "STEP 1: SELECT LANGUAGE");
                let en_sel = self.language == PhoneLanguage::English;
                let es_sel = self.language == PhoneLanguage::Espanol;
                draw_option_card(f, self.oobe_option_rect(0), en_sel, "ENGLISH (US)");
                draw_option_card(f, self.oobe_option_rect(1), es_sel, "ESPANOL (ES)");
                let next_lbl = if es_sel { "SIGUIENTE" } else { "NEXT" };
                draw_button(f, self.oobe_primary_button_rect(), 0x2A9D8FF0, next_lbl);
            }
            OobeStep::WifiSetup => {
                f.push_text(pad, title_y, 0xE0FBFBFF, "STEP 2: WI-FI SETUP");
                for (i, net) in DEFAULT_WIFI_NETWORKS.iter().enumerate() {
                    draw_option_card(
                        f,
                        self.oobe_wifi_row_rect(i),
                        i == self.selected_wifi_idx,
                        net.ssid,
                    );
                }
                let pass_y = self.oobe_wifi_row_rect(2).y + self.oobe_wifi_row_rect(2).h + 12;
                let mask = core::str::from_utf8(&self.wifi_pass_mask[..self.wifi_pass_len])
                    .unwrap_or("");
                f.push_text(pad, pass_y, 0x90E0EFFF, "PASS:");
                f.push_text(pad + 48, pass_y, 0xFFFFFFFF, mask);
                draw_button(f, self.oobe_primary_button_rect(), 0x2A9D8FF0, "CONNECT WI-FI");
                if self.is_osk_shown() {
                    self.keyboard.render_into(f);
                }
            }
            OobeStep::CellularSetup => {
                f.push_text(pad, title_y, 0xE0FBFBFF, "STEP 3: 5G CELLULAR SETUP");
                draw_option_card(
                    f,
                    self.oobe_option_rect(0),
                    self.sim_mode == SimMode::PhysicalSim,
                    "SIM 1: PHYSICAL NANO-SIM",
                );
                draw_option_card(
                    f,
                    self.oobe_option_rect(1),
                    self.sim_mode == SimMode::Esim,
                    "ESIM: EMBEDDED 5G PROFILE",
                );
                let sig_y = self.oobe_option_rect(1).y + self.oobe_option_rect(1).h + 20;
                f.push_text(pad, sig_y, 0x7BF1A8FF, "MODEM M7635: 5G NR -78 DBM");
                draw_button(
                    f,
                    self.oobe_primary_button_rect(),
                    0x2A9D8FF0,
                    "ACTIVATE CELLULAR",
                );
            }
            OobeStep::SecuritySetup => {
                f.push_text(pad, title_y, 0xE0FBFBFF, "STEP 4: PIN + FINGERPRINT");
                let pin_box = Rect {
                    x: pad,
                    y: title_y + 24,
                    w: self.width.saturating_sub(pad * 2),
                    h: ((content.h as u64 * 10) / 100).clamp(32, 200) as u32,
                };
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_GLASS_PANEL,
                    x: pin_box.x,
                    y: pin_box.y,
                    w: pin_box.w,
                    h: pin_box.h,
                    radius: 14,
                    color0: 0x101E32E0,
                    color1: 0x90E0EFFF,
                });
                let pin_dots = core::str::from_utf8(&self.pin_mask[..self.pin_len]).unwrap_or("");
                f.push_text(pin_box.x + 14, pin_box.y + 10, 0x90E0EFFF, "6-DIGIT PIN:");
                f.push_text(pin_box.x + 120, pin_box.y + 10, 0xFFFFFFFF, pin_dots);

                let fp = self.oobe_fingerprint_sensor_rect();
                let fp_border = if self.fingerprint_progress >= 100 {
                    0x7BF1A8FF
                } else {
                    0x64DFDFFF
                };
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_GLASS_PANEL,
                    x: fp.x,
                    y: fp.y,
                    w: fp.w,
                    h: fp.h,
                    radius: fp.w / 2,
                    color0: 0x11253CE8,
                    color1: fp_border,
                });
                let fp_status = match self.fingerprint_progress {
                    0 => "GOODIX 0%",
                    1..=25 => "GOODIX 25%",
                    26..=50 => "GOODIX 50%",
                    51..=75 => "GOODIX 75%",
                    _ => "GOODIX 100%",
                };
                f.push_text(fp.x + 8, fp.y + fp.h / 2 - 4, fp_border, fp_status);

                let ready = self.pin_len == PIN_LENGTH && self.fingerprint_progress >= 100;
                draw_button(
                    f,
                    self.oobe_primary_button_rect(),
                    if ready { 0x2DC653F0 } else { 0x2B3A4EE0 },
                    if ready { "FINISH SETUP" } else { "SET PIN & FP" },
                );
                if self.is_osk_shown() {
                    self.keyboard.render_into(f);
                }
            }
            OobeStep::Complete => {}
        }
    }
}
