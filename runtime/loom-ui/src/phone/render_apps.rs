//! Per-application UI rendering and button/card primitives for `PhoneSession`.

use crate::UiFrame;
use crate::layout::Rect;
use crate::phone::{CameraMode, FormFactor, PhoneApp, PhoneSession};
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, GFX_OP_ROUNDED_RECT, LoomGfxCmd};

impl PhoneSession {
    pub(crate) fn render_home<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 18).clamp(12, 72);
        f.push_text(
            ws.x + pad,
            ws.y + ((ws.h as u64 * 4) / 100) as u32,
            0xE0FBFBFF,
            match self.form_factor {
                FormFactor::Phone => "DINOFORGE MOBILE HOME",
                FormFactor::Tablet => "DINOFORGE TABLET HOME",
                FormFactor::LaptopDesktop => "DINOFORGE DESKTOP WORKSPACE",
            },
        );

        for app in PhoneApp::HOME_APPS {
            if let Some(tile) = self.home_tile_rect(app) {
                let border = match app {
                    PhoneApp::Dialer => 0x7BF1A8FF,
                    PhoneApp::Camera => 0xFFD166FF,
                    PhoneApp::Messages => 0x90E0EFFF,
                    PhoneApp::Terminal => 0xA0C4FFFF,
                    PhoneApp::Files => 0x64DFDFFF,
                    PhoneApp::Security => 0xFF9F1CFF,
                    PhoneApp::Settings => 0xBDB2FFFF,
                    PhoneApp::Home => 0xFFFFFFFF,
                };
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_GLASS_PANEL,
                    x: tile.x,
                    y: tile.y,
                    w: tile.w,
                    h: tile.h,
                    radius: 20,
                    color0: 0x111E32DF,
                    color1: border,
                });
                let label = app.title();
                let lw = (label.len() as u32).saturating_mul(8);
                f.push_text(
                    tile.x + tile.w.saturating_sub(lw) / 2,
                    tile.y + tile.h.saturating_sub(8) / 2,
                    0xFFFFFFFF,
                    label,
                );
            }
        }
    }

    pub(crate) fn render_dialer<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 18).clamp(10, 64);
        let disp = Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 5) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h: ((ws.h as u64 * 26) / 100) as u32,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: disp.x,
            y: disp.y,
            w: disp.w,
            h: disp.h,
            radius: 18,
            color0: 0x0F1C2EE4,
            color1: 0x7BF1A8FF,
        });
        f.push_text(
            disp.x + 16,
            disp.y + 16,
            0x7BF1A8FF,
            if self.in_call { "IN CALL 5G VOLTE" } else { "DIALER READY" },
        );
        f.push_text(disp.x + 16, disp.y + 44, 0xFFFFFFFF, self.dial_number());

        let [spk, call, mute] = self.dialer_action_rects();
        draw_button(
            f,
            spk,
            if self.speakerphone { 0x2A9D8FF0 } else { 0x1F2F48E8 },
            if self.speakerphone { "SPK ON" } else { "SPK" },
        );
        draw_button(
            f,
            call,
            if self.in_call { 0xE63946F0 } else { 0x2DC653F0 },
            if self.in_call { "HANGUP" } else { "CALL" },
        );
        draw_button(
            f,
            mute,
            if self.call_muted { 0xF4A261F0 } else { 0x1F2F48E8 },
            if self.call_muted { "MUTED" } else { "MUTE" },
        );

        if self.is_osk_shown() {
            self.keyboard.render_into(f);
        }
    }

    pub(crate) fn render_camera<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 24).clamp(8, 48);
        let vf = Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 3) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h: ((ws.h as u64 * 62) / 100) as u32,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: vf.x,
            y: vf.y,
            w: vf.w,
            h: vf.h,
            radius: 20,
            color0: 0x09101CE8,
            color1: 0xFFD166FF,
        });
        f.push_text(vf.x + 16, vf.y + 18, 0xFFD166FF, "CAMERA VIEWFINDER");
        f.push_text(vf.x + 16, vf.y + 42, 0xFFFFFFFF, self.camera_mode.label());
        f.push_text(
            vf.x + 16,
            vf.y + 66,
            0x90E0EFFF,
            if self.camera_flash { "FLASH: ON" } else { "FLASH: OFF" },
        );

        for mode in CameraMode::ALL {
            let r = self.camera_mode_rect(mode);
            let active = self.camera_mode == mode;
            draw_button(
                f,
                r,
                if active { 0xFFD166E8 } else { 0x1A283EE0 },
                mode.label(),
            );
        }

        draw_button(
            f,
            self.camera_flash_rect(),
            if self.camera_flash { 0xF4A261F0 } else { 0x1A283EE0 },
            if self.camera_flash { "FLASH ON" } else { "FLASH" },
        );
        draw_button(f, self.camera_shutter_rect(), 0xF1FAEEF4, "SNAP");
    }

    pub(crate) fn render_messages<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 24).clamp(8, 48);
        f.push_text(ws.x + pad, ws.y + 12, 0x90E0EFFF, "MESSAGES SMS");
        for i in 0..self.sms_count {
            let row = self.oobe_wifi_row_rect(i.min(2));
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: row.x,
                y: row.y,
                w: row.w,
                h: row.h,
                radius: 12,
                color0: 0x14243AE0,
                color1: 0,
            });
            if let Some(txt) = self.sms_inbox_entry(i) {
                f.push_text(row.x + 10, row.y + row.h / 2 - 4, 0xF1FAEEFF, txt);
            }
        }
        let send = self.messages_send_rect();
        f.push_text(ws.x + pad, send.y + send.h / 2 - 4, 0xFFFFFFFF, self.sms_draft());
        draw_button(f, send, 0x2A9D8FF0, "SEND");
        if self.is_osk_shown() {
            self.keyboard.render_into(f);
        }
    }

    pub(crate) fn render_terminal<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 24).clamp(8, 48);
        let box_h = if self.is_osk_shown() {
            ((ws.h as u64 * 52) / 100) as u32
        } else {
            ws.h.saturating_sub(24)
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: ws.x + pad,
            y: ws.y + 12,
            w: ws.w.saturating_sub(pad * 2),
            h: box_h,
            radius: 16,
            color0: 0x0A121EE8,
            color1: 0x5BC0BEFF,
        });
        f.push_text(ws.x + pad + 14, ws.y + 26, 0x7BF1A8FF, "DINOFORGE TERMINAL");
        let out_str = core::str::from_utf8(&self.term_out[..self.term_out_len]).unwrap_or("");
        f.push_text(ws.x + pad + 14, ws.y + 52, 0x90E0EFFF, out_str);
        f.push_text(ws.x + pad + 14, ws.y + 80, 0xFFFFFFFF, self.terminal_command());
        if self.is_osk_shown() {
            self.keyboard.render_into(f);
        }
    }

    pub(crate) fn render_files<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 16).clamp(12, 72);
        f.push_text(ws.x + pad, ws.y + 18, 0x64DFDFFF, "DINOFS FILE BROWSER");
        for i in 0..self.file_count {
            let row = self.oobe_wifi_row_rect(i);
            let name = core::str::from_utf8(&self.files[i][..self.file_lens[i]]).unwrap_or("");
            draw_option_card(f, row, i == self.selected_file_idx, name);
        }
    }

    pub(crate) fn render_security<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 14).clamp(12, 72);
        f.push_text(ws.x + pad, ws.y + 18, 0xFF9F1CFF, "SECURITY & FBE VAULT");
        let card = self.oobe_option_rect(0);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: card.x,
            y: card.y,
            w: card.w,
            h: card.h * 2,
            radius: 18,
            color0: 0x111E30E4,
            color1: 0x7BF1A8FF,
        });
        f.push_text(card.x + 16, card.y + 18, 0x7BF1A8FF, "FBE CLASS D S C A ACTIVE");
        f.push_text(
            card.x + 16,
            card.y + 44,
            0xE0FBFBFF,
            if self.fingerprint_progress >= 100 {
                "GOODIX FP: ENROLLED"
            } else {
                "GOODIX FP: PENDING"
            },
        );
        f.push_text(
            card.x + 16,
            card.y + 70,
            0x90E0EFFF,
            if self.locked { "VAULT: LOCKED" } else { "VAULT: UNLOCKED" },
        );
        draw_button(f, self.security_lock_rect(), 0xE63946F0, "LOCK VAULT");
    }

    pub(crate) fn render_settings<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 14).clamp(12, 72);
        f.push_text(ws.x + pad, ws.y + 18, 0xBDB2FFFF, "SYSTEM SETTINGS");
        draw_option_card(f, self.settings_row_rect(0), true, self.language.label());
        draw_option_card(
            f,
            self.settings_row_rect(1),
            self.status.wifi_connected,
            self.selected_wifi().ssid,
        );
        draw_option_card(
            f,
            self.settings_row_rect(2),
            self.status.charging_68w,
            if self.status.charging_68w {
                "68W TURBOPOWER: ON"
            } else {
                "68W TURBOPOWER: OFF"
            },
        );
    }
}

pub(crate) fn draw_button<'a>(f: &mut UiFrame<'a>, r: Rect, bg: u32, label: &'static str) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_ROUNDED_RECT,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 16,
        color0: bg,
        color1: 0,
    });
    let lw = (label.len() as u32).saturating_mul(8);
    let tx = r.x + r.w.saturating_sub(lw) / 2;
    let ty = r.y + r.h.saturating_sub(8) / 2;
    f.push_text(tx, ty, 0xFFFFFFFF, label);
}

pub(crate) fn draw_option_card<'a>(f: &mut UiFrame<'a>, r: Rect, selected: bool, label: &'a str) {
    f.push_cmd(LoomGfxCmd {
        op: GFX_OP_GLASS_PANEL,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 16,
        color0: if selected { 0x19344EE8 } else { 0x101A2AD8 },
        color1: if selected { 0x7BF1A8FF } else { 0x4A607AA0 },
    });
    f.push_text(r.x + 16, r.y + r.h.saturating_sub(8) / 2, 0xFFFFFFFF, label);
}
