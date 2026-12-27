//! Frame composition and low-power direct `HardwareSurface` rendering for `PhoneSession`.

use crate::UiFrame;
use crate::layout::Rect;
use crate::phone::{CameraMode, DirtyRect, FormFactor, OobeStep, PhoneApp, PhoneSession};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};
use runtime_loom_gfx::HardwareSurface;

impl PhoneSession {
    /// Composes a zero-allocation `UiFrame` for the current OOBE step or active unified shell view.
    pub fn compose_frame(&self) -> UiFrame<'_> {
        let mut f = UiFrame::new();

        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x060B18FF,
            color1: 0x10293DFF,
        });

        self.render_status_bar(&mut f);

        if let Some(dock) = self.landscape_dock_rect() {
            self.render_side_dock(&mut f, dock);
        }

        if self.oobe_step != OobeStep::Complete {
            self.render_oobe(&mut f);
        } else {
            match self.active_app {
                PhoneApp::Home => self.render_home(&mut f),
                PhoneApp::Dialer => self.render_dialer(&mut f),
                PhoneApp::Camera => self.render_camera(&mut f),
                PhoneApp::Messages => self.render_messages(&mut f),
                PhoneApp::Terminal => self.render_terminal(&mut f),
                PhoneApp::Files => self.render_files(&mut f),
                PhoneApp::Security => self.render_security(&mut f),
                PhoneApp::Settings => self.render_settings(&mut f),
            }
            if let (Some(sec_rect), Some(sec_app)) = (self.secondary_pane_rect(), self.secondary_app)
            {
                self.render_secondary_pane(&mut f, sec_rect, sec_app);
            }
        }

        self.render_home_bar(&mut f);
        f
    }

    /// Renders the current frame unconditionally onto a `loom-gfx` `HardwareSurface`.
    pub fn render_to_surface(&self, surface: &mut HardwareSurface) {
        let frame = self.compose_frame();
        for cmd in frame.cmds() {
            surface.execute_cmd(cmd);
        }
        for t in frame.texts() {
            surface.draw_text(t.x, t.y, t.rgba, t.text);
        }
    }

    /// Low-power damage-tracked render: skips composing and drawing completely when nothing is
    /// dirty (0% idle CPU/GPU wakeups), otherwise paints and returns the consumed `DirtyRect`.
    pub fn render_if_dirty(&mut self, surface: &mut HardwareSurface) -> Option<DirtyRect> {
        let dmg = self.take_damage()?;
        self.render_to_surface(surface);
        Some(dmg)
    }

    fn render_side_dock<'a>(&'a self, f: &mut UiFrame<'a>, dock: Rect) {
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: dock.x,
            y: dock.y,
            w: dock.w,
            h: dock.h,
            radius: 14,
            color0: 0x0B1424E6,
            color1: 0x5BC0BEAA,
        });
        for app in PhoneApp::HOME_APPS {
            if let Some(item) = self.landscape_dock_item_rect(app) {
                let active = self.active_app == app;
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ROUNDED_RECT,
                    x: item.x,
                    y: item.y,
                    w: item.w,
                    h: item.h,
                    radius: 10,
                    color0: if active { 0x2A9D8FE8 } else { 0x16253CE0 },
                    color1: 0,
                });
                let lbl = if self.dock_collapsed {
                    &app.title()[..1]
                } else {
                    app.title()
                };
                f.push_text(
                    item.x + 8,
                    item.y + item.h.saturating_sub(8) / 2,
                    0xFFFFFFFF,
                    lbl,
                );
            }
        }
    }

    fn render_secondary_pane<'a>(&'a self, f: &mut UiFrame<'a>, r: Rect, app: PhoneApp) {
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: r.x,
            y: r.y + 8,
            w: r.w.saturating_sub(8),
            h: r.h.saturating_sub(16),
            radius: 16,
            color0: 0x0D182AE2,
            color1: 0xA0C4FFFF,
        });
        f.push_text(r.x + 14, r.y + 22, 0xA0C4FFFF, app.title());
        f.push_text(r.x + 14, r.y + 46, 0x7BF1A8FF, self.form_factor.label());
    }

    fn render_status_bar<'a>(&'a self, f: &mut UiFrame<'a>) {
        let bar = self.status_bar_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_RECT,
            x: bar.x,
            y: bar.y,
            w: bar.w,
            h: bar.h,
            radius: 0,
            color0: 0x050912E0,
            color1: 0,
        });
        let ty = bar.y + bar.h.saturating_sub(8) / 2;
        let pad = (self.width / 32).clamp(8, 36);
        f.push_text(pad, ty, 0xF1FAEEFF, self.status.clock());
        f.push_text(self.width / 3, ty, 0x7BF1A8FF, self.status.signal_text());
        let wifi_label = if self.status.wifi_connected {
            "WIFI"
        } else {
            "WIFI-"
        };
        f.push_text(self.width / 2 + pad, ty, 0x90E0EFFF, wifi_label);
        let bat = self.status.battery_text();
        let bat_w = (bat.len() as u32).saturating_mul(8);
        f.push_text(
            self.width.saturating_sub(bat_w + pad),
            ty,
            if self.status.charging_68w {
                0xFFD166FF
            } else {
                0xE0FBFBFF
            },
            bat,
        );
    }

    fn render_home_bar<'a>(&'a self, f: &mut UiFrame<'a>) {
        let bar = self.home_bar_rect();
        let pill_w = (self.width * 34) / 100;
        let pill_h = (bar.h / 4).clamp(4, 14);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: (self.width.saturating_sub(pill_w)) / 2,
            y: bar.y + bar.h.saturating_sub(pill_h) / 2,
            w: pill_w,
            h: pill_h,
            radius: pill_h / 2,
            color0: 0xE0FBFBCC,
            color1: 0,
        });
    }

    fn render_home<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_dialer<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_camera<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_messages<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_terminal<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_files<'a>(&'a self, f: &mut UiFrame<'a>) {
        let ws = self.workspace_rect();
        let pad = (ws.w / 16).clamp(12, 72);
        f.push_text(ws.x + pad, ws.y + 18, 0x64DFDFFF, "DINOFS FILE BROWSER");
        for i in 0..self.file_count {
            let row = self.oobe_wifi_row_rect(i);
            let name = core::str::from_utf8(&self.files[i][..self.file_lens[i]]).unwrap_or("");
            draw_option_card(f, row, i == self.selected_file_idx, name);
        }
    }

    fn render_security<'a>(&'a self, f: &mut UiFrame<'a>) {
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

    fn render_settings<'a>(&'a self, f: &mut UiFrame<'a>) {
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
