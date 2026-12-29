//! Frame composition and low-power direct `HardwareSurface` rendering for `PhoneSession`.

use crate::UiFrame;
use crate::layout::Rect;
use crate::phone::{DirtyRect, OobeStep, PhoneApp, PhoneSession};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};
use runtime_loom_gfx::HardwareSurface;

pub(crate) use crate::phone::render_apps::{draw_button, draw_option_card};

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
}
