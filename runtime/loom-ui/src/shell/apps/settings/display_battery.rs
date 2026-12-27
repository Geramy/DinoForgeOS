//! Settings -> Display & Sound + Battery & Power.

use crate::elements::primitives::{
    contains, draw_button, draw_card, draw_pill, draw_progress_bar, draw_toggle_switch,
};
use crate::layout::Rect;
use crate::phone::PhoneLanguage;
use crate::shell::{DIRTY_ALL, DIRTY_TOPBAR, DinoShell, ModernFrame, PowerProfile, ShellAction, ShellApp};

impl DinoShell {
    pub(crate) fn draw_settings_display<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        // Brightness Slider Card
        let bcard = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 62,
        };
        draw_card(f, bcard, 12, 0x111C34DC, 0);
        f.push_text(bcard.x + 14, bcard.y + 10, 0xF1F5F9FF, 12, true, "Display Brightness");
        draw_progress_bar(
            f,
            bcard.x + 14,
            bcard.y + 34,
            bcard.w.saturating_sub(28),
            12,
            self.brightness_pct as u32,
            0x38BDF8FF,
            0xE0F2FEFF,
        );

        // Audio Volume Slider Card
        let vcard = Rect {
            x: r.x,
            y: r.y + 72,
            w: r.w,
            h: 62,
        };
        draw_card(f, vcard, 12, 0x111C34DC, 0);
        f.push_text(vcard.x + 14, vcard.y + 10, 0xF1F5F9FF, 12, true, "Spatial Audio (LPASS)");
        draw_progress_bar(
            f,
            vcard.x + 14,
            vcard.y + 34,
            vcard.w.saturating_sub(28),
            12,
            self.volume_pct as u32,
            0xA78BFAFF,
            0x38BDF8FF,
        );

        // Refresh Rate Selector (60 / 120 / 144 Hz Adaptive)
        f.push_text(r.x + 2, r.y + 146, 0x94A3B8FF, 12, true, "Display Refresh Rate");
        let rates: [(u16, &str); 3] = [(60, "60 Hz"), (120, "120 Hz"), (144, "144 Hz pOLED")];
        let rw = (r.w.saturating_sub(16)) / 3;
        for (i, &(hz, lbl)) in rates.iter().enumerate() {
            let sel = self.refresh_hz == hz;
            let pr = Rect {
                x: r.x + (i as u32) * (rw + 8),
                y: r.y + 166,
                w: rw,
                h: 34,
            };
            draw_pill(
                f,
                pr,
                11,
                if sel { 0x38BDF848 } else { 0x142036D4 },
                if sel { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                sel,
                lbl,
            );
        }

        // Liquid Glass Refraction Accessibility Toggle
        let g_row = Rect {
            x: r.x,
            y: r.y + 210,
            w: r.w,
            h: 38,
        };
        draw_card(f, g_row, 11, 0x111C34DC, 0);
        f.push_text(g_row.x + 14, g_row.y + 11, 0xF1F5F9FF, 14, false, "Liquid Glass Refraction");
        draw_toggle_switch(f, g_row.x + g_row.w.saturating_sub(56), g_row.y + 7, self.glass_blur);

        // On-Screen Touch Keyboard Policy (`Auto` vs `Always Show` even with physical keyboard)
        let k_row = Rect {
            x: r.x,
            y: r.y + 256,
            w: r.w,
            h: 38,
        };
        draw_card(f, k_row, 11, 0x111C34DC, 0);
        f.push_text(
            k_row.x + 14,
            k_row.y + 11,
            0xF1F5F9FF,
            14,
            false,
            "Always Show Touch Keyboard",
        );
        draw_toggle_switch(
            f,
            k_row.x + k_row.w.saturating_sub(56),
            k_row.y + 7,
            self.osk_always_show,
        );

        // System Language Switcher
        let l_row = Rect {
            x: r.x,
            y: r.y + 302,
            w: r.w,
            h: 38,
        };
        draw_card(f, l_row, 11, 0x111C34DC, 0);
        f.push_text(l_row.x + 14, l_row.y + 11, 0xF1F5F9FF, 14, false, "System Language");
        f.push_text(
            l_row.x + l_row.w.saturating_sub(114),
            l_row.y + 12,
            0x38BDF8FF,
            12,
            true,
            self.language.label(),
        );

        let setup_btn = Rect {
            x: r.x,
            y: r.y + 348,
            w: r.w,
            h: 34,
        };
        if setup_btn.y + setup_btn.h <= r.y + r.h + 4 {
            draw_button(
                f,
                setup_btn,
                11,
                0x1E293BE8,
                0x132036E8,
                0x7DD3FCFF,
                12,
                true,
                "Re-run Initial Setup Walkthrough ->",
            );
        }
    }

    pub(crate) fn click_settings_display(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let sw = r.w.saturating_sub(28).max(1);
        let b_track = Rect {
            x: r.x + 14,
            y: r.y + 26,
            w: sw,
            h: 28,
        };
        if contains(b_track, x, y) {
            self.brightness_pct = (((x - b_track.x) * 100) / sw).clamp(15, 100) as u8;
            return ShellAction::Redraw;
        }
        let v_track = Rect {
            x: r.x + 14,
            y: r.y + 98,
            w: sw,
            h: 28,
        };
        if contains(v_track, x, y) {
            self.volume_pct = (((x - v_track.x) * 100) / sw).clamp(0, 100) as u8;
            return ShellAction::Redraw;
        }
        let rates = [60u16, 120, 144];
        let rw = (r.w.saturating_sub(16)) / 3;
        for (i, &hz) in rates.iter().enumerate() {
            let pr = Rect {
                x: r.x + (i as u32) * (rw + 8),
                y: r.y + 166,
                w: rw,
                h: 34,
            };
            if contains(pr, x, y) {
                self.refresh_hz = hz;
                return ShellAction::Redraw;
            }
        }
        let g_row = Rect {
            x: r.x,
            y: r.y + 210,
            w: r.w,
            h: 38,
        };
        if contains(g_row, x, y) {
            self.glass_blur = !self.glass_blur;
            self.dirty_layers = DIRTY_ALL;
            self.full_damage = true;
            return ShellAction::Redraw;
        }
        let k_row = Rect {
            x: r.x,
            y: r.y + 256,
            w: r.w,
            h: 38,
        };
        if contains(k_row, x, y) {
            self.osk_always_show = !self.osk_always_show;
            return ShellAction::Redraw;
        }
        let l_row = Rect {
            x: r.x,
            y: r.y + 302,
            w: r.w,
            h: 38,
        };
        if contains(l_row, x, y) {
            self.language = match self.language {
                PhoneLanguage::English => PhoneLanguage::Espanol,
                PhoneLanguage::Espanol => PhoneLanguage::English,
            };
            return ShellAction::Redraw;
        }
        let setup_btn = Rect {
            x: r.x,
            y: r.y + 348,
            w: r.w,
            h: 34,
        };
        if contains(setup_btn, x, y) {
            self.oobe_fullscreen = true;
            self.setup_step = 0;
            self.dirty_layers = DIRTY_ALL;
            self.full_damage = true;
        }
        ShellAction::Redraw
    }

    pub(crate) fn draw_settings_battery<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let hero = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 112,
        };
        draw_card(f, hero, 16, 0x0E2338E8, 0x0A1728E8);
        f.push_text(hero.x + 16, hero.y + 14, 0x34D399FF, 22, true, "88%");
        f.push_text(
            hero.x + 76,
            hero.y + 18,
            0xF8FAFCFF,
            14,
            true,
            if self.charging {
                "68W TurboPower Charging"
            } else {
                "On Battery · Est. 18h"
            },
        );
        f.push_text(
            hero.x + 16,
            hero.y + 48,
            0x94A3B8FF,
            12,
            false,
            "Qualcomm PMIC GLink · Smart Thermal Guard 31°C",
        );
        draw_progress_bar(
            f,
            hero.x + 16,
            hero.y + 78,
            hero.w.saturating_sub(32),
            12,
            self.battery_pct as u32,
            0x34D399FF,
            0x38BDF8FF,
        );

        // 4-Way System Power Profile Selector
        f.push_text(r.x + 2, r.y + 128, 0xCBD5E1FF, 14, true, "System Power Profile");
        let pw = (r.w.saturating_sub(24)) / 4;
        for (i, &p) in PowerProfile::ALL.iter().enumerate() {
            let active = self.power == p;
            let pr = Rect {
                x: r.x + (i as u32) * (pw + 8),
                y: r.y + 154,
                w: pw,
                h: 44,
            };
            draw_pill(
                f,
                pr,
                12,
                if active {
                    (p.accent() & 0xFFFF_FF00) | 0x4C
                } else {
                    0x142036DC
                },
                if active { 0xFFFFFFFF } else { 0x94A3B8FF },
                12,
                active,
                p.label(),
            );
        }

        // Battery Health & Charging Protection
        let health = Rect {
            x: r.x,
            y: r.y + 214,
            w: r.w,
            h: 92,
        };
        draw_card(f, health, 14, 0x111C34DC, 0);
        f.push_text(health.x + 14, health.y + 12, 0xF8FAFCFF, 14, true, "Battery Health & Limits");
        f.push_text(
            health.x + 14,
            health.y + 38,
            0x34D399FF,
            12,
            true,
            "Design Capacity: 99% · 12 Cycles · 5200 mAh",
        );
        f.push_text(
            health.x + 14,
            health.y + 60,
            0x94A3B8FF,
            12,
            false,
            "Adaptive 80% Overnight Charge Protection Active",
        );
    }

    pub(crate) fn click_settings_battery(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let pw = (r.w.saturating_sub(24)) / 4;
        for (i, &p) in PowerProfile::ALL.iter().enumerate() {
            let pr = Rect {
                x: r.x + (i as u32) * (pw + 8),
                y: r.y + 154,
                w: pw,
                h: 44,
            };
            if contains(pr, x, y) {
                self.power = p;
                self.dirty_layers |= DIRTY_TOPBAR;
                return ShellAction::PowerModeChanged(p);
            }
        }
        let hero = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 112,
        };
        if contains(hero, x, y) {
            self.charging = !self.charging;
            self.dirty_layers |= DIRTY_TOPBAR;
        }
        ShellAction::Redraw
    }
}

#[allow(dead_code)]
const _APP_REF: ShellApp = ShellApp::Settings;
