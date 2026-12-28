//! Settings -> Apps & Permissions (`grants.db` + Static ELF Audit + `perm::revoke_app`),
//! Users & Profiles (`config/users.toml` + isolated Class C/A FBE accounts), and About Device.

use crate::elements::primitives::{contains, draw_button, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction, ShellApp, ShellMode};
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

impl DinoShell {
    // -------------------------------------------------------------------------
    // 1. Apps & Permissions (`perm::revoke_app` live integration + Discovered Apps)
    // -------------------------------------------------------------------------
    pub(crate) fn draw_settings_apps<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        f.push_text(
            r.x + 2,
            r.y,
            0x94A3B8FF,
            12,
            false,
            "Static ELF Audit + Encrypted Permission Grants (grants.db)",
        );
        let has_dyn = self.installed_app_count > 0;
        let row_step: u32 = if has_dyn { 42 } else { 52 };
        let row_h: u32 = if has_dyn { 36 } else { 44 };
        let mut cursor_y = r.y + 22;

        for i in 0..self.app_perms.len() {
            let entry = &self.app_perms[i];
            let row = Rect {
                x: r.x,
                y: cursor_y,
                w: r.w,
                h: row_h,
            };
            if row.y + row.h > r.y + r.h {
                break;
            }
            draw_card(f, row, 12, 0x111C34DC, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: row.x + 12,
                y: row.y + (row.h.saturating_sub(10)) / 2,
                w: 10,
                h: 10,
                radius: 0,
                color0: if entry.granted { 0x34D399FF } else { 0xFB7185FF },
                color1: 0,
            });
            f.push_text(
                row.x + 30,
                row.y + if has_dyn { 4 } else { 6 },
                0xF8FAFCFF,
                if has_dyn { 13 } else { 14 },
                true,
                entry.name,
            );
            f.push_text(
                row.x + 30,
                row.y + if has_dyn { 19 } else { 24 },
                0x94A3B8FF,
                12,
                false,
                entry.audit_caps,
            );

            let btn = Rect {
                x: row.x + row.w.saturating_sub(86),
                y: row.y + (row.h.saturating_sub(26)) / 2,
                w: 76,
                h: 26,
            };
            draw_pill(
                f,
                btn,
                10,
                if entry.granted { 0xFB718538 } else { 0x34D39938 },
                if entry.granted { 0xFDA4AFFF } else { 0x6EE7B7FF },
                12,
                true,
                if entry.granted { "Revoke" } else { "Allow" },
            );
            cursor_y += row_step;
        }

        if has_dyn && cursor_y + 18 <= r.y + r.h {
            f.push_text(
                r.x + 2,
                cursor_y,
                0x7DD3FCFF,
                12,
                true,
                "Discovered Installed Apps (ELF64 + manifest.toml)",
            );
            cursor_y += 18;
            for i in 0..self.installed_app_count {
                let slot = &self.installed_apps[i];
                let row = Rect {
                    x: r.x,
                    y: cursor_y,
                    w: r.w,
                    h: 40,
                };
                if row.y + row.h > r.y + r.h {
                    break;
                }
                draw_card(f, row, 12, 0x13223EE0, 0);
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_CIRCLE,
                    x: row.x + 12,
                    y: row.y + 15,
                    w: 10,
                    h: 10,
                    radius: 0,
                    color0: if slot.granted {
                        slot.accent_rgba
                    } else {
                        0xFB7185FF
                    },
                    color1: 0,
                });
                f.push_text(row.x + 30, row.y + 4, 0xF8FAFCFF, 13, true, slot.title_str());
                f.push_text(
                    row.x + 30,
                    row.y + 22,
                    0x94A3B8FF,
                    12,
                    false,
                    slot.audit_caps_str(),
                );

                // Publisher badge to the left of the Revoke/Allow pill
                if row.w >= 280 {
                    let pub_r = Rect {
                        x: row.x + row.w.saturating_sub(200),
                        y: row.y + 9,
                        w: 108,
                        h: 22,
                    };
                    draw_pill(
                        f,
                        pub_r,
                        9,
                        0x38BDF824,
                        0x7DD3FCFF,
                        12,
                        false,
                        slot.publisher_str(),
                    );
                }

                let btn = Rect {
                    x: row.x + row.w.saturating_sub(86),
                    y: row.y + 7,
                    w: 76,
                    h: 26,
                };
                draw_pill(
                    f,
                    btn,
                    10,
                    if slot.granted { 0xFB718538 } else { 0x34D39938 },
                    if slot.granted { 0xFDA4AFFF } else { 0x6EE7B7FF },
                    12,
                    true,
                    if slot.granted { "Revoke" } else { "Allow" },
                );
                cursor_y += 44;
            }
        }
    }

    pub(crate) fn click_settings_apps(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let has_dyn = self.installed_app_count > 0;
        let row_step: u32 = if has_dyn { 42 } else { 52 };
        let row_h: u32 = if has_dyn { 36 } else { 44 };
        let mut cursor_y = r.y + 22;

        for i in 0..self.app_perms.len() {
            let row = Rect {
                x: r.x,
                y: cursor_y,
                w: r.w,
                h: row_h,
            };
            let btn = Rect {
                x: row.x + row.w.saturating_sub(86),
                y: row.y + (row.h.saturating_sub(26)) / 2,
                w: 76,
                h: 26,
            };
            if contains(btn, x, y) || contains(row, x, y) {
                self.app_perms[i].granted = !self.app_perms[i].granted;
                if !self.app_perms[i].granted {
                    return ShellAction::RevokeAppPerm(self.app_perms[i].app_id);
                }
                return ShellAction::Redraw;
            }
            cursor_y += row_step;
        }

        if has_dyn {
            cursor_y += 18;
            for i in 0..self.installed_app_count {
                let row = Rect {
                    x: r.x,
                    y: cursor_y,
                    w: r.w,
                    h: 40,
                };
                if row.y + row.h > r.y + r.h {
                    break;
                }
                if contains(row, x, y) {
                    self.installed_apps[i].granted = !self.installed_apps[i].granted;
                    if !self.installed_apps[i].granted {
                        return ShellAction::RevokeAppPerm(self.installed_apps[i].id_str());
                    }
                    return ShellAction::Redraw;
                }
                cursor_y += 44;
            }
        }
        ShellAction::Redraw
    }

    // -------------------------------------------------------------------------
    // 2. Users & Profiles (Isolated 4-Class FBE Multi-User Accounts)
    // -------------------------------------------------------------------------
    pub(crate) fn draw_settings_users<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        f.push_text(
            r.x + 2,
            r.y,
            0x94A3B8FF,
            12,
            false,
            "Each user owns isolated Class-C (AFU) & Class-A Vault keys.",
        );
        for i in 0..self.user_profile_count {
            let u = &self.user_profiles[i];
            let active = i == self.active_user_idx;
            let row = Rect {
                x: r.x,
                y: r.y + 24 + (i as u32) * 62,
                w: r.w,
                h: 54,
            };
            if row.y + row.h > r.y + r.h.saturating_sub(54) {
                break;
            }
            draw_card(f, row, 14, if active { 0x162E4AE4 } else { 0x111C34DC }, 0);
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_CIRCLE,
                x: row.x + 12,
                y: row.y + 11,
                w: 32,
                h: 32,
                radius: 0,
                color0: if active { 0x38BDF8FF } else { 0x475569FF },
                color1: if active { 0x2563EBFF } else { 0x1E293BFF },
            });
            f.push_text(row.x + 54, row.y + 9, 0xF8FAFCFF, 14, true, u.name);
            f.push_text(row.x + 54, row.y + 29, 0x94A3B8FF, 12, false, u.role);

            let badge = Rect {
                x: row.x + row.w.saturating_sub(92),
                y: row.y + 13,
                w: 80,
                h: 28,
            };
            draw_pill(
                f,
                badge,
                10,
                if active { 0x34D39938 } else { 0x38BDF830 },
                if active { 0x34D399FF } else { 0x7DD3FCFF },
                12,
                true,
                if active { "Active" } else { "Switch" },
            );
        }

        let add_btn = Rect {
            x: r.x,
            y: r.y + r.h.saturating_sub(42),
            w: r.w,
            h: 38,
        };
        draw_button(
            f,
            add_btn,
            12,
            if self.user_profile_count < self.user_profiles.len() {
                0x38BDF8E8
            } else {
                0x1E293BD0
            },
            if self.user_profile_count < self.user_profiles.len() {
                0x2563EBE8
            } else {
                0x142036D0
            },
            0xFFFFFFFF,
            14,
            true,
            if self.user_profile_count < self.user_profiles.len() {
                "+ Add Isolated FBE User Profile"
            } else {
                "All 4 User FBE Slots Provisioned"
            },
        );
    }

    pub(crate) fn click_settings_users(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        for i in 0..self.user_profile_count {
            let row = Rect {
                x: r.x,
                y: r.y + 24 + (i as u32) * 62,
                w: r.w,
                h: 54,
            };
            if contains(row, x, y) {
                self.active_user_idx = i;
                return ShellAction::Redraw;
            }
        }
        let add_btn = Rect {
            x: r.x,
            y: r.y + r.h.saturating_sub(42),
            w: r.w,
            h: 38,
        };
        if contains(add_btn, x, y) && self.user_profile_count < self.user_profiles.len() {
            self.user_profile_count += 1;
            return ShellAction::Redraw;
        }
        ShellAction::Redraw
    }

    // -------------------------------------------------------------------------
    // 3. About Phone / About Tablet / About Device
    // -------------------------------------------------------------------------
    pub(crate) fn draw_settings_about<'a>(&'a self, f: &mut ModernFrame<'a>, r: Rect) {
        let hero = Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 74,
        };
        draw_card(f, hero, 14, 0x0F2744E8, 0x1E1B4BE8);
        f.push_text(hero.x + 14, hero.y + 12, 0xF8FAFCFF, 16, true, self.device_name_str());
        f.push_text(
            hero.x + 14,
            hero.y + 38,
            0x7DD3FCFF,
            12,
            true,
            "DinoForgeOS 2.2 · Pure Rust #![no_std] Modular-Monolithic",
        );

        let form_str = match self.mode {
            ShellMode::Phone => "Smartphone (Native Portrait)",
            ShellMode::Tablet => "Tablet / Touch-Laptop Split",
            ShellMode::Desktop => "Desktop / Workstation",
        };
        let gpu = core::str::from_utf8(&self.gpu_line[..self.gpu_line_len]).unwrap_or("Loom GPU");
        let sec = core::str::from_utf8(&self.sec_chip[..self.sec_chip_len]).unwrap_or("vTPM 2.0");
        let machine = core::str::from_utf8(&self.machine_id[..self.machine_id_len])
            .unwrap_or("qemu-aarch64");

        let specs: [(&str, &str); 6] = [
            ("Machine Profile", machine),
            ("Form Factor", form_str),
            ("GPU Compute", gpu),
            ("Security Root", sec),
            ("Storage & FS", "DinoFS v3 · CoW + AEAD"),
            ("Region / Lang", self.setup_country_name()),
        ];

        let card = Rect {
            x: r.x,
            y: r.y + 86,
            w: r.w,
            h: 230,
        };
        draw_card(f, card, 14, 0x111C34DC, 0);
        let val_x = card.x + if card.w < 340 { 112 } else { 142 };
        for (i, &(k, v)) in specs.iter().enumerate() {
            let ry = card.y + 14 + (i as u32) * 35;
            if ry + 20 > card.y + card.h {
                break;
            }
            f.push_text(card.x + 14, ry, 0x94A3B8FF, 12, false, k);
            f.push_text(val_x, ry, 0xF8FAFCFF, 12, true, v);
        }

        let rename_btn = Rect {
            x: r.x,
            y: r.y + 328,
            w: r.w,
            h: 34,
        };
        if rename_btn.y + rename_btn.h <= r.y + r.h {
            draw_button(
                f,
                rename_btn,
                11,
                0x1E293BE8,
                0x132036E8,
                0x7DD3FCFF,
                12,
                true,
                "Rename Device or Change Region ->",
            );
        }
    }

    pub(crate) fn click_settings_about(&mut self, r: Rect, x: u32, y: u32) -> ShellAction<'_> {
        let rename_btn = Rect {
            x: r.x,
            y: r.y + 328,
            w: r.w,
            h: 34,
        };
        if contains(rename_btn, x, y) {
            self.open_or_focus_app(ShellApp::Setup);
            self.setup_step = 0;
        }
        ShellAction::Redraw
    }
}
