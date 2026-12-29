//! Settings layout, master-detail navigation, and category click routing for `DinoShell`.

use crate::elements::primitives::{contains, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction};
use runtime_abi::syscall::{GFX_OP_ICON, ICON_BACK, ICON_BOLT, LoomGfxCmd};

use super::{AppsSubTab, SecuritySubTab, SettingsCategory};

impl DinoShell {
    #[inline]
    fn settings_is_expanded(body: Rect) -> bool {
        body.w >= 460
    }

    pub(crate) fn settings_category_subtitle(&self, cat: SettingsCategory) -> &str {
        match cat {
            SettingsCategory::Network => {
                if self.airplane_mode {
                    "Airplane Mode On"
                } else if self.wifi_on {
                    "Wi-Fi 7 · 5G NR"
                } else {
                    "Wi-Fi Off · 5G"
                }
            }
            SettingsCategory::Connected => {
                if self.nfc_enabled && self.nearby_enabled {
                    "NFC Armed · 4 Peers"
                } else {
                    "Radios Customized"
                }
            }
            SettingsCategory::Display => match self.refresh_hz {
                144 => "144 Hz · Liquid Glass",
                120 => "120 Hz · Liquid Glass",
                _ => "60 Hz · Power Save",
            },
            SettingsCategory::Security => {
                if self.pin_configured {
                    "PIN Set · 4-Class FBE"
                } else {
                    "Set PIN · 4-Class FBE"
                }
            }
            SettingsCategory::Apps => {
                if self.live_grants.count > 0 {
                    "Live grants.db · ELF Audit"
                } else if self.installed_app_count > 0 {
                    "Live ELF + Manifest Audit"
                } else {
                    "6 Apps · Static Audit"
                }
            }
            SettingsCategory::Users => self.active_user_profile().name,
            SettingsCategory::Battery => self.power.label(),
            SettingsCategory::About => self.device_name_str(),
        }
    }

    pub(crate) fn draw_settings_body<'a>(&'a self, f: &mut ModernFrame<'a>, body: Rect) {
        if Self::settings_is_expanded(body) {
            let side_w = 178u32;
            let side = Rect {
                x: body.x,
                y: body.y,
                w: side_w,
                h: body.h,
            };
            draw_card(f, side, 14, 0x0A1224D8, 0);

            for (i, &cat) in SettingsCategory::ALL.iter().enumerate() {
                let row = Rect {
                    x: side.x + 8,
                    y: side.y + 8 + (i as u32) * 44,
                    w: side.w.saturating_sub(16),
                    h: 38,
                };
                if row.y + row.h > side.y + side.h {
                    break;
                }
                let sel = self.settings_category == cat;
                if sel {
                    draw_card(f, row, 10, 0x38BDF840, 0);
                }
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ICON,
                    x: row.x + 10,
                    y: row.y + 10,
                    w: 18,
                    h: 18,
                    radius: cat.icon_id(),
                    color0: if sel { cat.accent() } else { 0x94A3B8FF },
                    color1: 0xFFFFFFFF,
                });
                f.push_text(
                    row.x + 34,
                    row.y + 12,
                    if sel { 0xFFFFFFFF } else { 0xCBD5E1FF },
                    12,
                    sel,
                    cat.label(self.mode),
                );
            }

            let detail = Rect {
                x: body.x + side_w + 14,
                y: body.y,
                w: body.w.saturating_sub(side_w + 14),
                h: body.h,
            };
            self.draw_settings_detail(f, detail);
        } else if !self.settings_mobile_detail {
            for (i, &cat) in SettingsCategory::ALL.iter().enumerate() {
                let row = Rect {
                    x: body.x,
                    y: body.y + (i as u32) * 56,
                    w: body.w,
                    h: 48,
                };
                if row.y + row.h > body.y + body.h {
                    break;
                }
                draw_card(f, row, 14, 0x111C34DC, 0);
                f.push_cmd(LoomGfxCmd {
                    op: GFX_OP_ICON,
                    x: row.x + 12,
                    y: row.y + 14,
                    w: 20,
                    h: 20,
                    radius: cat.icon_id(),
                    color0: cat.accent(),
                    color1: 0xFFFFFFFF,
                });
                f.push_text(row.x + 42, row.y + 8, 0xF8FAFCFF, 14, true, cat.label(self.mode));
                f.push_text(
                    row.x + 42,
                    row.y + 26,
                    0x94A3B8FF,
                    12,
                    false,
                    self.settings_category_subtitle(cat),
                );
                f.push_text(row.x + row.w.saturating_sub(22), row.y + 16, 0x64748BFF, 14, true, ">");
            }
        } else {
            let back_r = Rect {
                x: body.x,
                y: body.y,
                w: 96,
                h: 28,
            };
            draw_pill(f, back_r, 12, 0x162440E0, 0x7DD3FCFF, 12, true, "  Categories");
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ICON,
                x: back_r.x + 6,
                y: back_r.y + 6,
                w: 16,
                h: 16,
                radius: ICON_BACK,
                color0: 0x38BDF8FF,
                color1: 0,
            });
            let detail = Rect {
                x: body.x,
                y: body.y + 36,
                w: body.w,
                h: body.h.saturating_sub(36),
            };
            self.draw_settings_detail(f, detail);
        }
    }

    fn subtab_rects(d: Rect) -> (Rect, Rect) {
        let tw = if d.w < 420 { 88 } else { 112 };
        let rx = d.x + d.w;
        (
            Rect { x: rx.saturating_sub(tw * 2 + 6), y: d.y, w: tw, h: 22 },
            Rect { x: rx.saturating_sub(tw), y: d.y, w: tw, h: 22 },
        )
    }

    fn click_header_subtabs(&mut self, detail: Rect, x: u32, y: u32) -> Option<ShellAction<'_>> {
        let (t0, t1) = Self::subtab_rects(detail);
        let (hit0, hit1) = (contains(t0, x, y), contains(t1, x, y));
        if !hit0 && !hit1 {
            return None;
        }
        match self.settings_category {
            SettingsCategory::Security => {
                self.trust.security_tab = if hit0 {
                    SecuritySubTab::VaultAndAccess
                } else {
                    SecuritySubTab::TrustAndPki
                };
                Some(ShellAction::Redraw)
            }
            SettingsCategory::Apps => {
                self.live_grants.sub_tab = if hit0 {
                    AppsSubTab::InstalledApps
                } else {
                    AppsSubTab::LiveGrantsDb
                };
                Some(ShellAction::Redraw)
            }
            _ => None,
        }
    }

    fn draw_settings_detail<'a>(&'a self, f: &mut ModernFrame<'a>, d: Rect) {
        f.push_text(d.x, d.y, 0xF8FAFCFF, 16, true, self.settings_category.label(self.mode));
        if matches!(
            self.settings_category,
            SettingsCategory::Security | SettingsCategory::Apps
        ) {
            let (t0, t1) = Self::subtab_rects(d);
            let (s0, l0, l1, c1) = match self.settings_category {
                SettingsCategory::Security => (
                    self.trust.security_tab == SecuritySubTab::VaultAndAccess,
                    if d.w < 420 { "Vault/SSH" } else { "Lock & SSH" },
                    "Boot & PKI",
                    0xA78BFA48,
                ),
                _ => (
                    self.live_grants.sub_tab == AppsSubTab::InstalledApps,
                    if d.w < 420 { "Apps" } else { "Installed Apps" },
                    "Live grants.db",
                    0x34D39940,
                ),
            };
            draw_pill(f, t0, 8, if s0 { 0x38BDF840 } else { 0x15223CD4 }, if s0 { 0xFFFFFFFF } else { 0x94A3B8FF }, 11, s0, l0);
            draw_pill(f, t1, 8, if !s0 { c1 } else { 0x15223CD4 }, if !s0 { 0xFFFFFFFF } else { 0x94A3B8FF }, 11, !s0, l1);
        }
        let content = Rect { x: d.x, y: d.y + 28, w: d.w, h: d.h.saturating_sub(28) };
        match self.settings_category {
            SettingsCategory::Network => self.draw_settings_network(f, content),
            SettingsCategory::Connected => self.draw_settings_connected(f, content),
            SettingsCategory::Display => self.draw_settings_display(f, content),
            SettingsCategory::Security => self.draw_settings_security(f, content),
            SettingsCategory::Apps => self.draw_settings_apps(f, content),
            SettingsCategory::Users => self.draw_settings_users(f, content),
            SettingsCategory::Battery => self.draw_settings_battery(f, content),
            SettingsCategory::About => self.draw_settings_about(f, content),
        }
    }

    pub(crate) fn handle_settings_click(&mut self, body: Rect, x: u32, y: u32) -> ShellAction<'_> {
        if Self::settings_is_expanded(body) {
            let side_w = 178u32;
            let side = Rect {
                x: body.x,
                y: body.y,
                w: side_w,
                h: body.h,
            };
            if contains(side, x, y) {
                for (i, &cat) in SettingsCategory::ALL.iter().enumerate() {
                    let row = Rect {
                        x: side.x + 8,
                        y: side.y + 8 + (i as u32) * 44,
                        w: side.w.saturating_sub(16),
                        h: 38,
                    };
                    if contains(row, x, y) {
                        self.settings_category = cat;
                        return ShellAction::Redraw;
                    }
                }
                return ShellAction::Redraw;
            }
            let detail = Rect {
                x: body.x + side_w + 14,
                y: body.y,
                w: body.w.saturating_sub(side_w + 14),
                h: body.h,
            };
            if let Some(act) = self.click_header_subtabs(detail, x, y) {
                return act;
            }
            let content = Rect {
                x: detail.x,
                y: detail.y + 28,
                w: detail.w,
                h: detail.h.saturating_sub(28),
            };
            return self.handle_settings_detail_click(content, x, y);
        }

        if !self.settings_mobile_detail {
            for (i, &cat) in SettingsCategory::ALL.iter().enumerate() {
                let row = Rect {
                    x: body.x,
                    y: body.y + (i as u32) * 56,
                    w: body.w,
                    h: 48,
                };
                if contains(row, x, y) {
                    self.settings_category = cat;
                    self.settings_mobile_detail = true;
                    return ShellAction::Redraw;
                }
            }
            return ShellAction::Redraw;
        }

        let back_r = Rect {
            x: body.x,
            y: body.y,
            w: 96,
            h: 28,
        };
        if contains(back_r, x, y) {
            self.settings_mobile_detail = false;
            return ShellAction::Redraw;
        }
        let detail = Rect {
            x: body.x,
            y: body.y + 36,
            w: body.w,
            h: body.h.saturating_sub(36),
        };
        if let Some(act) = self.click_header_subtabs(detail, x, y) {
            return act;
        }
        let content = Rect {
            x: body.x,
            y: body.y + 64,
            w: body.w,
            h: body.h.saturating_sub(64),
        };
        self.handle_settings_detail_click(content, x, y)
    }

    fn handle_settings_detail_click(&mut self, content: Rect, x: u32, y: u32) -> ShellAction<'_> {
        match self.settings_category {
            SettingsCategory::Network => self.click_settings_network(content, x, y),
            SettingsCategory::Connected => self.click_settings_connected(content, x, y),
            SettingsCategory::Display => self.click_settings_display(content, x, y),
            SettingsCategory::Security => self.click_settings_security(content, x, y),
            SettingsCategory::Apps => self.click_settings_apps(content, x, y),
            SettingsCategory::Users => self.click_settings_users(content, x, y),
            SettingsCategory::Battery => self.click_settings_battery(content, x, y),
            SettingsCategory::About => self.click_settings_about(content, x, y),
        }
    }
}

#[allow(dead_code)]
const _ICON_BOLT_REF: u32 = ICON_BOLT;
