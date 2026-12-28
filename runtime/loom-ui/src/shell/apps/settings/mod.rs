//! Adaptive Master-Detail System Settings (`Desktop` / `Tablet` Sidebar + `Phone` Drill-Down).
//!
//! Organized into 8 complete OS settings modules:
//! - `Network` — Wi-Fi 7, 5G/eSIM, Airplane Mode, VPP Offloads
//! - `Connected` — NFC Tap-to-Pay, Nearby BLE/UWB/Wi-Fi Aware, USB4/TB5
//! - `Display` — Brightness, Volume, Refresh Rate (60/120/144Hz), Liquid Glass, Language
//! - `Security` — Lock Screen PIN, Auto-Lock, Fingerprint, 4-Class FBE, Live Attestation, Privacy Kill Switches
//! - `Apps` — Installed Apps, Static ELF Audit Badges, Live Permission Revoke (`perm::revoke_app`)
//! - `Users` — Multi-User FBE Profiles (`uid=1000` Admin, Guest, Add Profile)
//! - `Battery` — 68W TurboPower Telemetry, 4-Way Power Profile, PMIC Thermal Guard
//! - `About` — Dynamic About Phone/Tablet/Computer hardware, GPU ISA, FBE chip, DinoFS v3 info

pub mod apps_users_about;
pub mod display_battery;
pub mod network_connected;
pub mod security_privacy;

use crate::elements::primitives::{contains, draw_card, draw_pill};
use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellAction, ShellMode};
use runtime_abi::syscall::{
    GFX_OP_ICON, ICON_BACK, ICON_BATTERY, ICON_BOLT, ICON_BROWSER, ICON_DINO, ICON_LOCK,
    ICON_MONITOR, ICON_NEARBY, ICON_SETTINGS, ICON_WIFI, LoomGfxCmd,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsCategory {
    Network,
    Connected,
    Display,
    Security,
    Apps,
    Users,
    Battery,
    About,
}

impl SettingsCategory {
    pub const ALL: [Self; 8] = [
        Self::Network,
        Self::Connected,
        Self::Display,
        Self::Security,
        Self::Apps,
        Self::Users,
        Self::Battery,
        Self::About,
    ];

    pub const fn label(self, mode: ShellMode) -> &'static str {
        match self {
            Self::Network => "Network & Wi-Fi",
            Self::Connected => "NFC & Nearby",
            Self::Display => "Display & Sound",
            Self::Security => "Security & Privacy",
            Self::Apps => "Apps & Perms",
            Self::Users => "Users & Profiles",
            Self::Battery => "Battery & Power",
            Self::About => match mode {
                ShellMode::Phone => "About Phone",
                ShellMode::Tablet => "About Tablet",
                ShellMode::Desktop => "About Device",
            },
        }
    }

    pub const fn icon_id(self) -> u32 {
        match self {
            Self::Network => ICON_WIFI,
            Self::Connected => ICON_NEARBY,
            Self::Display => ICON_MONITOR,
            Self::Security => ICON_LOCK,
            Self::Apps => ICON_BROWSER,
            Self::Users => ICON_SETTINGS,
            Self::Battery => ICON_BATTERY,
            Self::About => ICON_DINO,
        }
    }

    pub const fn accent(self) -> u32 {
        match self {
            Self::Network => 0x38BDF8FF,
            Self::Connected => 0x2DD4BFFF,
            Self::Display => 0x60A5FAFF,
            Self::Security => 0xA78BFAFF,
            Self::Apps => 0xFB923CFF,
            Self::Users => 0x34D399FF,
            Self::Battery => 0xFBBF24FF,
            Self::About => 0x7DD3FCFF,
        }
    }
}

/// Auto-lock inactivity timeout options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoLockTimeout {
    Sec30,
    Min1,
    Min5,
    Never,
}

impl AutoLockTimeout {
    pub const ALL: [Self; 4] = [Self::Sec30, Self::Min1, Self::Min5, Self::Never];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Sec30 => "30s",
            Self::Min1 => "1m",
            Self::Min5 => "5m",
            Self::Never => "Never",
        }
    }
}

/// Installed app permission record displayed in `Settings -> Apps & Permissions`.
#[derive(Debug, Clone, Copy)]
pub struct AppPermEntry {
    pub app_id: &'static str,
    pub name: &'static str,
    pub audit_caps: &'static str,
    pub granted: bool,
}

pub const DEFAULT_APP_PERMS: [AppPermEntry; 6] = [
    AppPermEntry {
        app_id: "firefox",
        name: "Firefox Browser",
        audit_caps: "NET · GPU · AUDIO",
        granted: true,
    },
    AppPermEntry {
        app_id: "camera",
        name: "Spectra Camera",
        audit_caps: "CAM · MIC · FS",
        granted: true,
    },
    AppPermEntry {
        app_id: "nearby",
        name: "Nearby & DinoPay",
        audit_caps: "NFC · BLE · UWB",
        granted: true,
    },
    AppPermEntry {
        app_id: "terminal",
        name: "Terminal Shell",
        audit_caps: "FS · NET · PROC",
        granted: true,
    },
    AppPermEntry {
        app_id: "messages",
        name: "5G Messages",
        audit_caps: "MODEM · CONTACTS",
        granted: true,
    },
    AppPermEntry {
        app_id: "apps/demo/app",
        name: "Demo Sandbox App",
        audit_caps: "PATH(apps/demo/)",
        granted: true,
    },
];

/// Multi-user FBE profile slot (`config/users.toml` + per-user Class C/A keys).
#[derive(Debug, Clone, Copy)]
pub struct UserProfileEntry {
    pub uid: u16,
    pub name: &'static str,
    pub role: &'static str,
    pub active: bool,
}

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
                if self.installed_app_count > 0 {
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
            // Desktop / Tablet: Master-Detail Liquid Glass Category Sidebar + Detail Pane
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
            // Native Portrait Phone: Full-width Category List with live subtitles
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
            // Native Portrait Phone: Drill-down Detail Subpage with Back pill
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

    fn draw_settings_detail<'a>(&'a self, f: &mut ModernFrame<'a>, d: Rect) {
        // Section header bar
        f.push_text(
            d.x,
            d.y,
            0xF8FAFCFF,
            16,
            true,
            self.settings_category.label(self.mode),
        );
        let content = Rect {
            x: d.x,
            y: d.y + 28,
            w: d.w,
            h: d.h.saturating_sub(28),
        };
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
            let content = Rect {
                x: body.x + side_w + 14,
                y: body.y + 28,
                w: body.w.saturating_sub(side_w + 14),
                h: body.h.saturating_sub(28),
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
