//! Core types and default permission tables for `Settings`.

use crate::shell::ShellMode;
use runtime_abi::syscall::{
    ICON_BATTERY, ICON_BROWSER, ICON_DINO, ICON_LOCK, ICON_MONITOR, ICON_NEARBY, ICON_SETTINGS,
    ICON_WIFI,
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
