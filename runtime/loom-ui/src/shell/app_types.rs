//! Shell modes, power profiles, app catalog descriptors, windows, and action enums.

use crate::layout::Rect;
use crate::phone::CameraMode;
use crate::shell::apps::settings::permissions_types::GrantManageCmd;
use runtime_abi::syscall::{
    ICON_BROWSER, ICON_CAMERA, ICON_DINO, ICON_FILES, ICON_MESSAGES, ICON_MONITOR, ICON_NEARBY,
    ICON_PHONE, ICON_SECURITY, ICON_SETTINGS, ICON_SETUP, ICON_TERMINAL,
};

/// Active shell presentation mode resolved from the hardware profile at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellMode {
    Desktop,
    Tablet,
    Phone,
}

/// System power profile matching `drivers/power/qcom-pmic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerProfile {
    UltraSaver,
    Balanced,
    Performance,
    MaxTurbo,
}

impl PowerProfile {
    pub const ALL: [Self; 4] = [
        Self::UltraSaver,
        Self::Balanced,
        Self::Performance,
        Self::MaxTurbo,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::UltraSaver => "Saver",
            Self::Balanced => "Balanced",
            Self::Performance => "Perf",
            Self::MaxTurbo => "Turbo",
        }
    }

    pub const fn accent(self) -> u32 {
        match self {
            Self::UltraSaver => 0x34D399FF,
            Self::Balanced => 0x38BDF8FF,
            Self::Performance => 0xFBBF24FF,
            Self::MaxTurbo => 0xFB7185FF,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::UltraSaver => Self::Balanced,
            Self::Balanced => Self::Performance,
            Self::Performance => Self::MaxTurbo,
            Self::MaxTurbo => Self::UltraSaver,
        }
    }
}

/// First-class applications in the DinoForgeOS unified shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellApp {
    Browser,
    Terminal,
    Files,
    Monitor,
    Camera,
    Dialer,
    Messages,
    Nearby,
    Security,
    Settings,
    Setup,
    Store,
}

impl ShellApp {
    pub const DOCK_APPS: [Self; 9] = [
        Self::Browser,
        Self::Terminal,
        Self::Files,
        Self::Monitor,
        Self::Camera,
        Self::Dialer,
        Self::Messages,
        Self::Nearby,
        Self::Settings,
    ];

    pub const ALL_APPS: [Self; 10] = [
        Self::Browser,
        Self::Terminal,
        Self::Files,
        Self::Monitor,
        Self::Camera,
        Self::Dialer,
        Self::Messages,
        Self::Nearby,
        Self::Security,
        Self::Settings,
    ];

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Browser => "Firefox",
            Self::Terminal => "Terminal",
            Self::Files => "Files",
            Self::Monitor => "Studio",
            Self::Camera => "Camera",
            Self::Dialer => "Phone",
            Self::Messages => "Messages",
            Self::Nearby => "Nearby",
            Self::Security => "Security",
            Self::Settings => "Settings",
            Self::Setup => "Setup",
            Self::Store => "Store",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Browser => "Firefox",
            Self::Terminal => "Terminal",
            Self::Files => "Files",
            Self::Monitor => "System Studio",
            Self::Camera => "Camera",
            Self::Dialer => "Phone",
            Self::Messages => "Messages",
            Self::Nearby => "Nearby & Tap Pay",
            Self::Security => "Security",
            Self::Settings => "Settings",
            Self::Setup => "Initial Setup Guide",
            Self::Store => "App Store",
        }
    }

    pub const fn icon_id(self) -> u32 {
        match self {
            Self::Browser => ICON_BROWSER,
            Self::Terminal => ICON_TERMINAL,
            Self::Files => ICON_FILES,
            Self::Monitor => ICON_MONITOR,
            Self::Camera => ICON_CAMERA,
            Self::Dialer => ICON_PHONE,
            Self::Messages => ICON_MESSAGES,
            Self::Nearby => ICON_NEARBY,
            Self::Security => ICON_SECURITY,
            Self::Settings => ICON_SETTINGS,
            Self::Setup => ICON_SETUP,
            Self::Store => ICON_DINO,
        }
    }

    /// Squircle icon 2-stop gradient `(top_rgba, bottom_rgba, icon_primary, icon_accent)`.
    pub const fn squircle_theme(self) -> (u32, u32, u32, u32) {
        match self {
            Self::Browser => (0x312E81FF, 0x1E1B4BFF, 0xFB923CFF, 0x38BDF8FF),
            Self::Terminal => (0x1E293BFF, 0x0B1120FF, 0x34D399FF, 0x38BDF8FF),
            Self::Files => (0x38BDF8FF, 0x2563EBFF, 0xFFFFFFFF, 0xBAE6FDFF),
            Self::Monitor => (0xF59E0BFF, 0xEA580CFF, 0xFFFFFFFF, 0xFEF08AFF),
            Self::Camera => (0x475569FF, 0x1E293BFF, 0xF8FAFCFF, 0x38BDF8FF),
            Self::Dialer => (0x34D399FF, 0x059669FF, 0xFFFFFFFF, 0xA7F3D0FF),
            Self::Messages => (0x2DD4BFFF, 0x0284C7FF, 0xFFFFFFFF, 0x0C4A6EFF),
            Self::Nearby => (0x06B6D4FF, 0x0F766EFF, 0xFFFFFFFF, 0xA5F3FCFF),
            Self::Security => (0x8B5CF6FF, 0x4F46E5FF, 0xFFFFFFFF, 0x34D399FF),
            Self::Settings => (0x64748BFF, 0x334155FF, 0xF8FAFCFF, 0x1E293BFF),
            Self::Setup => (0xEC4899FF, 0x8B5CF6FF, 0xFFFFFFFF, 0xFBCFE8FF),
            Self::Store => (0x0EA5E9FF, 0x2563EBFF, 0xFFFFFFFF, 0x34D399FF),
        }
    }
}

/// Interactive desktop window slot with persistent retained `layer_id` (`2..=11`),
/// minimize state, and saved restore rect for Maximize/Restore (`⤢`).
#[derive(Debug, Clone, Copy)]
pub struct ShellWindow {
    pub app: ShellApp,
    pub rect: Rect,
    pub restore_rect: Rect,
    pub open: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub layer_id: u32,
}

/// Event returned from `DinoShell::handle_event` to `sessiond`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellAction<'a> {
    None,
    /// Only cursor moved -> `<0.05ms` `gfx::move_cursor(x, y)`.
    CursorMoved,
    /// Layer translated / Z-order changed ONLY -> zero-redraw `layer_place` + dirty-rect flush!
    TranslateOnly,
    Redraw,
    SpawnCommand(&'a str),
    LockVault,
    UnlockVault,
    Dial(&'a str),
    Hangup,
    CapturePhoto { mode: CameraMode, flash: bool },
    SendSms { body: &'a str },
    PowerModeChanged(PowerProfile),
    NfcTapPay { last4: &'a str },
    NearbyShare { peer: &'a str },
    CompleteSetup,
    PinConfigured,
    UnlockWithPin(&'a str),
    UnlockBiometric,
    RunAttestation,
    RevokeAppPerm(&'a str),
    FetchUrl(&'a str),
    /// User explicitly approved or denied a kernel `PendingConsentQueue` prompt.
    DecideConsent { req_id: u32, approve: bool },
    /// Launches a dynamically discovered application binary (`exec_path`, e.g. `"/apps/demo/app"`).
    LaunchApp(&'a str),
    /// User closed an external client window via its Liquid Glass `×` traffic light.
    CloseExternalWindow(u32),
    /// User maximized or restored an external client window via its green `+` traffic light.
    ResizeExternalWindow { window_id: u32, width: u32, height: u32 },
    /// User toggled or updated OpenSSH Remote Access (`sshd`) consent, auth mode, or pubkey.
    ConfigureSsh {
        enabled: bool,
        password_auth: bool,
        pubkey: &'a str,
    },
    /// User explicitly clicked Allow, Revoke, or Remove Deny on a `grants.db` record.
    ManageAppGrant(GrantManageCmd),
}

pub(crate) const fn default_window_size(app: ShellApp) -> (u32, u32) {
    match app {
        ShellApp::Browser => (620, 480),
        ShellApp::Dialer => (376, 510),
        ShellApp::Camera => (540, 480),
        ShellApp::Messages => (500, 470),
        ShellApp::Nearby => (540, 490),
        ShellApp::Security => (490, 460),
        ShellApp::Settings => (740, 550),
        ShellApp::Setup => (560, 460),
        ShellApp::Store => (680, 520),
        ShellApp::Files => (560, 460),
        ShellApp::Monitor => (500, 520),
        ShellApp::Terminal => (640, 520),
    }
}
