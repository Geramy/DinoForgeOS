//! Core types, constants, status bar model, and geometry/string helpers for `PhoneSession`.

use crate::layout::Rect;

/// Default portrait width (Motorola Edge 70 Fusion pOLED).
pub const DEFAULT_PHONE_WIDTH: u32 = 1272;
/// Default portrait height (Motorola Edge 70 Fusion pOLED).
pub const DEFAULT_PHONE_HEIGHT: u32 = 2772;
/// Default DPI scale (x100) for Motorola Edge 70 Fusion (`1272px / 3.0 = 424dp`).
pub const EDGE70_DPI_SCALE_X100: u32 = 300;
/// Required PIN length during First-Boot Security Setup.
pub const PIN_LENGTH: usize = 6;

/// Display orientation automatically detected from framebuffer dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    /// Mobile single-column portrait layout (`height >= width`).
    Portrait,
    /// Split-pane / side-dock adaptive landscape layout (`width > height`).
    Landscape,
}

impl Orientation {
    #[inline]
    pub const fn from_dimensions(width: u32, height: u32) -> Self {
        if width > height {
            Self::Landscape
        } else {
            Self::Portrait
        }
    }
}

/// Unified responsive shell form-factor breakpoint computed from density-independent width (`dp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormFactor {
    /// `< 720dp` — Portrait / landscape mobile phone shell.
    Phone,
    /// `720..1200dp` — Split-view + collapsible dock tablet shell.
    Tablet,
    /// `>= 1200dp` — Multi-window workspace + dock + optional touch-activated OSK.
    LaptopDesktop,
}

impl FormFactor {
    #[inline]
    pub const fn from_width_dp(width_dp: u32) -> Self {
        if width_dp < 720 {
            Self::Phone
        } else if width_dp < 1200 {
            Self::Tablet
        } else {
            Self::LaptopDesktop
        }
    }

    #[inline]
    pub const fn from_dimensions(width: u32, _height: u32, dpi_scale_x100: u32) -> Self {
        let scale = if dpi_scale_x100 == 0 {
            100
        } else {
            dpi_scale_x100
        };
        let width_dp = ((width as u64) * 100 / (scale as u64)) as u32;
        Self::from_width_dp(width_dp)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Phone => "PHONE",
            Self::Tablet => "TABLET",
            Self::LaptopDesktop => "DESKTOP",
        }
    }
}

/// Screen damage rectangle used for low-power incremental repaints and 0% idle wakeups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DirtyRect {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    #[inline]
    pub const fn from_rect(r: Rect) -> Self {
        Self {
            x: r.x,
            y: r.y,
            w: r.w,
            h: r.h,
        }
    }

    #[inline]
    pub const fn to_rect(self) -> Rect {
        Rect {
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
        }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    pub const fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = if self.x < other.x { self.x } else { other.x };
        let y0 = if self.y < other.y { self.y } else { other.y };
        let ax1 = self.x.saturating_add(self.w);
        let bx1 = other.x.saturating_add(other.w);
        let x1 = if ax1 > bx1 { ax1 } else { bx1 };
        let ay1 = self.y.saturating_add(self.h);
        let by1 = other.y.saturating_add(other.h);
        let y1 = if ay1 > by1 { ay1 } else { by1 };
        Self {
            x: x0,
            y: y0,
            w: x1.saturating_sub(x0),
            h: y1.saturating_sub(y0),
        }
    }

    pub const fn clamp_to_bounds(self, max_w: u32, max_h: u32) -> Self {
        if self.is_empty() || self.x >= max_w || self.y >= max_h {
            return Self::EMPTY;
        }
        let x1 = self.x.saturating_add(self.w);
        let y1 = self.y.saturating_add(self.h);
        let cx1 = if x1 > max_w { max_w } else { x1 };
        let cy1 = if y1 > max_h { max_h } else { y1 };
        Self {
            x: self.x,
            y: self.y,
            w: cx1.saturating_sub(self.x),
            h: cy1.saturating_sub(self.y),
        }
    }
}

/// Available Wi-Fi networks shown during OOBE Wi-Fi setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiNetwork {
    pub ssid: &'static str,
    pub rssi_dbm: i16,
    pub secured: bool,
}

pub const DEFAULT_WIFI_NETWORKS: [WifiNetwork; 3] = [
    WifiNetwork {
        ssid: "DinoForge-5G",
        rssi_dbm: -52,
        secured: true,
    },
    WifiNetwork {
        ssid: "HomeMesh-WiFi7",
        rssi_dbm: -61,
        secured: true,
    },
    WifiNetwork {
        ssid: "EdgeLab-WPA3",
        rssi_dbm: -68,
        secured: true,
    },
];

/// Supported system languages selectable during OOBE and Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneLanguage {
    English,
    Espanol,
}

impl PhoneLanguage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::English => "ENGLISH",
            Self::Espanol => "ESPANOL",
        }
    }
}

/// Cellular SIM activation mode (Physical nano-SIM vs embedded eSIM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimMode {
    PhysicalSim,
    Esim,
}

impl SimMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PhysicalSim => "PHYSICAL SIM",
            Self::Esim => "ESIM ACTIVE",
        }
    }
}

/// Active screen/application in the Unified OS Shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneApp {
    Home,
    Dialer,
    Camera,
    Messages,
    Terminal,
    Files,
    Security,
    Settings,
}

impl PhoneApp {
    pub const HOME_APPS: [Self; 7] = [
        Self::Dialer,
        Self::Camera,
        Self::Messages,
        Self::Terminal,
        Self::Files,
        Self::Security,
        Self::Settings,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Home => "DINOFORGE OS",
            Self::Dialer => "DIALER",
            Self::Camera => "CAMERA",
            Self::Messages => "MESSAGES",
            Self::Terminal => "TERMINAL",
            Self::Files => "FILES",
            Self::Security => "SECURITY",
            Self::Settings => "SETTINGS",
        }
    }
}

/// Multi-sensor Camera operating modes (Motorola Edge 70 Fusion sensor array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraMode {
    Front32Mp,
    Back50Mp,
    Ultrawide13Mp,
    DualBackFusion,
}

impl CameraMode {
    pub const ALL: [Self; 4] = [
        Self::Front32Mp,
        Self::Back50Mp,
        Self::Ultrawide13Mp,
        Self::DualBackFusion,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Front32Mp => "FRONT 32MP",
            Self::Back50Mp => "BACK 50MP",
            Self::Ultrawide13Mp => "ULTRA 13MP",
            Self::DualBackFusion => "DUAL-BACK",
        }
    }
}

/// High-level semantic action emitted by `PhoneSession` on touch / input events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneAction<'a> {
    None,
    Redraw,
    ConnectWifi { ssid: &'a str, passphrase: &'a str },
    ActivateCellular(SimMode),
    OobeCompleted,
    Dial(&'a str),
    Hangup,
    CapturePhoto { mode: CameraMode, flash: bool },
    SendSms { recipient: &'a str, body: &'a str },
    RunTerminalCommand(&'a str),
    LockDevice,
}

#[inline]
pub(crate) fn rect_contains(r: Rect, x: u32, y: u32) -> bool {
    x >= r.x && x < r.x.saturating_add(r.w) && y >= r.y && y < r.y.saturating_add(r.h)
}

#[inline]
pub(crate) fn rect_center(r: Rect) -> (u32, u32) {
    (r.x + r.w / 2, r.y + r.h / 2)
}
