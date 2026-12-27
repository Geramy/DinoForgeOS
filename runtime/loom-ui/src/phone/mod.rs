//! Unified Responsive Touch & Desktop OS Shell (`Phone` / `Tablet` / `LaptopDesktop`),
//! Swipe/Glide On-Screen Virtual Touch Keyboard, Low-Power Damage Tracking (`DirtyRect`),
//! and First-Boot Setup Wizard (OOBE) for `loom-ui` (`#![no_std]`, zero heap allocation).

pub mod keyboard;
pub mod oobe;
pub mod render;

pub use keyboard::{
    KeyHitbox, KeyboardMode, MAX_OSK_KEYS, MAX_SWIPE_KEYS, MAX_SWIPE_TRAIL, OskKey, TouchKeyboard,
};
pub use oobe::OobeStep;

use crate::interactive::UiInputEvent;
use crate::layout::{FlexDir, Rect, Sizing, solve_flex};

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

/// Top status bar metrics (clock, 5G signal bars, Wi-Fi, battery % + 68W charging).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhoneStatusBar {
    clock_buf: [u8; 8],
    clock_len: usize,
    pub signal_bars: u8,
    pub wifi_connected: bool,
    pub battery_pct: u8,
    pub charging_68w: bool,
    battery_label: [u8; 12],
    battery_label_len: usize,
}

impl PhoneStatusBar {
    pub fn new() -> Self {
        let mut s = Self {
            clock_buf: [0u8; 8],
            clock_len: 0,
            signal_bars: 5,
            wifi_connected: false,
            battery_pct: 87,
            charging_68w: true,
            battery_label: [0u8; 12],
            battery_label_len: 0,
        };
        s.set_clock("09:41");
        s.refresh_battery_label();
        s
    }

    pub fn set_clock(&mut self, hhmm: &str) {
        self.clock_len = copy_str_to_buf(hhmm, &mut self.clock_buf);
    }

    pub fn clock(&self) -> &str {
        core::str::from_utf8(&self.clock_buf[..self.clock_len]).unwrap_or("00:00")
    }

    pub fn set_battery(&mut self, pct: u8, charging_68w: bool) {
        self.battery_pct = pct.min(100);
        self.charging_68w = charging_68w;
        self.refresh_battery_label();
    }

    pub fn battery_text(&self) -> &str {
        core::str::from_utf8(&self.battery_label[..self.battery_label_len]).unwrap_or("87%")
    }

    pub fn signal_text(&self) -> &'static str {
        match self.signal_bars {
            0 => "NO 5G",
            1 => "5G .",
            2 => "5G ..",
            3 => "5G ...",
            4 => "5G ....",
            _ => "5G 5/5",
        }
    }

    fn refresh_battery_label(&mut self) {
        self.battery_label.fill(0);
        let mut len = write_u32_ascii(self.battery_pct as u32, &mut self.battery_label, 0);
        if len < self.battery_label.len() {
            self.battery_label[len] = b'%';
            len += 1;
        }
        if self.charging_68w {
            for &b in b" 68W+" {
                if len < self.battery_label.len() {
                    self.battery_label[len] = b;
                    len += 1;
                }
            }
        }
        self.battery_label_len = len;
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

/// Unified Responsive OS Shell state machine (`#![no_std]`, zero heap).
pub struct PhoneSession {
    pub width: u32,
    pub height: u32,
    pub dpi_scale_x100: u32,
    pub orientation: Orientation,
    pub form_factor: FormFactor,
    pub dock_collapsed: bool,
    pub osk_visible: bool,
    pub secondary_app: Option<PhoneApp>,
    pub oobe_step: OobeStep,
    pub active_app: PhoneApp,
    pub language: PhoneLanguage,
    pub status: PhoneStatusBar,

    pub(crate) damage: Option<DirtyRect>,

    // OOBE Wi-Fi state
    pub selected_wifi_idx: usize,
    pub(crate) wifi_pass_buf: [u8; 48],
    pub(crate) wifi_pass_len: usize,
    pub(crate) wifi_pass_mask: [u8; 48],

    // OOBE Cellular state
    pub sim_mode: SimMode,
    pub cellular_active: bool,

    // OOBE Security state
    pub(crate) pin_buf: [u8; PIN_LENGTH],
    pub(crate) pin_len: usize,
    pub(crate) pin_mask: [u8; PIN_LENGTH],
    pub fingerprint_progress: u8,
    pub locked: bool,

    // Dialer state
    pub(crate) dial_buf: [u8; 24],
    pub(crate) dial_len: usize,
    pub in_call: bool,
    pub speakerphone: bool,
    pub call_muted: bool,

    // Camera state
    pub camera_mode: CameraMode,
    pub camera_flash: bool,
    pub photos_captured: u32,

    // Messages state
    pub(crate) sms_inbox: [[u8; 48]; 4],
    pub(crate) sms_inbox_lens: [usize; 4],
    pub(crate) sms_count: usize,
    pub(crate) sms_draft: [u8; 48],
    pub(crate) sms_draft_len: usize,
    pub(crate) sms_last_sent: [u8; 48],
    pub(crate) sms_last_sent_len: usize,

    // Terminal state
    pub(crate) term_cmd: [u8; 48],
    pub(crate) term_cmd_len: usize,
    pub(crate) term_last_cmd: [u8; 48],
    pub(crate) term_last_cmd_len: usize,
    pub(crate) term_out: [u8; 48],
    pub(crate) term_out_len: usize,

    // Files state
    pub(crate) files: [[u8; 32]; 6],
    pub(crate) file_lens: [usize; 6],
    pub(crate) file_count: usize,
    pub selected_file_idx: usize,

    // Active virtual touch keyboard & gesture tracking
    pub keyboard: TouchKeyboard,
    pub(crate) touch_down_pos: Option<(u32, u32)>,
}

impl PhoneSession {
    pub fn new(width: u32, height: u32) -> Self {
        let dpi = if width == DEFAULT_PHONE_WIDTH && height == DEFAULT_PHONE_HEIGHT {
            EDGE70_DPI_SCALE_X100
        } else {
            100
        };
        Self::new_with_scale(width, height, dpi)
    }

    pub fn new_edge70_fusion() -> Self {
        Self::new_with_scale(
            DEFAULT_PHONE_WIDTH,
            DEFAULT_PHONE_HEIGHT,
            EDGE70_DPI_SCALE_X100,
        )
    }

    pub fn new_with_scale(width: u32, height: u32, dpi_scale_x100: u32) -> Self {
        let w = width.max(240);
        let h = height.max(240);
        let scale = dpi_scale_x100.max(50);
        let orientation = Orientation::from_dimensions(w, h);
        let form_factor = FormFactor::from_dimensions(w, h, scale);
        let osk_visible = form_factor != FormFactor::LaptopDesktop;
        let mut s = Self {
            width: w,
            height: h,
            dpi_scale_x100: scale,
            orientation,
            form_factor,
            dock_collapsed: false,
            osk_visible,
            secondary_app: if form_factor == FormFactor::LaptopDesktop {
                Some(PhoneApp::Terminal)
            } else {
                None
            },
            oobe_step: OobeStep::Welcome,
            active_app: PhoneApp::Home,
            language: PhoneLanguage::English,
            status: PhoneStatusBar::new(),
            damage: Some(DirtyRect { x: 0, y: 0, w, h }),
            selected_wifi_idx: 0,
            wifi_pass_buf: [0u8; 48],
            wifi_pass_len: 0,
            wifi_pass_mask: [b'*'; 48],
            sim_mode: SimMode::PhysicalSim,
            cellular_active: false,
            pin_buf: [0u8; PIN_LENGTH],
            pin_len: 0,
            pin_mask: [b'*'; PIN_LENGTH],
            fingerprint_progress: 0,
            locked: false,
            dial_buf: [0u8; 24],
            dial_len: 0,
            in_call: false,
            speakerphone: false,
            call_muted: false,
            camera_mode: CameraMode::Back50Mp,
            camera_flash: false,
            photos_captured: 0,
            sms_inbox: [[0u8; 48]; 4],
            sms_inbox_lens: [0; 4],
            sms_count: 0,
            sms_draft: [0u8; 48],
            sms_draft_len: 0,
            sms_last_sent: [0u8; 48],
            sms_last_sent_len: 0,
            term_cmd: [0u8; 48],
            term_cmd_len: 0,
            term_last_cmd: [0u8; 48],
            term_last_cmd_len: 0,
            term_out: [0u8; 48],
            term_out_len: 0,
            files: [[0u8; 32]; 6],
            file_lens: [0; 6],
            file_count: 0,
            selected_file_idx: 0,
            keyboard: TouchKeyboard::new(Rect::ZERO, KeyboardMode::QwertyLower),
            touch_down_pos: None,
        };
        s.push_sms_inbox("SYSTEM: DINOFORGE 5G READY");
        s.set_files(&[
            "/bin/ls",
            "/bin/desktop",
            "/config/devices.toml",
            "/apps/demo/app",
            "/media/dcim/",
        ]);
        s.term_out_len = copy_str_to_buf("DINOFORGE ARM64 SHELL READY", &mut s.term_out);
        s.sync_keyboard_geometry();
        s
    }

    pub fn selected_wifi(&self) -> WifiNetwork {
        DEFAULT_WIFI_NETWORKS[self.selected_wifi_idx % DEFAULT_WIFI_NETWORKS.len()]
    }

    pub fn wifi_passphrase(&self) -> &str {
        core::str::from_utf8(&self.wifi_pass_buf[..self.wifi_pass_len]).unwrap_or("")
    }

    pub fn pin(&self) -> &str {
        core::str::from_utf8(&self.pin_buf[..self.pin_len]).unwrap_or("")
    }

    pub fn dial_number(&self) -> &str {
        core::str::from_utf8(&self.dial_buf[..self.dial_len]).unwrap_or("")
    }

    pub fn sms_draft(&self) -> &str {
        core::str::from_utf8(&self.sms_draft[..self.sms_draft_len]).unwrap_or("")
    }

    pub fn sms_inbox_len(&self) -> usize {
        self.sms_count
    }

    pub fn sms_inbox_entry(&self, idx: usize) -> Option<&str> {
        if idx < self.sms_count {
            core::str::from_utf8(&self.sms_inbox[idx][..self.sms_inbox_lens[idx]]).ok()
        } else {
            None
        }
    }

    pub fn terminal_command(&self) -> &str {
        core::str::from_utf8(&self.term_cmd[..self.term_cmd_len]).unwrap_or("")
    }

    pub fn set_files(&mut self, paths: &[&str]) {
        self.file_count = paths.len().min(self.files.len());
        for i in 0..self.file_count {
            self.file_lens[i] = copy_str_to_buf(paths[i], &mut self.files[i]);
        }
        self.selected_file_idx = 0;
        self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
    }

    pub fn set_terminal_output(&mut self, line: &str) {
        self.term_out_len = copy_str_to_buf(line, &mut self.term_out);
        self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
    }

    pub fn is_oobe_complete(&self) -> bool {
        self.oobe_step == OobeStep::Complete
    }

    pub fn set_clock(&mut self, hhmm: &str) {
        self.status.set_clock(hhmm);
        self.mark_dirty(DirtyRect::from_rect(self.status_bar_rect()));
    }

    pub fn set_battery(&mut self, pct: u8, charging_68w: bool) {
        self.status.set_battery(pct, charging_68w);
        self.mark_dirty(DirtyRect::from_rect(self.status_bar_rect()));
    }

    pub fn relayout(&mut self, width: u32, height: u32) {
        self.relayout_with_scale(width, height, self.dpi_scale_x100);
    }

    pub fn relayout_with_scale(&mut self, width: u32, height: u32, dpi_scale_x100: u32) {
        let w = width.max(240);
        let h = height.max(240);
        let scale = dpi_scale_x100.max(50);
        if self.width == w && self.height == h && self.dpi_scale_x100 == scale {
            return;
        }
        let prev_ff = self.form_factor;
        self.width = w;
        self.height = h;
        self.dpi_scale_x100 = scale;
        self.orientation = Orientation::from_dimensions(w, h);
        self.form_factor = FormFactor::from_dimensions(w, h, scale);

        if self.form_factor == FormFactor::LaptopDesktop && prev_ff != FormFactor::LaptopDesktop {
            self.osk_visible = false;
            if self.secondary_app.is_none() {
                self.secondary_app = Some(PhoneApp::Terminal);
            }
        } else if self.form_factor != FormFactor::LaptopDesktop
            && prev_ff == FormFactor::LaptopDesktop
        {
            self.osk_visible = true;
        }
        if self.form_factor == FormFactor::Phone {
            self.dock_collapsed = false;
        }
        self.sync_keyboard_geometry();
        self.mark_full_dirty();
    }

    pub fn toggle_dock(&mut self) {
        if self.has_side_dock() {
            self.dock_collapsed = !self.dock_collapsed;
            self.sync_keyboard_geometry();
            self.mark_full_dirty();
        }
    }

    pub fn set_secondary_app(&mut self, app: Option<PhoneApp>) {
        if self.secondary_app != app {
            self.secondary_app = app;
            self.sync_keyboard_geometry();
            self.mark_full_dirty();
        }
    }

    pub fn set_osk_visible(&mut self, visible: bool) {
        if self.osk_visible != visible {
            self.osk_visible = visible;
            self.sync_keyboard_geometry();
            self.mark_full_dirty();
        }
    }

    pub fn is_osk_shown(&self) -> bool {
        if !self.osk_visible {
            return false;
        }
        match self.oobe_step {
            OobeStep::WifiSetup | OobeStep::SecuritySetup => true,
            OobeStep::Complete => matches!(
                self.active_app,
                PhoneApp::Dialer | PhoneApp::Messages | PhoneApp::Terminal
            ),
            _ => false,
        }
    }

    #[inline]
    pub const fn needs_redraw(&self) -> bool {
        self.damage.is_some()
    }

    pub fn mark_dirty(&mut self, rect: DirtyRect) {
        let clamped = rect.clamp_to_bounds(self.width, self.height);
        if clamped.is_empty() {
            return;
        }
        self.damage = Some(match self.damage {
            Some(existing) => existing.union(clamped),
            None => clamped,
        });
    }

    pub fn mark_full_dirty(&mut self) {
        self.damage = Some(DirtyRect {
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
        });
    }

    #[inline]
    pub fn take_damage(&mut self) -> Option<DirtyRect> {
        self.damage.take()
    }

    #[inline]
    pub fn clear_damage(&mut self) {
        self.damage = None;
    }

    #[inline]
    pub const fn has_side_dock(&self) -> bool {
        matches!(self.oobe_step, OobeStep::Complete)
            && (matches!(self.orientation, Orientation::Landscape)
                || matches!(
                    self.form_factor,
                    FormFactor::Tablet | FormFactor::LaptopDesktop
                ))
    }

    pub fn landscape_dock_rect(&self) -> Option<Rect> {
        if !self.has_side_dock() {
            return None;
        }
        let content = self.content_rect();
        let dock_w = if self.dock_collapsed {
            ((self.width as u64 * 6) / 100).clamp(44, 72) as u32
        } else {
            let pct = match self.form_factor {
                FormFactor::LaptopDesktop => 16,
                FormFactor::Tablet => 20,
                FormFactor::Phone => 20,
            };
            ((self.width as u64 * pct) / 100).clamp(110, 360) as u32
        };
        Some(Rect {
            x: content.x,
            y: content.y,
            w: dock_w,
            h: content.h,
        })
    }

    pub fn landscape_dock_item_rect(&self, app: PhoneApp) -> Option<Rect> {
        let dock = self.landscape_dock_rect()?;
        let idx = PhoneApp::HOME_APPS.iter().position(|&a| a == app)?;
        let pad = (dock.w / 16).clamp(4, 20);
        let gap = (dock.h / 80).clamp(4, 14);
        let inner = dock.inset(pad);
        let count = PhoneApp::HOME_APPS.len() as u32;
        let item_h = inner.h.saturating_sub(gap * (count - 1)) / count;
        Some(Rect {
            x: inner.x,
            y: inner.y + (idx as u32) * (item_h + gap),
            w: inner.w,
            h: item_h,
        })
    }

    pub fn workspace_rect(&self) -> Rect {
        let content = self.content_rect();
        let right = if let Some(dock) = self.landscape_dock_rect() {
            let gap = (self.width / 120).clamp(4, 18);
            let x = dock.x + dock.w + gap;
            Rect {
                x,
                y: content.y,
                w: content.w.saturating_sub(dock.w + gap),
                h: content.h,
            }
        } else {
            content
        };
        if self.secondary_pane_rect_inner(right).is_some() {
            let gap = (right.w / 64).clamp(6, 20);
            let primary_w = (right.w.saturating_sub(gap) * 62) / 100;
            Rect {
                x: right.x,
                y: right.y,
                w: primary_w,
                h: right.h,
            }
        } else {
            right
        }
    }

    pub fn secondary_pane_rect(&self) -> Option<Rect> {
        let content = self.content_rect();
        let right = if let Some(dock) = self.landscape_dock_rect() {
            let gap = (self.width / 120).clamp(4, 18);
            Rect {
                x: dock.x + dock.w + gap,
                y: content.y,
                w: content.w.saturating_sub(dock.w + gap),
                h: content.h,
            }
        } else {
            content
        };
        self.secondary_pane_rect_inner(right)
    }

    fn secondary_pane_rect_inner(&self, right: Rect) -> Option<Rect> {
        if self.oobe_step != OobeStep::Complete
            || self.secondary_app.is_none()
            || self.form_factor == FormFactor::Phone
            || self.active_app == PhoneApp::Home
        {
            return None;
        }
        let gap = (right.w / 64).clamp(6, 20);
        let primary_w = (right.w.saturating_sub(gap) * 62) / 100;
        let sec_x = right.x + primary_w + gap;
        Some(Rect {
            x: sec_x,
            y: right.y,
            w: right.w.saturating_sub(primary_w + gap),
            h: right.h,
        })
    }

    pub fn status_bar_rect(&self) -> Rect {
        let max_h = if self.orientation == Orientation::Landscape {
            64
        } else {
            130
        };
        let h = ((self.height as u64 * 45) / 1000).clamp(24, max_h) as u32;
        Rect {
            x: 0,
            y: 0,
            w: self.width,
            h,
        }
    }

    pub fn home_bar_rect(&self) -> Rect {
        let max_h = if self.orientation == Orientation::Landscape {
            56
        } else {
            128
        };
        let h = ((self.height as u64 * 45) / 1000).clamp(24, max_h) as u32;
        Rect {
            x: 0,
            y: self.height.saturating_sub(h),
            w: self.width,
            h,
        }
    }

    pub fn content_rect(&self) -> Rect {
        let top = self.status_bar_rect();
        let bot = self.home_bar_rect();
        Rect {
            x: 0,
            y: top.h,
            w: self.width,
            h: bot.y.saturating_sub(top.h),
        }
    }

    pub fn keyboard_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pct = if self.orientation == Orientation::Landscape {
            46
        } else {
            40
        };
        let kb_h = ((ws.h as u64 * pct) / 100) as u32;
        let pad_x = (ws.w / 36).clamp(6, 36);
        Rect {
            x: ws.x + pad_x,
            y: ws.y + ws.h.saturating_sub(kb_h),
            w: ws.w.saturating_sub(pad_x * 2),
            h: kb_h,
        }
    }

    pub fn home_tile_rect(&self, app: PhoneApp) -> Option<Rect> {
        let idx = PhoneApp::HOME_APPS.iter().position(|&a| a == app)?;
        let ws = self.workspace_rect();
        let pad = (ws.w / 18).clamp(12, 72);
        let gap = (ws.w / 32).clamp(8, 40);
        let top_header = ((ws.h as u64 * 12) / 100).clamp(32, 220) as u32;
        let grid = Rect {
            x: ws.x + pad,
            y: ws.y + top_header,
            w: ws.w.saturating_sub(pad * 2),
            h: ws.h.saturating_sub(top_header + pad),
        };
        let (cols, rows) = match (self.form_factor, self.orientation) {
            (_, Orientation::Landscape) | (FormFactor::LaptopDesktop, _) => (4u32, 2u32),
            (FormFactor::Tablet, Orientation::Portrait) => (3u32, 3u32),
            (FormFactor::Phone, Orientation::Portrait) => (2u32, 4u32),
        };
        let col = (idx as u32) % cols;
        let row = (idx as u32) / cols;
        let tile_w = grid.w.saturating_sub(gap * (cols - 1)) / cols;
        let tile_h = grid.h.saturating_sub(gap * (rows - 1)) / rows;
        Some(Rect {
            x: grid.x + col * (tile_w + gap),
            y: grid.y + row * (tile_h + gap),
            w: tile_w,
            h: tile_h,
        })
    }

    pub fn dialer_action_rects(&self) -> [Rect; 3] {
        let ws = self.workspace_rect();
        let kb = self.keyboard_rect();
        let bar_h = ((ws.h as u64 * 9) / 100).clamp(32, 200) as u32;
        let pad = (ws.w / 18).clamp(10, 64);
        let gap = (ws.w / 32).clamp(8, 36);
        let row = Rect {
            x: ws.x + pad,
            y: kb.y.saturating_sub(bar_h + (ws.h / 45).max(8)),
            w: ws.w.saturating_sub(pad * 2),
            h: bar_h,
        };
        solve_flex(
            row,
            FlexDir::Row,
            0,
            gap,
            [Sizing::Grow(1), Sizing::Grow(2), Sizing::Grow(1)],
        )
    }

    pub fn camera_mode_rect(&self, mode: CameraMode) -> Rect {
        let idx = CameraMode::ALL
            .iter()
            .position(|&m| m == mode)
            .unwrap_or(0);
        let ws = self.workspace_rect();
        let pad = (ws.w / 24).clamp(8, 48);
        let gap = (ws.w / 64).clamp(4, 20);
        let bar_h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        let row = Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 70) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h: bar_h,
        };
        let rects = solve_flex(row, FlexDir::Row, 0, gap, [Sizing::Grow(1); 4]);
        rects[idx]
    }

    pub fn camera_flash_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pad = (ws.w / 16).clamp(10, 64);
        let w = (ws.w / 4).clamp(72, 280);
        let h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 82) / 100) as u32,
            w,
            h,
        }
    }

    pub fn camera_shutter_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let size = ((ws.h as u64 * 11) / 100)
            .min((ws.w as u64 * 26) / 100)
            .clamp(44, 260) as u32;
        Rect {
            x: ws.x + (ws.w.saturating_sub(size)) / 2,
            y: ws.y + ((ws.h as u64 * 80) / 100) as u32,
            w: size,
            h: size,
        }
    }

    pub fn messages_send_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let kb = self.keyboard_rect();
        let h = ((ws.h as u64 * 7) / 100).clamp(28, 160) as u32;
        let w = (ws.w / 4).clamp(64, 280);
        let pad = (ws.w / 24).clamp(8, 48);
        Rect {
            x: ws.x + ws.w.saturating_sub(pad + w),
            y: kb.y.saturating_sub(h + (ws.h / 60).max(6)),
            w,
            h,
        }
    }

    pub fn security_lock_rect(&self) -> Rect {
        let ws = self.workspace_rect();
        let pad = (ws.w / 10).clamp(16, 110);
        let h = ((ws.h as u64 * 9) / 100).clamp(32, 190) as u32;
        Rect {
            x: ws.x + pad,
            y: ws.y + ((ws.h as u64 * 74) / 100) as u32,
            w: ws.w.saturating_sub(pad * 2),
            h,
        }
    }

    pub fn settings_row_rect(&self, idx: usize) -> Rect {
        self.oobe_option_rect(idx)
    }

    pub fn sync_keyboard_geometry(&mut self) {
        let kb_rect = self.keyboard_rect();
        self.keyboard.set_bounds(kb_rect);
        let desired_mode = match self.oobe_step {
            OobeStep::WifiSetup => match self.keyboard.mode {
                KeyboardMode::QwertyLower | KeyboardMode::QwertyUpper | KeyboardMode::Numbers => {
                    self.keyboard.mode
                }
                _ => KeyboardMode::QwertyLower,
            },
            OobeStep::SecuritySetup => KeyboardMode::NumericPin,
            OobeStep::Complete => match self.active_app {
                PhoneApp::Dialer => KeyboardMode::DialerPad,
                PhoneApp::Messages | PhoneApp::Terminal => match self.keyboard.mode {
                    KeyboardMode::QwertyLower
                    | KeyboardMode::QwertyUpper
                    | KeyboardMode::Numbers => self.keyboard.mode,
                    _ => KeyboardMode::QwertyLower,
                },
                _ => self.keyboard.mode,
            },
            _ => self.keyboard.mode,
        };
        self.keyboard.set_mode(desired_mode);
    }

    pub fn handle_event(&mut self, event: UiInputEvent) -> PhoneAction<'_> {
        match event {
            UiInputEvent::TouchDown { x, y } => {
                self.touch_down_pos = Some((x, y));
                if self.form_factor == FormFactor::LaptopDesktop
                    && !self.osk_visible
                    && matches!(
                        self.active_app,
                        PhoneApp::Messages | PhoneApp::Terminal | PhoneApp::Dialer
                    )
                    && rect_contains(self.workspace_rect(), x, y)
                {
                    self.osk_visible = true;
                    self.sync_keyboard_geometry();
                    self.mark_dirty(DirtyRect::from_rect(self.keyboard.bounds));
                    return PhoneAction::Redraw;
                }
                if self.is_osk_shown() && self.keyboard.is_qwerty() {
                    self.keyboard.swipe_begin(x, y);
                }
                PhoneAction::None
            }
            UiInputEvent::TouchMove { x, y } => {
                if self.keyboard.swipe_is_active() {
                    self.keyboard.swipe_move(x, y);
                    self.mark_dirty(DirtyRect::from_rect(self.keyboard.bounds));
                    return PhoneAction::Redraw;
                }
                PhoneAction::None
            }
            UiInputEvent::TouchUp { x, y } => {
                let start = self.touch_down_pos.take().unwrap_or((x, y));

                if self.keyboard.swipe_is_active() {
                    self.keyboard.swipe_move(x, y);
                    let mut word_buf = [0u8; MAX_SWIPE_KEYS];
                    let word_len = if let Some(word) = self.keyboard.swipe_end() {
                        copy_str_to_buf(word, &mut word_buf)
                    } else {
                        0
                    };
                    if word_len >= 2 {
                        if let Ok(w) = core::str::from_utf8(&word_buf[..word_len]) {
                            self.insert_swiped_word(w);
                        }
                        self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
                        return PhoneAction::Redraw;
                    }
                }

                let home_bar = self.home_bar_rect();
                if self.oobe_step == OobeStep::Complete
                    && start.1 >= home_bar.y.saturating_sub(home_bar.h)
                    && start.1.saturating_sub(y) >= 40
                {
                    if self.active_app != PhoneApp::Home {
                        self.active_app = PhoneApp::Home;
                        self.sync_keyboard_geometry();
                        self.mark_full_dirty();
                        return PhoneAction::Redraw;
                    }
                    return PhoneAction::None;
                }

                self.handle_tap(x, y)
            }
            UiInputEvent::MouseButton {
                left: true,
                pressed: false,
            } => PhoneAction::None,
            UiInputEvent::KeyChar(ch) => self.handle_osk_key(OskKey::Char(ch)),
            UiInputEvent::KeyBackspace => self.handle_osk_key(OskKey::Backspace),
            UiInputEvent::KeyEnter => self.handle_osk_key(OskKey::Enter),
            _ => PhoneAction::None,
        }
    }

    fn insert_swiped_word(&mut self, word: &str) {
        let bytes = word.as_bytes();
        match self.oobe_step {
            OobeStep::WifiSetup => {
                for &b in bytes {
                    if self.wifi_pass_len < self.wifi_pass_buf.len() {
                        self.wifi_pass_buf[self.wifi_pass_len] = b;
                        self.wifi_pass_len += 1;
                    }
                }
            }
            OobeStep::Complete => match self.active_app {
                PhoneApp::Messages => {
                    if self.sms_draft_len > 0 && self.sms_draft_len < self.sms_draft.len() {
                        self.sms_draft[self.sms_draft_len] = b' ';
                        self.sms_draft_len += 1;
                    }
                    for &b in bytes {
                        if self.sms_draft_len < self.sms_draft.len() {
                            self.sms_draft[self.sms_draft_len] = b;
                            self.sms_draft_len += 1;
                        }
                    }
                }
                PhoneApp::Terminal => {
                    if self.term_cmd_len > 0 && self.term_cmd_len < self.term_cmd.len() {
                        self.term_cmd[self.term_cmd_len] = b' ';
                        self.term_cmd_len += 1;
                    }
                    for &b in bytes {
                        if self.term_cmd_len < self.term_cmd.len() {
                            self.term_cmd[self.term_cmd_len] = b;
                            self.term_cmd_len += 1;
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    pub fn handle_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        self.sync_keyboard_geometry();

        if self.oobe_step != OobeStep::Complete {
            return self.handle_oobe_tap(x, y);
        }

        if self.has_side_dock() {
            for app in PhoneApp::HOME_APPS {
                if let Some(item_rect) = self.landscape_dock_item_rect(app)
                    && rect_contains(item_rect, x, y)
                {
                    if self.active_app != app {
                        self.active_app = app;
                        self.sync_keyboard_geometry();
                        self.mark_full_dirty();
                        return PhoneAction::Redraw;
                    }
                    return PhoneAction::None;
                }
            }
        }

        if rect_contains(self.home_bar_rect(), x, y) {
            if self.active_app != PhoneApp::Home {
                self.active_app = PhoneApp::Home;
                self.sync_keyboard_geometry();
                self.mark_full_dirty();
                return PhoneAction::Redraw;
            }
            return PhoneAction::None;
        }

        match self.active_app {
            PhoneApp::Home => self.handle_home_tap(x, y),
            PhoneApp::Dialer => self.handle_dialer_tap(x, y),
            PhoneApp::Camera => self.handle_camera_tap(x, y),
            PhoneApp::Messages => self.handle_messages_tap(x, y),
            PhoneApp::Terminal => self.handle_terminal_tap(x, y),
            PhoneApp::Files => self.handle_files_tap(x, y),
            PhoneApp::Security => self.handle_security_tap(x, y),
            PhoneApp::Settings => self.handle_settings_tap(x, y),
        }
    }

    fn handle_home_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        for app in PhoneApp::HOME_APPS {
            if let Some(r) = self.home_tile_rect(app)
                && rect_contains(r, x, y)
            {
                self.active_app = app;
                self.sync_keyboard_geometry();
                self.mark_full_dirty();
                return PhoneAction::Redraw;
            }
        }
        PhoneAction::None
    }

    fn handle_dialer_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        let [spk_rect, call_rect, mute_rect] = self.dialer_action_rects();
        if rect_contains(spk_rect, x, y) {
            self.speakerphone = !self.speakerphone;
            self.mark_dirty(DirtyRect::from_rect(spk_rect));
            return PhoneAction::Redraw;
        }
        if rect_contains(mute_rect, x, y) {
            self.call_muted = !self.call_muted;
            self.mark_dirty(DirtyRect::from_rect(mute_rect));
            return PhoneAction::Redraw;
        }
        if rect_contains(call_rect, x, y) {
            return self.trigger_dial_or_hangup();
        }
        if self.is_osk_shown()
            && let Some(key) = self.keyboard.hit_test(x, y)
        {
            return self.handle_osk_key(key);
        }
        PhoneAction::None
    }

    fn trigger_dial_or_hangup(&mut self) -> PhoneAction<'_> {
        if self.in_call {
            self.in_call = false;
            self.call_muted = false;
            self.speakerphone = false;
            self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
            PhoneAction::Hangup
        } else if self.dial_len > 0 {
            self.in_call = true;
            self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
            let num = core::str::from_utf8(&self.dial_buf[..self.dial_len]).unwrap_or("");
            PhoneAction::Dial(num)
        } else {
            PhoneAction::None
        }
    }

    fn handle_camera_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        for mode in CameraMode::ALL {
            let r = self.camera_mode_rect(mode);
            if rect_contains(r, x, y) {
                self.camera_mode = mode;
                self.mark_dirty(DirtyRect::from_rect(r));
                return PhoneAction::Redraw;
            }
        }
        let flash_r = self.camera_flash_rect();
        if rect_contains(flash_r, x, y) {
            self.camera_flash = !self.camera_flash;
            self.mark_dirty(DirtyRect::from_rect(flash_r));
            return PhoneAction::Redraw;
        }
        let shutter_r = self.camera_shutter_rect();
        if rect_contains(shutter_r, x, y) {
            self.photos_captured = self.photos_captured.saturating_add(1);
            self.mark_dirty(DirtyRect::from_rect(shutter_r));
            return PhoneAction::CapturePhoto {
                mode: self.camera_mode,
                flash: self.camera_flash,
            };
        }
        PhoneAction::None
    }

    fn handle_messages_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        if rect_contains(self.messages_send_rect(), x, y) {
            return self.commit_sms_draft();
        }
        if self.is_osk_shown()
            && let Some(key) = self.keyboard.hit_test(x, y)
        {
            return self.handle_osk_key(key);
        }
        PhoneAction::None
    }

    fn commit_sms_draft(&mut self) -> PhoneAction<'_> {
        if self.sms_draft_len == 0 {
            return PhoneAction::None;
        }
        self.sms_last_sent.fill(0);
        self.sms_last_sent[..self.sms_draft_len]
            .copy_from_slice(&self.sms_draft[..self.sms_draft_len]);
        self.sms_last_sent_len = self.sms_draft_len;
        let mut msg_copy = [0u8; 48];
        msg_copy[..self.sms_draft_len].copy_from_slice(&self.sms_draft[..self.sms_draft_len]);
        let len = self.sms_draft_len;
        self.sms_draft.fill(0);
        self.sms_draft_len = 0;
        if let Ok(s) = core::str::from_utf8(&msg_copy[..len]) {
            self.push_sms_inbox(s);
        }
        self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
        let body =
            core::str::from_utf8(&self.sms_last_sent[..self.sms_last_sent_len]).unwrap_or("");
        PhoneAction::SendSms {
            recipient: "+15550199",
            body,
        }
    }

    fn handle_terminal_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        if self.is_osk_shown()
            && let Some(key) = self.keyboard.hit_test(x, y)
        {
            return self.handle_osk_key(key);
        }
        PhoneAction::None
    }

    fn handle_files_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        for i in 0..self.file_count {
            let row = self.oobe_wifi_row_rect(i);
            if rect_contains(row, x, y) {
                self.selected_file_idx = i;
                self.mark_dirty(DirtyRect::from_rect(row));
                return PhoneAction::Redraw;
            }
        }
        PhoneAction::None
    }

    fn handle_security_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        let lock_r = self.security_lock_rect();
        if rect_contains(lock_r, x, y) {
            self.locked = true;
            self.mark_dirty(DirtyRect::from_rect(self.workspace_rect()));
            return PhoneAction::LockDevice;
        }
        PhoneAction::None
    }

    fn handle_settings_tap(&mut self, x: u32, y: u32) -> PhoneAction<'_> {
        let r0 = self.settings_row_rect(0);
        if rect_contains(r0, x, y) {
            self.language = match self.language {
                PhoneLanguage::English => PhoneLanguage::Espanol,
                PhoneLanguage::Espanol => PhoneLanguage::English,
            };
            self.mark_dirty(DirtyRect::from_rect(r0));
            return PhoneAction::Redraw;
        }
        let r1 = self.settings_row_rect(1);
        if rect_contains(r1, x, y) {
            self.status.wifi_connected = !self.status.wifi_connected;
            self.mark_dirty(
                DirtyRect::from_rect(r1).union(DirtyRect::from_rect(self.status_bar_rect())),
            );
            return PhoneAction::Redraw;
        }
        let r2 = self.settings_row_rect(2);
        if rect_contains(r2, x, y) {
            let next = !self.status.charging_68w;
            self.status.set_battery(self.status.battery_pct, next);
            self.mark_dirty(
                DirtyRect::from_rect(r2).union(DirtyRect::from_rect(self.status_bar_rect())),
            );
            return PhoneAction::Redraw;
        }
        PhoneAction::None
    }

    pub(crate) fn handle_osk_key(&mut self, key: OskKey) -> PhoneAction<'_> {
        match key {
            OskKey::Shift => {
                self.keyboard.mode = match self.keyboard.mode {
                    KeyboardMode::QwertyLower => KeyboardMode::QwertyUpper,
                    KeyboardMode::QwertyUpper => KeyboardMode::QwertyLower,
                    other => other,
                };
                self.mark_dirty(DirtyRect::from_rect(self.keyboard.bounds));
                return PhoneAction::Redraw;
            }
            OskKey::ToggleNumbers => {
                self.keyboard.mode = match self.keyboard.mode {
                    KeyboardMode::Numbers => KeyboardMode::QwertyLower,
                    KeyboardMode::QwertyLower | KeyboardMode::QwertyUpper => KeyboardMode::Numbers,
                    other => other,
                };
                self.mark_dirty(DirtyRect::from_rect(self.keyboard.bounds));
                return PhoneAction::Redraw;
            }
            OskKey::Call => {
                if self.oobe_step == OobeStep::Complete && self.active_app == PhoneApp::Dialer {
                    return self.trigger_dial_or_hangup();
                }
                return PhoneAction::None;
            }
            _ => {}
        }

        let ws_dirty = DirtyRect::from_rect(self.workspace_rect());
        match self.oobe_step {
            OobeStep::WifiSetup => match key {
                OskKey::Char(c) => {
                    if self.wifi_pass_len < self.wifi_pass_buf.len() {
                        self.wifi_pass_buf[self.wifi_pass_len] = c;
                        self.wifi_pass_len += 1;
                    }
                    self.mark_dirty(ws_dirty);
                    PhoneAction::Redraw
                }
                OskKey::Space => {
                    if self.wifi_pass_len < self.wifi_pass_buf.len() {
                        self.wifi_pass_buf[self.wifi_pass_len] = b' ';
                        self.wifi_pass_len += 1;
                    }
                    self.mark_dirty(ws_dirty);
                    PhoneAction::Redraw
                }
                OskKey::Backspace => {
                    if self.wifi_pass_len > 0 {
                        self.wifi_pass_len -= 1;
                        self.wifi_pass_buf[self.wifi_pass_len] = 0;
                    }
                    self.mark_dirty(ws_dirty);
                    PhoneAction::Redraw
                }
                OskKey::Enter => self.complete_wifi_step(),
                _ => PhoneAction::None,
            },
            OobeStep::SecuritySetup => match key {
                OskKey::Char(c) if c.is_ascii_digit() => {
                    if self.pin_len < PIN_LENGTH {
                        self.pin_buf[self.pin_len] = c;
                        self.pin_len += 1;
                    }
                    self.mark_dirty(ws_dirty);
                    PhoneAction::Redraw
                }
                OskKey::Backspace => {
                    if self.pin_len > 0 {
                        self.pin_len -= 1;
                        self.pin_buf[self.pin_len] = 0;
                    }
                    self.mark_dirty(ws_dirty);
                    PhoneAction::Redraw
                }
                OskKey::Enter => {
                    if self.pin_len == PIN_LENGTH && self.fingerprint_progress >= 100 {
                        self.oobe_step = OobeStep::Complete;
                        self.active_app = PhoneApp::Home;
                        self.sync_keyboard_geometry();
                        self.mark_full_dirty();
                        PhoneAction::OobeCompleted
                    } else {
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                }
                _ => PhoneAction::None,
            },
            OobeStep::Complete => match self.active_app {
                PhoneApp::Dialer => match key {
                    OskKey::Char(c)
                        if c.is_ascii_digit() || c == b'*' || c == b'#' || c == b'+' =>
                    {
                        if self.dial_len < self.dial_buf.len() {
                            self.dial_buf[self.dial_len] = c;
                            self.dial_len += 1;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Backspace => {
                        if self.dial_len > 0 {
                            self.dial_len -= 1;
                            self.dial_buf[self.dial_len] = 0;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Enter => self.trigger_dial_or_hangup(),
                    _ => PhoneAction::None,
                },
                PhoneApp::Messages => match key {
                    OskKey::Char(c) => {
                        if self.sms_draft_len < self.sms_draft.len() {
                            self.sms_draft[self.sms_draft_len] = c;
                            self.sms_draft_len += 1;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Space => {
                        if self.sms_draft_len < self.sms_draft.len() {
                            self.sms_draft[self.sms_draft_len] = b' ';
                            self.sms_draft_len += 1;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Backspace => {
                        if self.sms_draft_len > 0 {
                            self.sms_draft_len -= 1;
                            self.sms_draft[self.sms_draft_len] = 0;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Enter => self.commit_sms_draft(),
                    _ => PhoneAction::None,
                },
                PhoneApp::Terminal => match key {
                    OskKey::Char(c) => {
                        if self.term_cmd_len < self.term_cmd.len() {
                            self.term_cmd[self.term_cmd_len] = c;
                            self.term_cmd_len += 1;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Space => {
                        if self.term_cmd_len < self.term_cmd.len() {
                            self.term_cmd[self.term_cmd_len] = b' ';
                            self.term_cmd_len += 1;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Backspace => {
                        if self.term_cmd_len > 0 {
                            self.term_cmd_len -= 1;
                            self.term_cmd[self.term_cmd_len] = 0;
                        }
                        self.mark_dirty(ws_dirty);
                        PhoneAction::Redraw
                    }
                    OskKey::Enter => {
                        if self.term_cmd_len == 0 {
                            return PhoneAction::None;
                        }
                        self.term_last_cmd.fill(0);
                        self.term_last_cmd[..self.term_cmd_len]
                            .copy_from_slice(&self.term_cmd[..self.term_cmd_len]);
                        self.term_last_cmd_len = self.term_cmd_len;
                        self.term_cmd.fill(0);
                        self.term_cmd_len = 0;
                        self.mark_dirty(ws_dirty);
                        let cmd = core::str::from_utf8(
                            &self.term_last_cmd[..self.term_last_cmd_len],
                        )
                        .unwrap_or("");
                        PhoneAction::RunTerminalCommand(cmd)
                    }
                    _ => PhoneAction::None,
                },
                _ => PhoneAction::None,
            },
            _ => PhoneAction::None,
        }
    }

    fn push_sms_inbox(&mut self, msg: &str) {
        if self.sms_count == self.sms_inbox.len() {
            for i in 0..self.sms_inbox.len() - 1 {
                self.sms_inbox[i] = self.sms_inbox[i + 1];
                self.sms_inbox_lens[i] = self.sms_inbox_lens[i + 1];
            }
            self.sms_count -= 1;
        }
        let slot = self.sms_count;
        self.sms_inbox_lens[slot] = copy_str_to_buf(msg, &mut self.sms_inbox[slot]);
        self.sms_count += 1;
    }
}

#[inline]
pub(crate) fn rect_contains(r: Rect, x: u32, y: u32) -> bool {
    x >= r.x && x < r.x.saturating_add(r.w) && y >= r.y && y < r.y.saturating_add(r.h)
}

#[inline]
pub(crate) fn rect_center(r: Rect) -> (u32, u32) {
    (r.x + r.w / 2, r.y + r.h / 2)
}

pub(crate) fn copy_str_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let b = src.as_bytes();
    let n = b.len().min(dst.len());
    dst.fill(0);
    dst[..n].copy_from_slice(&b[..n]);
    n
}

fn write_u32_ascii(mut val: u32, dst: &mut [u8], start: usize) -> usize {
    if start >= dst.len() {
        return start;
    }
    if val == 0 {
        dst[start] = b'0';
        return start + 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    while val > 0 && count < digits.len() {
        digits[count] = b'0' + (val % 10) as u8;
        val /= 10;
        count += 1;
    }
    let mut pos = start;
    for i in (0..count).rev() {
        if pos < dst.len() {
            dst[pos] = digits[i];
            pos += 1;
        }
    }
    pos
}
