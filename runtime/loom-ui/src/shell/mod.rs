//! `DinoShell` — Studio-Grade Frosted-Glass 2D Interactive Desktop & Mobile OS Shell (`#![no_std]`).
//!
//! Modular architecture split into focused components:
//! - `shell::menubar` — sleek full-bleed top menu bar
//! - `shell::dock` — floating frosted-glass desktop dock with hover tooltips & indicators
//! - `shell::osk` — floating Swype/Glide keyboard using `elements::keycap`
//! - `shell::phone_view` — smartphone chassis, Dynamic Island, hero clock, widgets & mobile dock
//! - `shell::input` — pointer, touch, keyboard, drag translation, & Swype decoding
//! - `shell::apps::*` — 10 focused first-class applications

pub mod apps;
pub mod consent_modal;
pub mod dock;
pub mod input;
pub mod installed_apps;
pub mod lock_screen;
pub mod menubar;
pub mod menus;
pub mod oobe_view;
pub mod osk;
pub mod phone_view;
pub mod tablet_view;
pub mod window_handle;

pub use apps::settings::{AppPermEntry, AutoLockTimeout, SettingsCategory, UserProfileEntry};
pub use consent_modal::ConsentPromptState;
pub use installed_apps::{InstalledAppSlot, MAX_DOCK_INSTALLED, MAX_INSTALLED_APPS};
pub use lock_screen::{PIN_DIGITS, decode_hex, derive_pin_verifier, encode_hex};
pub use menus::MenuOpen;
pub use window_handle::{
    EXTERNAL_EVENT_QUEUE_CAP, EXTERNAL_TITLE_MAX, ExternalWindowHost, ExternalWindowSlot,
    MAX_EXTERNAL_WINDOWS,
};

use crate::elements::primitives::copy_str;
use crate::elements::window_chrome::draw_window_chrome;
use crate::layout::Rect;
use crate::phone::{CameraMode, PhoneLanguage};
use runtime_abi::syscall::{
    DeviceId, GFX_OP_CLEAR_GRADIENT, GFX_OP_LINE, ICON_BROWSER, ICON_CAMERA, ICON_FILES,
    ICON_MESSAGES, ICON_MONITOR, ICON_NEARBY, ICON_PHONE, ICON_SECURITY, ICON_SETTINGS, ICON_SETUP,
    ICON_TERMINAL, LoomGfxCmd, WindowHandleAbi, WindowPresentMsg,
};
use runtime_loom_gfx::{HardwareSurface, measure_text};

pub const MAX_MODERN_CMDS: usize = 420;
pub const MAX_MODERN_TEXTS: usize = 200;
pub const MAX_SHELL_WINDOWS: usize = 10;

/// Retained offscreen layer IDs matching kernel `GfxLayerSlot` (`1..=14`).
pub const LAYER_TOPBAR: u32 = 1;
pub const LAYER_WIN_BASE: u32 = 2; // 2..=11 (10 simultaneous windows)
pub const LAYER_DOCK: u32 = 12;
pub const LAYER_OSK: u32 = 13;
pub const LAYER_MENU: u32 = 14;
pub const MAX_TOTAL_LAYERS: u32 = 14;
/// Padding around window/dock/OSK/menu layers strictly exceeding max shadow spread + offset (`20 + 5 = 25`)
/// so soft cubic shadows fade to exact 0 alpha BEFORE any layer boundary (zero rectangular clipping!).
pub const LAYER_SHADOW_PAD: u32 = 28;

/// Dirty-layer bitflags (`u16`) tracking which retained layers need pixel re-rasterization.
pub const DIRTY_TOPBAR: u16 = 1 << 0;
pub const DIRTY_DOCK: u16 = 1 << 11;
pub const DIRTY_OSK: u16 = 1 << 12;
pub const DIRTY_MENU: u16 = 1 << 13;
pub const DIRTY_ALL: u16 = 0x3FFF;

#[inline]
pub const fn layer_dirty_bit(layer_id: u32) -> u16 {
    if layer_id >= 1 && layer_id <= MAX_TOTAL_LAYERS {
        1u16 << (layer_id - 1)
    } else {
        DIRTY_ALL
    }
}

/// Styled anti-aliased text span emitted by `DinoShell`.
#[derive(Debug, Clone, Copy)]
pub struct StyledTextSpan<'a> {
    pub x: u32,
    pub y: u32,
    pub rgba: u32,
    pub size_px: u32,
    pub bold: bool,
    pub text: &'a str,
}

impl<'a> StyledTextSpan<'a> {
    pub const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            rgba: 0,
            size_px: 14,
            bold: false,
            text: "",
        }
    }
}

/// Zero-heap draw list produced by `DinoShell`.
pub struct ModernFrame<'a> {
    pub cmds: [LoomGfxCmd; MAX_MODERN_CMDS],
    pub cmd_len: usize,
    pub texts: [StyledTextSpan<'a>; MAX_MODERN_TEXTS],
    pub text_len: usize,
}

impl<'a> ModernFrame<'a> {
    pub const fn new() -> Self {
        Self {
            cmds: [LoomGfxCmd::empty(); MAX_MODERN_CMDS],
            cmd_len: 0,
            texts: [StyledTextSpan::empty(); MAX_MODERN_TEXTS],
            text_len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.cmd_len = 0;
        self.text_len = 0;
    }

    #[inline]
    pub fn push_cmd(&mut self, cmd: LoomGfxCmd) {
        if self.cmd_len < MAX_MODERN_CMDS {
            self.cmds[self.cmd_len] = cmd;
            self.cmd_len += 1;
        }
    }

    #[inline]
    pub fn push_text(
        &mut self,
        x: u32,
        y: u32,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &'a str,
    ) {
        if self.text_len < MAX_MODERN_TEXTS && !text.is_empty() {
            self.texts[self.text_len] = StyledTextSpan {
                x,
                y,
                rgba,
                size_px,
                bold,
                text,
            };
            self.text_len += 1;
        }
    }

    pub fn push_text_centered(
        &mut self,
        r: Rect,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &'a str,
    ) {
        let tw = measure_text(text, size_px, bold);
        let tx = r.x + r.w.saturating_sub(tw) / 2;
        let ty = r.y + r.h.saturating_sub(size_px) / 2;
        self.push_text(tx, ty, rgba, size_px, bold, text);
    }

    pub fn cmds(&self) -> &[LoomGfxCmd] {
        &self.cmds[..self.cmd_len]
    }

    pub fn texts(&self) -> &[StyledTextSpan<'a>] {
        &self.texts[..self.text_len]
    }
}

/// Active shell presentation mode (switchable live via top menu bar or `'r'`).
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
}

#[derive(Debug, Clone, Copy)]
pub struct NearbyPeerEntry {
    pub name: &'static str,
    pub platform: &'static str,
    pub detail: &'static str,
    pub accent: u32,
}

pub(crate) const NEARBY_PEERS: [NearbyPeerEntry; 4] = [
    NearbyPeerEntry {
        name: "iPhone 16 Pro",
        platform: "iOS",
        detail: "Apple Continuity BLE · 1.2m · UWB 14deg",
        accent: 0x38BDF8FF,
    },
    NearbyPeerEntry {
        name: "Pixel 9 Pro",
        platform: "Android",
        detail: "Google Fast Pair / Quick Share · 2.1m",
        accent: 0x34D399FF,
    },
    NearbyPeerEntry {
        name: "MacBook Pro M5 Max",
        platform: "macOS",
        detail: "Apple AirDrop BLE · 0.6m · Wi-Fi Aware",
        accent: 0xA78BFAFF,
    },
    NearbyPeerEntry {
        name: "Galaxy S25 Ultra",
        platform: "Android",
        detail: "Android Nearby BLE · 3.4m",
        accent: 0x2DD4BFFF,
    },
];

pub(crate) const SETUP_COUNTRIES: [(&str, &str, &str); 3] = [
    ("Mexico", "America/Mazatlan", "MX"),
    ("United States", "America/Los_Angeles", "US"),
    ("Canada", "America/Toronto", "CA"),
];

pub(crate) const SETUP_WIFIS: [(&str, &str); 3] = [
    ("Casa Murga", "5 GHz · WPA3 · -48 dBm"),
    ("DinoForge-WiFi7", "6 GHz 320MHz · WPA3 · -54 dBm"),
    ("Starlink-LaPaz", "5 GHz · WPA3 · -62 dBm"),
];

pub(crate) const QUICK_CMDS: [&str; 6] = ["ls", "netstat", "gpu-test", "dhcp", "vpp", "clear"];

/// Complete modern 2D interactive Desktop + Mobile OS shell state machine (`#![no_std]`).
pub struct DinoShell {
    pub width: u32,
    pub height: u32,
    pub mode: ShellMode,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub pointer_down: bool,
    pub power: PowerProfile,
    pub wifi_on: bool,
    pub cellular_5g: bool,
    pub nfc_enabled: bool,
    pub nfc_tap_armed: bool,
    pub nfc_tap_count: u32,
    pub nearby_enabled: bool,
    pub nearby_selected: usize,
    pub nearby_ping_sent: u32,
    pub glass_blur: bool,
    pub language: PhoneLanguage,
    pub battery_pct: u8,
    pub charging: bool,
    pub osk_visible: bool,
    pub physical_keyboard_present: bool,
    pub osk_always_show: bool,
    pub(crate) osk_pinned_manual: bool,
    pub oobe_fullscreen: bool,
    pub locked: bool,
    pub pin_configured: bool,
    pub pin_salt: [u8; 16],
    pub pin_verifier: [u8; 32],
    pub(crate) lock_input: [u8; 16],
    pub(crate) lock_input_len: usize,
    pub(crate) lock_last_verified: [u8; 16],
    pub(crate) lock_last_verified_len: usize,
    pub lock_failed_attempts: u8,
    pub lock_error: bool,
    /// Two-stage PIN setup state in Setup Step 3 (`0 = create`, `1 = confirm`, `2 = enrolled`).
    pub setup_pin_stage: u8,
    pub(crate) setup_pin_first: [u8; 16],
    pub(crate) setup_pin_buf: [u8; 16],
    pub(crate) setup_pin_buf_len: usize,
    pub setup_pin_mismatch: bool,
    pub open_menu: MenuOpen,
    pub brightness_pct: u8,
    pub volume_pct: u8,
    pub refresh_hz: u16,
    pub airplane_mode: bool,
    pub nfc_require_auth: bool,
    pub usb4_tunnel_on: bool,
    pub auto_lock: AutoLockTimeout,
    pub cam_privacy_on: bool,
    pub mic_privacy_on: bool,
    pub settings_category: SettingsCategory,
    pub settings_mobile_detail: bool,
    pub app_perms: [AppPermEntry; 6],
    pub installed_apps: [InstalledAppSlot; MAX_INSTALLED_APPS],
    pub installed_app_count: usize,
    pub user_profiles: [UserProfileEntry; 4],
    pub user_profile_count: usize,
    pub active_user_idx: usize,
    pub(crate) machine_id: [u8; 32],
    pub(crate) machine_id_len: usize,
    pub(crate) attest_line: [u8; 64],
    pub(crate) attest_line_len: usize,
    pub tablet_primary: ShellApp,
    pub tablet_secondary: ShellApp,
    pub tablet_focus_right: bool,

    // Personal device settings & Initial Setup Guide (steps 0..=4)
    pub setup_step: u8,
    pub setup_country_idx: usize,
    pub setup_wifi_idx: usize,
    pub setup_esim: bool,
    pub setup_pin_len: usize,
    pub(crate) device_name: [u8; 28],
    pub(crate) device_name_len: usize,
    pub(crate) wifi_pass: [u8; 24],
    pub(crate) wifi_pass_len: usize,

    // Firefox Browser state
    pub(crate) browser_url: [u8; 64],
    pub(crate) browser_url_len: usize,
    pub(crate) browser_status: [u8; 64],
    pub(crate) browser_status_len: usize,
    pub(crate) browser_page_title: [u8; 64],
    pub(crate) browser_page_title_len: usize,
    pub(crate) browser_page_lines: [[u8; 72]; 8],
    pub(crate) browser_page_line_lens: [usize; 8],
    pub(crate) browser_page_line_count: usize,

    // Desktop multi-window Z-order stack (last visible entry = top-most active window)
    pub windows: [ShellWindow; MAX_SHELL_WINDOWS],
    pub win_count: usize,
    /// Native OS window handles for external client applications (e.g. Firefox).
    pub external_windows: ExternalWindowHost,
    /// Active blocking Liquid Glass Sandbox Permission Consent modal (`PendingConsentQueue`).
    pub pending_consent: Option<ConsentPromptState>,
    pub(crate) dragging_win: Option<usize>,
    pub(crate) drag_off_x: i32,
    pub(crate) drag_off_y: i32,
    pub(crate) last_dock_hover: Option<usize>,
    pub(crate) hovered_tl_layer: Option<u32>,
    pub(crate) last_menu_hover: u8,

    /// Bitmask of retained layers (`DIRTY_*`) whose pixels need re-rasterization.
    pub dirty_layers: u16,
    /// Full-screen flush flag used on mode switches or initial frame.
    pub full_damage: bool,

    // Mobile mode active screen (`None` = Phone Home Screen)
    pub phone_app: Option<ShellApp>,

    // Live hardware/OS telemetry strings
    pub(crate) clock: [u8; 24],
    pub(crate) clock_len: usize,
    pub(crate) gpu_line: [u8; 64],
    pub(crate) gpu_line_len: usize,
    pub(crate) sec_chip: [u8; 32],
    pub(crate) sec_chip_len: usize,
    pub vault_unlocked: bool,
    pub fp_progress: u8,

    // Live DinoFS files
    pub(crate) files: [[u8; 32]; 8],
    pub(crate) file_lens: [usize; 8],
    pub(crate) file_count: usize,
    pub(crate) selected_file: usize,

    // Terminal state
    pub(crate) term_lines: [[u8; 64]; 8],
    pub(crate) term_lens: [usize; 8],
    pub(crate) term_count: usize,
    pub(crate) term_input: [u8; 48],
    pub(crate) term_input_len: usize,
    pub(crate) term_last_exec: [u8; 48],
    pub(crate) term_last_exec_len: usize,

    // Camera state
    pub camera_mode: CameraMode,
    pub camera_flash: bool,
    pub photos_taken: u32,

    // Dialer state
    pub(crate) dial_buf: [u8; 20],
    pub(crate) dial_len: usize,
    pub in_call: bool,
    pub muted: bool,
    pub speaker: bool,

    // Messages state
    pub(crate) msgs: [[u8; 44]; 5],
    pub(crate) msg_lens: [usize; 5],
    pub(crate) msg_outgoing: [bool; 5],
    pub(crate) msg_count: usize,
    pub(crate) msg_draft: [u8; 44],
    pub(crate) msg_draft_len: usize,
    pub(crate) msg_last_sent: [u8; 44],
    pub(crate) msg_last_sent_len: usize,

    // Smooth sliding-ribbon Swype/Glide keyboard tracking (48-point sliding buffer!)
    pub(crate) swipe_active: bool,
    pub(crate) swipe_pts: [(u32, u32); 48],
    pub(crate) swipe_pt_len: usize,
    pub(crate) swipe_keys: [u8; 64],
    pub(crate) swipe_key_len: usize,
    pub(crate) last_swype_cands: [Option<&'static str>; 3],
    pub(crate) last_swype_inserted_len: usize,
    pub(crate) osk_shift: bool,
    pub(crate) osk_hover_key: Option<u8>,
}

impl DinoShell {
    /// Creates a `DinoShell` with an explicit boot-time form factor from compiled machine config.
    pub fn new_with_mode(width: u32, height: u32, mode: ShellMode) -> Self {
        let mut s = Self::new(width, height);
        s.mode = mode;
        s.physical_keyboard_present = mode == ShellMode::Desktop;
        s
    }

    pub fn new(width: u32, height: u32) -> Self {
        let w = width.max(360);
        let h = height.max(480);

        let dummy_rect = Rect {
            x: 80,
            y: 70,
            w: 520,
            h: 460,
        };
        let mut windows = [ShellWindow {
            app: ShellApp::Terminal,
            rect: dummy_rect,
            restore_rect: dummy_rect,
            open: false,
            minimized: false,
            maximized: false,
            layer_id: LAYER_WIN_BASE,
        }; MAX_SHELL_WINDOWS];
        for (i, slot) in windows.iter_mut().enumerate() {
            slot.layer_id = LAYER_WIN_BASE + i as u32;
        }

        let term_r = Rect {
            x: 32,
            y: 54,
            w: ((w * 52) / 100).clamp(320, 680),
            h: h.saturating_sub(156).clamp(340, 560),
        };
        let mon_x = term_r.x + term_r.w + 20;
        let mon_r = Rect {
            x: mon_x,
            y: 54,
            w: w.saturating_sub(mon_x + 32).clamp(300, 540),
            h: term_r.h,
        };
        windows[0] = ShellWindow {
            app: ShellApp::Terminal,
            rect: term_r,
            restore_rect: term_r,
            open: true,
            minimized: false,
            maximized: false,
            layer_id: LAYER_WIN_BASE,
        };
        windows[1] = ShellWindow {
            app: ShellApp::Monitor,
            rect: mon_r,
            restore_rect: mon_r,
            open: true,
            minimized: false,
            maximized: false,
            layer_id: LAYER_WIN_BASE + 1,
        };

        let initial_mode = if h > w || w < 640 {
            ShellMode::Phone
        } else if w < 1080 {
            ShellMode::Tablet
        } else {
            ShellMode::Desktop
        };

        let mut s = Self {
            width: w,
            height: h,
            mode: initial_mode,
            cursor_x: w / 2,
            cursor_y: h / 2,
            pointer_down: false,
            power: PowerProfile::Balanced,
            wifi_on: true,
            cellular_5g: true,
            nfc_enabled: true,
            nfc_tap_armed: true,
            nfc_tap_count: 0,
            nearby_enabled: true,
            nearby_selected: 0,
            nearby_ping_sent: 0,
            glass_blur: true,
            language: PhoneLanguage::English,
            battery_pct: 88,
            charging: true,
            osk_visible: false,
            physical_keyboard_present: initial_mode == ShellMode::Desktop,
            osk_always_show: false,
            osk_pinned_manual: false,
            oobe_fullscreen: false,
            locked: false,
            pin_configured: false,
            pin_salt: *b"DFOS_SALT_V1_70F",
            pin_verifier: [0; 32],
            lock_input: [0; 16],
            lock_input_len: 0,
            lock_last_verified: [0; 16],
            lock_last_verified_len: 0,
            lock_failed_attempts: 0,
            lock_error: false,
            setup_pin_stage: 0,
            setup_pin_first: [0; 16],
            setup_pin_buf: [0; 16],
            setup_pin_buf_len: 0,
            setup_pin_mismatch: false,
            open_menu: MenuOpen::None,
            brightness_pct: 82,
            volume_pct: 68,
            refresh_hz: 144,
            airplane_mode: false,
            nfc_require_auth: true,
            usb4_tunnel_on: true,
            auto_lock: AutoLockTimeout::Min1,
            cam_privacy_on: true,
            mic_privacy_on: true,
            settings_category: SettingsCategory::Security,
            settings_mobile_detail: false,
            app_perms: apps::settings::DEFAULT_APP_PERMS,
            installed_apps: [InstalledAppSlot::empty(); MAX_INSTALLED_APPS],
            installed_app_count: 0,
            user_profiles: [
                UserProfileEntry {
                    uid: 1000,
                    name: "Admin (Primary)",
                    role: "uid 1000 · Class C+A FBE · Owner",
                    active: true,
                },
                UserProfileEntry {
                    uid: 1001,
                    name: "Work Profile",
                    role: "uid 1001 · Isolated Class A Vault",
                    active: true,
                },
                UserProfileEntry {
                    uid: 1002,
                    name: "Guest Session",
                    role: "uid 1002 · Ephemeral RAM Sandbox",
                    active: true,
                },
                UserProfileEntry {
                    uid: 1003,
                    name: "Dev Profile",
                    role: "uid 1003 · Loom GPU & Clang SDK",
                    active: true,
                },
            ],
            user_profile_count: 2,
            active_user_idx: 0,
            machine_id: [0; 32],
            machine_id_len: 0,
            attest_line: [0; 64],
            attest_line_len: 0,
            tablet_primary: ShellApp::Nearby,
            tablet_secondary: ShellApp::Terminal,
            tablet_focus_right: false,
            setup_step: 0,
            setup_country_idx: 0,
            setup_wifi_idx: 0,
            setup_esim: false,
            setup_pin_len: 6,
            device_name: [0; 28],
            device_name_len: 0,
            wifi_pass: [0; 24],
            wifi_pass_len: 0,
            browser_url: [0; 64],
            browser_url_len: 0,
            browser_status: [0; 64],
            browser_status_len: 0,
            browser_page_title: [0; 64],
            browser_page_title_len: 0,
            browser_page_lines: [[0; 72]; 8],
            browser_page_line_lens: [0; 8],
            browser_page_line_count: 0,
            windows,
            win_count: 2,
            external_windows: ExternalWindowHost::new(),
            pending_consent: None,
            dragging_win: None,
            drag_off_x: 0,
            drag_off_y: 0,
            last_dock_hover: None,
            hovered_tl_layer: None,
            last_menu_hover: 0,
            dirty_layers: DIRTY_ALL,
            full_damage: true,
            phone_app: None,
            clock: [0; 24],
            clock_len: 0,
            gpu_line: [0; 64],
            gpu_line_len: 0,
            sec_chip: [0; 32],
            sec_chip_len: 0,
            vault_unlocked: true,
            fp_progress: 100,
            files: [[0; 32]; 8],
            file_lens: [0; 8],
            file_count: 0,
            selected_file: 0,
            term_lines: [[0; 64]; 8],
            term_lens: [0; 8],
            term_count: 0,
            term_input: [0; 48],
            term_input_len: 0,
            term_last_exec: [0; 48],
            term_last_exec_len: 0,
            camera_mode: CameraMode::Back50Mp,
            camera_flash: false,
            photos_taken: 0,
            dial_buf: [0; 20],
            dial_len: 0,
            in_call: false,
            muted: false,
            speaker: false,
            msgs: [[0; 44]; 5],
            msg_lens: [0; 5],
            msg_outgoing: [false; 5],
            msg_count: 0,
            msg_draft: [0; 44],
            msg_draft_len: 0,
            msg_last_sent: [0; 44],
            msg_last_sent_len: 0,
            swipe_active: false,
            swipe_pts: [(0, 0); 48],
            swipe_pt_len: 0,
            swipe_keys: [0; 64],
            swipe_key_len: 0,
            last_swype_cands: [None; 3],
            last_swype_inserted_len: 0,
            osk_shift: false,
            osk_hover_key: None,
        };

        s.set_device_name("Geramy's Edge 70");
        s.set_machine_id("moto-edge70-fusion");
        s.set_browser_url("https://start.dinoforge.os");
        s.set_clock("Sat Dec 26 · 21:58");
        s.set_gpu_info("AMD RDNA gfx1151 · 40 CU · Zero-Copy");
        s.set_sec_chip("vTPM 2.0 · FBE · NFC eSE");
        s.set_files(&[
            "bin/gpu-test",
            "bin/netstat",
            "bin/hello-cpp",
            "config/devices.toml",
            "config/security.toml",
            "users/admin/vault/keys.sec",
        ]);
        s.push_terminal_line("DinoForgeOS v2.1  (ARM64 HVF + Retained Layer Compositor)");
        s.push_terminal_line("$ netstat  ->  eth0 10.0.2.15  Wi-Fi 7 · 5G · NFC Ready");
        s.push_terminal_line("$ nearby   ->  4 peers found (iPhone 16 Pro, Pixel 9 Pro, Mac)");
        s.push_terminal_line("Tip: Click 'Setup' or 'Open All' in the top menu bar!");

        s.push_message("Welcome to DinoForgeOS 5G!", false);
        s.push_message("Nearby iPhone & Android radar active.", false);
        s.push_message("Tap Pay & Swype keyboard ready!", true);
        s
    }

    pub fn set_device_name(&mut self, text: &str) {
        self.device_name_len = copy_str(text, &mut self.device_name);
    }

    pub fn set_machine_id(&mut self, text: &str) {
        self.machine_id_len = copy_str(text, &mut self.machine_id);
    }

    pub fn set_attest_line(&mut self, text: &str) {
        self.attest_line_len = copy_str(text, &mut self.attest_line);
    }

    /// Shows the on-screen Swype keyboard ONLY when appropriate:
    /// - Always when user enabled `Settings -> Display -> Always Show On-Screen Keyboard`
    /// - Automatically on Phone / Tablet when no physical hardware keyboard is attached
    /// - NEVER auto-pops on Desktop or when a physical keyboard is detected!
    pub fn request_osk_for_text_input(&mut self) {
        if self.osk_always_show || (!self.physical_keyboard_present && self.mode != ShellMode::Desktop)
        {
            self.set_osk_visible(true, false);
        }
    }

    /// Shows or hides the on-screen keyboard and triggers full keyboard-avoidance reflow.
    pub fn set_osk_visible(&mut self, visible: bool, manual: bool) {
        if self.osk_visible != visible || (visible && manual) {
            let changed = self.osk_visible != visible;
            self.osk_visible = visible;
            self.osk_pinned_manual = visible && manual;
            if changed {
                let osk_h = if visible { self.osk_rect().h } else { 0 };
                self.external_windows.notify_osk_height(osk_h, visible);
            }
            self.dirty_layers = DIRTY_ALL;
            self.full_damage = true;
        }
    }

    /// Allocates a native [`WindowHandleAbi`] for an external application (such as Firefox),
    /// binding it to an unused retained compositor layer and the active hardware form factor.
    pub fn allocate_external_window(
        &mut self,
        title: &str,
        width: u32,
        height: u32,
        gpu_device_id: DeviceId,
    ) -> Option<WindowHandleAbi> {
        let mut chosen_layer = None;
        for lid in LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32) {
            let used_by_builtin = self.windows[..self.win_count]
                .iter()
                .any(|w| w.open && w.layer_id == lid);
            let used_by_ext = self.external_windows.find_by_layer(lid).is_some();
            if !used_by_builtin && !used_by_ext {
                chosen_layer = Some(lid);
                break;
            }
        }
        let layer_id = chosen_layer.or_else(|| {
            (LAYER_WIN_BASE..(LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32))
                .find(|&lid| self.external_windows.find_by_layer(lid).is_none())
        })?;

        let handle = self.external_windows.create_window_handle(
            title,
            width,
            height,
            layer_id,
            self.mode,
            gpu_device_id,
        )?;
        self.dirty_layers |= layer_dirty_bit(handle.layer_id);
        Some(handle)
    }

    /// Dispatches an external client's [`WindowPresentMsg`] commit into [`Self::external_windows`]
    /// and flags the corresponding retained compositor layer bit in [`Self::dirty_layers`].
    pub fn dispatch_external_present(&mut self, present: WindowPresentMsg) -> bool {
        if !self.external_windows.commit_present(present) {
            return false;
        }
        self.dirty_layers |=
            layer_dirty_bit(present.layer_id) | self.external_windows.take_dirty_layer_mask();
        true
    }

    /// Computes a window's effective on-screen `Rect` with iOS/Android-style keyboard avoidance:
    /// when the Swype OSK is open, the focused window smoothly lifts & fits ABOVE `osk_rect().y`
    /// so text inputs and action buttons are never covered by the keyboard!
    pub fn window_visual_rect(&self, win: &ShellWindow, is_focused: bool) -> Rect {
        let mut r = win.rect;
        if self.osk_visible && is_focused && self.mode == ShellMode::Desktop && !self.oobe_fullscreen {
            let limit_bottom = self.osk_rect().y.saturating_sub(10);
            let min_top = 42u32;
            if r.y.saturating_add(r.h) > limit_bottom {
                let overflow = r.y.saturating_add(r.h).saturating_sub(limit_bottom);
                r.y = r.y.saturating_sub(overflow).max(min_top);
                if r.y.saturating_add(r.h) > limit_bottom {
                    r.h = limit_bottom.saturating_sub(r.y).max(200);
                }
            }
        }
        r
    }

    pub fn active_user_profile(&self) -> UserProfileEntry {
        self.user_profiles[self.active_user_idx.min(self.user_profile_count.saturating_sub(1))]
    }

    pub fn set_browser_url(&mut self, url: &str) {
        self.browser_url_len = copy_str(url, &mut self.browser_url);
    }

    pub fn set_browser_status(&mut self, status: &str) {
        self.browser_status_len = copy_str(status, &mut self.browser_status);
    }

    pub fn clear_browser_page(&mut self) {
        self.browser_page_title_len = 0;
        self.browser_page_line_count = 0;
    }

    pub fn set_browser_page(&mut self, status: &str, title: &str, lines: &[&str]) {
        self.browser_status_len = copy_str(status, &mut self.browser_status);
        self.browser_page_title_len = copy_str(title, &mut self.browser_page_title);
        self.browser_page_line_count = 0;
        for &line in lines.iter().take(self.browser_page_lines.len()) {
            let idx = self.browser_page_line_count;
            self.browser_page_line_lens[idx] = copy_str(line, &mut self.browser_page_lines[idx]);
            self.browser_page_line_count += 1;
        }
    }

    pub fn setup_country_name(&self) -> &'static str {
        SETUP_COUNTRIES[self.setup_country_idx.min(SETUP_COUNTRIES.len() - 1)].0
    }

    pub fn device_name_str(&self) -> &str {
        core::str::from_utf8(&self.device_name[..self.device_name_len]).unwrap_or("DinoForge")
    }

    pub fn set_clock(&mut self, text: &str) {
        self.clock_len = copy_str(text, &mut self.clock);
    }

    pub fn set_gpu_info(&mut self, text: &str) {
        self.gpu_line_len = copy_str(text, &mut self.gpu_line);
    }

    pub fn set_sec_chip(&mut self, text: &str) {
        self.sec_chip_len = copy_str(text, &mut self.sec_chip);
    }

    pub fn set_files(&mut self, entries: &[&str]) {
        self.file_count = 0;
        for &e in entries.iter().take(self.files.len()) {
            self.file_lens[self.file_count] = copy_str(e, &mut self.files[self.file_count]);
            self.file_count += 1;
        }
    }

    pub fn push_terminal_line(&mut self, line: &str) {
        if self.term_count == self.term_lines.len() {
            for i in 0..self.term_lines.len() - 1 {
                self.term_lines[i] = self.term_lines[i + 1];
                self.term_lens[i] = self.term_lens[i + 1];
            }
            self.term_count -= 1;
        }
        let slot = self.term_count;
        self.term_lens[slot] = copy_str(line, &mut self.term_lines[slot]);
        self.term_count += 1;
    }

    pub fn term_input_str(&self) -> &str {
        core::str::from_utf8(&self.term_input[..self.term_input_len]).unwrap_or("")
    }

    pub fn msg_draft_str(&self) -> &str {
        core::str::from_utf8(&self.msg_draft[..self.msg_draft_len]).unwrap_or("")
    }

    pub fn hovered_tl_layer(&self) -> Option<u32> {
        self.hovered_tl_layer
    }

    pub fn swipe_pt_len(&self) -> usize {
        self.swipe_pt_len
    }

    pub fn swype_candidates(&self) -> [Option<&'static str>; 3] {
        self.last_swype_cands
    }

    pub(crate) fn push_message(&mut self, text: &str, outgoing: bool) {
        if self.msg_count == self.msgs.len() {
            for i in 0..self.msgs.len() - 1 {
                self.msgs[i] = self.msgs[i + 1];
                self.msg_lens[i] = self.msg_lens[i + 1];
                self.msg_outgoing[i] = self.msg_outgoing[i + 1];
            }
            self.msg_count -= 1;
        }
        let slot = self.msg_count;
        self.msg_lens[slot] = copy_str(text, &mut self.msgs[slot]);
        self.msg_outgoing[slot] = outgoing;
        self.msg_count += 1;
    }

    pub(crate) fn top_visible_window_idx(&self) -> Option<usize> {
        for i in (0..self.win_count).rev() {
            if self.windows[i].open && !self.windows[i].minimized {
                return Some(i);
            }
        }
        None
    }

    pub(crate) fn top_visible_layer_id(&self) -> Option<u32> {
        self.top_visible_window_idx()
            .map(|i| self.windows[i].layer_id)
    }

    pub fn focused_app(&self) -> Option<ShellApp> {
        self.top_visible_window_idx().map(|i| self.windows[i].app)
    }

    /// Opens or restores (if minimized) and brings `app` to the very top of Z-order!
    pub fn open_or_focus_app(&mut self, app: ShellApp) {
        if self.mode == ShellMode::Phone {
            self.phone_app = Some(app);
            self.dirty_layers |= DIRTY_TOPBAR | layer_dirty_bit(LAYER_WIN_BASE);
            return;
        }
        for i in 0..self.win_count {
            if self.windows[i].open && self.windows[i].app == app {
                let prev_top_lid = self.top_visible_layer_id();
                let mut w = self.windows[i];
                w.minimized = false;
                for j in i..self.win_count - 1 {
                    self.windows[j] = self.windows[j + 1];
                }
                self.windows[self.win_count - 1] = w;
                self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(w.layer_id);
                if let Some(pl) = prev_top_lid {
                    self.dirty_layers |= layer_dirty_bit(pl);
                }
                return;
            }
        }
        let (ww, wh) = default_window_size(app);
        let cascade = (self.win_count as u32) % 6;
        let wx = (48 + cascade * 44).min(self.width.saturating_sub(ww + 26));
        let wy = (52 + cascade * 26).min(self.height.saturating_sub(wh + 96));
        let r = Rect {
            x: wx,
            y: wy,
            w: ww.min(self.width.saturating_sub(48)),
            h: wh.min(self.height.saturating_sub(140)),
        };

        let prev_top_lid = self.top_visible_layer_id();
        if let Some(closed_idx) = (0..self.win_count).find(|&i| !self.windows[i].open) {
            let lid = self.windows[closed_idx].layer_id;
            for j in closed_idx..self.win_count - 1 {
                self.windows[j] = self.windows[j + 1];
            }
            self.windows[self.win_count - 1] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: lid,
            };
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(lid);
        } else if self.win_count < MAX_SHELL_WINDOWS {
            let lid = self.windows[self.win_count].layer_id;
            self.windows[self.win_count] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: lid,
            };
            self.win_count += 1;
            self.dirty_layers |= DIRTY_TOPBAR | DIRTY_DOCK | layer_dirty_bit(lid);
        }
        if let Some(pl) = prev_top_lid {
            self.dirty_layers |= layer_dirty_bit(pl);
        }
    }

    /// Opens ALL 10 apps in a clean cascading Z-order deck so active focus, stacking,
    /// minimize, maximize, and close can all be verified immediately!
    pub fn open_all_windows_cascaded(&mut self) {
        self.mode = ShellMode::Desktop;
        self.win_count = 0;
        for (i, &app) in ShellApp::ALL_APPS.iter().enumerate() {
            let (ww, wh) = default_window_size(app);
            let wx = (36 + (i as u32) * 52).min(self.width.saturating_sub(ww + 26));
            let wy = (48 + (i as u32) * 20).min(self.height.saturating_sub(wh + 96));
            let r = Rect {
                x: wx,
                y: wy,
                w: ww.min(self.width.saturating_sub(48)),
                h: wh.min(self.height.saturating_sub(140)),
            };
            self.windows[i] = ShellWindow {
                app,
                rect: r,
                restore_rect: r,
                open: true,
                minimized: false,
                maximized: false,
                layer_id: LAYER_WIN_BASE + i as u32,
            };
            self.win_count += 1;
        }
        self.dirty_layers = DIRTY_ALL;
        self.full_damage = true;
    }

    /// Returns `(origin_x, origin_y, width, height, visible, z_order)` for retained layer `1..=14`.
    pub fn layer_placement(&self, layer_id: u32) -> (u32, u32, u32, u32, bool, u32) {
        let pad = LAYER_SHADOW_PAD;
        let native_phone = self.mode == ShellMode::Phone && self.is_native_phone();
        match layer_id {
            LAYER_TOPBAR => {
                if native_phone || self.oobe_fullscreen || self.locked {
                    return (0, 0, 0, 0, false, 13);
                }
                let r = self.top_bar_rect();
                (r.x, r.y, r.w, r.h, true, 13)
            }
            LAYER_DOCK => {
                if self.mode != ShellMode::Desktop || self.oobe_fullscreen || self.locked {
                    return (0, 0, 0, 0, false, 12);
                }
                let d = self.dock_rect();
                let top_extra = 38u32;
                let ox = d.x.saturating_sub(pad);
                let oy = d.y.saturating_sub(top_extra);
                let lw = (d.w + pad * 2).min(self.width.saturating_sub(ox));
                let lh = (d.h + top_extra + pad).min(self.height.saturating_sub(oy));
                (ox, oy, lw, lh, true, 12)
            }
            LAYER_OSK => {
                if !self.osk_visible || self.locked {
                    return (0, 0, 0, 0, false, 14);
                }
                let k = self.osk_rect();
                let ox = k.x.saturating_sub(pad);
                let oy = k.y.saturating_sub(pad);
                let lw = (k.w + pad * 2).min(self.width.saturating_sub(ox));
                let lh = (k.h + pad * 2).min(self.height.saturating_sub(oy));
                (ox, oy, lw, lh, true, 14)
            }
            LAYER_MENU => {
                if self.locked {
                    return (0, 0, 0, 0, false, 15);
                }
                if let Some(m) = self.active_menu_rect() {
                    let ox = m.x.saturating_sub(pad);
                    let oy = m.y.saturating_sub(pad);
                    let lw = (m.w + pad * 2).min(self.width.saturating_sub(ox));
                    let lh = (m.h + pad * 2).min(self.height.saturating_sub(oy));
                    (ox, oy, lw, lh, true, 15)
                } else {
                    (0, 0, 0, 0, false, 15)
                }
            }
            id if (LAYER_WIN_BASE..LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32).contains(&id) => {
                if self.locked {
                    if id == LAYER_WIN_BASE {
                        return (0, 0, self.width, self.height, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.oobe_fullscreen {
                    if id == LAYER_WIN_BASE {
                        let c = self.oobe_card_rect();
                        let ox = c.x.saturating_sub(pad);
                        let oy = c.y.saturating_sub(pad);
                        let lw = (c.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (c.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.mode == ShellMode::Phone {
                    if id == LAYER_WIN_BASE {
                        if native_phone {
                            return (0, 0, self.width, self.height, true, 2);
                        }
                        let ch = self.phone_chassis_rect();
                        let ox = ch.x.saturating_sub(pad);
                        let oy = ch.y.saturating_sub(pad);
                        let lw = (ch.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (ch.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                if self.mode == ShellMode::Tablet {
                    if id == LAYER_WIN_BASE {
                        return (0, 0, self.width, self.height, true, 2);
                    }
                    return (0, 0, 0, 0, false, 1);
                }
                let top_vis = self.top_visible_window_idx();
                for i in 0..self.win_count {
                    let w = &self.windows[i];
                    if w.layer_id == id {
                        let vis = w.open && !w.minimized;
                        if !vis {
                            return (0, 0, 0, 0, false, 1 + i as u32);
                        }
                        let vr = self.window_visual_rect(w, top_vis == Some(i));
                        let ox = vr.x.saturating_sub(pad);
                        let oy = vr.y.saturating_sub(pad);
                        let lw = (vr.w + pad * 2).min(self.width.saturating_sub(ox));
                        let lh = (vr.h + pad * 2).min(self.height.saturating_sub(oy));
                        return (ox, oy, lw, lh, true, 1 + i as u32);
                    }
                }
                (0, 0, 0, 0, false, 1)
            }
            _ => (0, 0, 0, 0, false, 0),
        }
    }

    /// Composes a single retained layer (`1..=14`) in local `(0, 0)` coordinates.
    pub fn compose_layer_into<'a>(&'a self, layer_id: u32, f: &mut ModernFrame<'a>) {
        f.clear();
        let (ox, oy, _, _, vis, _) = self.layer_placement(layer_id);
        if !vis {
            return;
        }
        match layer_id {
            LAYER_TOPBAR => self.draw_top_bar(f),
            LAYER_DOCK => self.draw_desktop_dock(f),
            LAYER_OSK => self.draw_osk(f),
            LAYER_MENU => self.draw_active_menu(f),
            id if (LAYER_WIN_BASE..LAYER_WIN_BASE + MAX_SHELL_WINDOWS as u32).contains(&id) => {
                if self.locked && id == LAYER_WIN_BASE {
                    self.draw_lock_screen(f);
                } else if self.oobe_fullscreen && id == LAYER_WIN_BASE {
                    self.draw_oobe_fullscreen(f);
                } else if self.mode == ShellMode::Phone && id == LAYER_WIN_BASE {
                    self.draw_phone_mode(f);
                } else if self.mode == ShellMode::Tablet && id == LAYER_WIN_BASE {
                    self.draw_tablet_mode(f);
                } else {
                    let top_vis = self.top_visible_window_idx();
                    for i in 0..self.win_count {
                        if self.windows[i].layer_id == id
                            && self.windows[i].open
                            && !self.windows[i].minimized
                        {
                            let focused = top_vis == Some(i);
                            let mut win = self.windows[i];
                            win.rect = self.window_visual_rect(&win, focused);
                            let tl_hover = self.hovered_tl_layer == Some(win.layer_id);
                            let body = draw_window_chrome(
                                f,
                                &win,
                                focused,
                                self.glass_blur,
                                tl_hover,
                            );
                            self.draw_app_body(f, win.app, body);
                            break;
                        }
                    }
                }
            }
            _ => return,
        }
        for c in &mut f.cmds[..f.cmd_len] {
            c.x = c.x.saturating_sub(ox);
            c.y = c.y.saturating_sub(oy);
            if c.op == GFX_OP_LINE {
                c.w = c.w.saturating_sub(ox);
                c.h = c.h.saturating_sub(oy);
            }
        }
        for t in &mut f.texts[..f.text_len] {
            t.x = t.x.saturating_sub(ox);
            t.y = t.y.saturating_sub(oy);
        }
    }

    /// Exact retained alpha-layer compositor render (pixel-identical to `kernel/core/src/compositor.rs`!).
    /// Renders every visible layer into `layer_buf` as a true `preserve_alpha` surface, then composites
    /// in strict Z-order onto `surface` using `blit_alpha_clipped_ex(..., self.glass_blur)`.
    pub fn render_composited_to_surface(
        &self,
        surface: &mut HardwareSurface,
        layer_buf: &mut [u32],
    ) {
        let mut frame = ModernFrame::new();
        surface.execute_cmd(&LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x050914FF,
            color1: 0x0D1A34FF,
        });
        for z in 1..=15u32 {
            for lid in 1..=MAX_TOTAL_LAYERS {
                let (ox, oy, lw, lh, vis, lz) = self.layer_placement(lid);
                if !vis || lz != z || lw == 0 || lh == 0 {
                    continue;
                }
                let need = (lw as usize).saturating_mul(lh as usize);
                if need > layer_buf.len() {
                    continue;
                }
                let mut ls = HardwareSurface::new_alpha_layer(
                    layer_buf.as_mut_ptr(),
                    lw,
                    lh,
                    lw,
                    surface.is_bgr,
                );
                ls.clear_transparent();
                self.compose_layer_into(lid, &mut frame);
                for c in frame.cmds() {
                    ls.execute_cmd(c);
                }
                for t in frame.texts() {
                    ls.draw_text_styled(t.x, t.y, t.rgba, t.size_px, t.bold, t.text);
                }
                ls.blit_alpha_clipped_ex(
                    surface,
                    ox as i32,
                    oy as i32,
                    0,
                    0,
                    self.width,
                    self.height,
                    self.glass_blur,
                );
            }
        }
        if !self.is_native_phone() {
            surface.draw_arrow_cursor(self.cursor_x, self.cursor_y);
        }
    }

    /// Direct full-frame render onto a `HardwareSurface` (strict Z-order layer-by-layer so
    /// overlapping windows NEVER bleed text through front windows!).
    pub fn render_to_surface(&self, surface: &mut HardwareSurface) {
        let mut frame = ModernFrame::new();
        surface.execute_cmd(&LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x050914FF,
            color1: 0x0D1A34FF,
        });
        for z in 1..=15u32 {
            for lid in 1..=MAX_TOTAL_LAYERS {
                let (ox, oy, _, _, vis, lz) = self.layer_placement(lid);
                if !vis || lz != z {
                    continue;
                }
                self.compose_layer_into(lid, &mut frame);
                for c in frame.cmds() {
                    let mut sc = *c;
                    sc.x = sc.x.saturating_add(ox);
                    sc.y = sc.y.saturating_add(oy);
                    if sc.op == GFX_OP_LINE {
                        sc.w = sc.w.saturating_add(ox);
                        sc.h = sc.h.saturating_add(oy);
                    }
                    surface.execute_cmd(&sc);
                }
                for t in frame.texts() {
                    surface.draw_text_styled(
                        t.x.saturating_add(ox),
                        t.y.saturating_add(oy),
                        t.rgba,
                        t.size_px,
                        t.bold,
                        t.text,
                    );
                }
            }
        }
        if !self.is_native_phone() {
            surface.draw_arrow_cursor(self.cursor_x, self.cursor_y);
        }
    }
}

pub(crate) const fn default_window_size(app: ShellApp) -> (u32, u32) {
    match app {
        ShellApp::Browser => (620, 480),
        ShellApp::Dialer => (376, 510),
        ShellApp::Camera => (540, 480),
        ShellApp::Messages => (500, 470),
        ShellApp::Nearby => (540, 490),
        ShellApp::Security => (490, 460),
        ShellApp::Settings => (720, 500),
        ShellApp::Setup => (560, 460),
        ShellApp::Files => (560, 460),
        ShellApp::Monitor => (500, 520),
        ShellApp::Terminal => (640, 520),
    }
}
