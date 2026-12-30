//! `DinoShell` core state struct definition.

use crate::phone::{CameraMode, PhoneLanguage};
use crate::shell::apps::monitor_types::SystemStudioTelemetry;
use crate::shell::apps::settings::{
    AppPermEntry, AutoLockTimeout, LiveGrantsState, SettingsCategory, TrustUiState, UserProfileEntry,
};
use crate::shell::apps::store_types::StoreState;
use crate::shell::consent_modal::ConsentPromptState;
use crate::shell::installed_apps::{InstalledAppSlot, MAX_INSTALLED_APPS};
use crate::shell::menus::MenuOpen;
use crate::shell::types::{MAX_SHELL_WINDOWS, PowerProfile, ShellApp, ShellMode, ShellWindow};
use crate::shell::window_handle::ExternalWindowHost;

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
    /// Parallel external `window_id` table (`0` = built-in `ShellWindow`, `> 0` = external handle).
    pub window_ext_id: [u32; MAX_SHELL_WINDOWS],
    /// Native OS window handles for external client applications (e.g. Firefox).
    pub external_windows: ExternalWindowHost,
    /// Active blocking Liquid Glass Sandbox Permission Consent modal (`PendingConsentQueue`).
    pub pending_consent: Option<ConsentPromptState>,
    pub(crate) dragging_win: Option<usize>,
    pub(crate) drag_off_x: i32,
    pub(crate) drag_off_y: i32,
    pub(crate) ext_pointer_wid: u32,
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

    // Remote Access (OpenSSH Server — strictly OFF by default until explicit user consent!)
    pub ssh_enabled: bool,
    pub ssh_password_auth: bool,
    pub ssh_service_running: bool,
    pub ssh_input_focused: bool,
    pub(crate) ssh_pubkey: [u8; 160],
    pub(crate) ssh_pubkey_len: usize,
    pub(crate) ssh_host_fp: [u8; 64],
    pub(crate) ssh_host_fp_len: usize,

    // DinoForge Store (`dino pkg` + Verified Publisher + `.dpk` sideloading)
    pub store: StoreState,

    // Verified Boot, 5-Tier PKI, CRL & Developer Mode Trust UI
    pub trust: TrustUiState,

    // Live data/services/userd/grants.db Approved/Denied Permissions Manager
    pub live_grants: LiveGrantsState,

    // Live CPU / RAM / GPU frequency, usage & bandwidth telemetry for System Studio
    pub studio_telemetry: SystemStudioTelemetry,
}
