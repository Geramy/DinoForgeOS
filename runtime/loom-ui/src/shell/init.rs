//! `DinoShell` constructors (`new`, `new_with_mode`) and boot defaults.

use crate::layout::Rect;
use crate::phone::{CameraMode, PhoneLanguage};
use crate::shell::apps::monitor_types::SystemStudioTelemetry;
use crate::shell::apps::settings::{
    self, AutoLockTimeout, LiveGrantsState, SettingsCategory, TrustUiState,
};
use crate::shell::apps::store_types::StoreState;
use crate::shell::installed_apps::{InstalledAppSlot, MAX_INSTALLED_APPS};
use crate::shell::menus::MenuOpen;
use crate::shell::state::DinoShell;
use crate::shell::types::{
    DEFAULT_USER_PROFILES, DIRTY_ALL, LAYER_WIN_BASE, MAX_SHELL_WINDOWS, PowerProfile, ShellApp,
    ShellMode, ShellWindow,
};
use crate::shell::window_handle::ExternalWindowHost;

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
            app_perms: settings::DEFAULT_APP_PERMS,
            installed_apps: [InstalledAppSlot::empty(); MAX_INSTALLED_APPS],
            installed_app_count: 0,
            user_profiles: DEFAULT_USER_PROFILES,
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
            window_ext_id: [0; MAX_SHELL_WINDOWS],
            external_windows: ExternalWindowHost::new(),
            pending_consent: None,
            dragging_win: None,
            drag_off_x: 0,
            drag_off_y: 0,
            ext_pointer_wid: 0,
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
            ssh_enabled: false,
            ssh_password_auth: false,
            ssh_service_running: false,
            ssh_input_focused: false,
            ssh_pubkey: [0; 160],
            ssh_pubkey_len: 0,
            ssh_host_fp: [0; 64],
            ssh_host_fp_len: 0,
            store: StoreState::new(),
            trust: TrustUiState::new(),
            live_grants: LiveGrantsState::new(),
            studio_telemetry: SystemStudioTelemetry::new(),
        };

        s.set_device_name("DinoForge Edge 70");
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
}
