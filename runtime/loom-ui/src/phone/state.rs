//! `PhoneSession` state model, constructors, accessors, and damage tracking.

use crate::layout::Rect;
use crate::phone::keyboard::{KeyboardMode, TouchKeyboard};
use crate::phone::oobe::OobeStep;
use crate::phone::status_bar::{PhoneStatusBar, copy_str_to_buf};
use crate::phone::types::{
    CameraMode, DEFAULT_PHONE_HEIGHT, DEFAULT_PHONE_WIDTH, DEFAULT_WIFI_NETWORKS, DirtyRect,
    EDGE70_DPI_SCALE_X100, FormFactor, Orientation, PIN_LENGTH, PhoneApp, PhoneLanguage,
    SimMode, WifiNetwork,
};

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

    pub(crate) fn push_sms_inbox(&mut self, msg: &str) {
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
