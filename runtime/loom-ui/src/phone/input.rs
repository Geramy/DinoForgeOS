//! Touch, gesture, home-bar swipe, and app tap event handlers for `PhoneSession`.

use crate::interactive::UiInputEvent;
use crate::phone::keyboard::{MAX_SWIPE_KEYS, OskKey};
use crate::phone::oobe::OobeStep;
use crate::phone::state::PhoneSession;
use crate::phone::status_bar::copy_str_to_buf;
use crate::phone::types::{
    CameraMode, DirtyRect, FormFactor, PhoneAction, PhoneApp, PhoneLanguage, rect_contains,
};

impl PhoneSession {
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

    pub(crate) fn trigger_dial_or_hangup(&mut self) -> PhoneAction<'_> {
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

    pub(crate) fn commit_sms_draft(&mut self) -> PhoneAction<'_> {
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
}
