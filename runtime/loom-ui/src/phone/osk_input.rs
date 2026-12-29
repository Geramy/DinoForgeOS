//! Virtual keyboard and hardware key processing (`OskKey`) for `PhoneSession`.

use crate::phone::keyboard::{KeyboardMode, OskKey};
use crate::phone::oobe::OobeStep;
use crate::phone::state::PhoneSession;
use crate::phone::types::{DirtyRect, PIN_LENGTH, PhoneAction, PhoneApp};

impl PhoneSession {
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
}
