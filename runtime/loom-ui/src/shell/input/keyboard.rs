//! Keyboard character, backspace, enter, PIN setup, and messaging dispatch for `DinoShell`.

use crate::shell::{DinoShell, PIN_DIGITS, SettingsCategory, ShellAction, ShellApp, ShellMode};
use runtime_abi::syscall::{
    WIN_EV_KEY_BACKSPACE, WIN_EV_KEY_CHAR, WIN_EV_KEY_ENTER, WindowEventMsg,
};

impl DinoShell {
    pub(crate) fn handle_setup_pin_digit(&mut self, ch: u8) -> ShellAction<'_> {
        if !ch.is_ascii_digit() {
            return ShellAction::Redraw;
        }
        if self.setup_pin_stage == 2 {
            self.setup_pin_stage = 0;
            self.setup_pin_buf_len = 0;
        }
        self.setup_pin_mismatch = false;
        if self.setup_pin_buf_len < PIN_DIGITS {
            self.setup_pin_buf[self.setup_pin_buf_len] = ch;
            self.setup_pin_buf_len += 1;
        }
        if self.setup_pin_buf_len == PIN_DIGITS {
            if self.setup_pin_stage == 0 {
                self.setup_pin_first = self.setup_pin_buf;
                self.setup_pin_buf = [0; 16];
                self.setup_pin_buf_len = 0;
                self.setup_pin_stage = 1;
            } else if self.setup_pin_stage == 1 {
                let n = PIN_DIGITS;
                if self.setup_pin_first[..n] == self.setup_pin_buf[..n] {
                    let mut pin_copy = [0u8; 16];
                    pin_copy[..n].copy_from_slice(&self.setup_pin_buf[..n]);
                    if let Ok(pin_str) = core::str::from_utf8(&pin_copy[..n]) {
                        self.enroll_pin(pin_str);
                    }
                    self.setup_pin_first = [0; 16];
                    self.setup_pin_buf = [0; 16];
                    self.setup_pin_buf_len = 0;
                    self.setup_pin_stage = 2;
                    return ShellAction::PinConfigured;
                } else {
                    self.setup_pin_first = [0; 16];
                    self.setup_pin_buf = [0; 16];
                    self.setup_pin_buf_len = 0;
                    self.setup_pin_stage = 0;
                    self.setup_pin_mismatch = true;
                }
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_setup_pin_backspace(&mut self) -> ShellAction<'_> {
        if self.setup_pin_buf_len > 0 {
            self.setup_pin_buf_len -= 1;
            self.setup_pin_buf[self.setup_pin_buf_len] = 0;
        }
        self.setup_pin_mismatch = false;
        ShellAction::Redraw
    }

    pub(crate) fn insert_char(&mut self, ch: u8) -> ShellAction<'_> {
        if self.mode == ShellMode::Desktop
            && let Some(ext_wid) = self.focused_external_window_id()
        {
            let _ = self.external_windows.push_shell_input(
                ext_wid,
                WindowEventMsg {
                    kind: WIN_EV_KEY_CHAR,
                    window_id: ext_wid,
                    a: ch as u32,
                    b: 0,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                },
            );
            return ShellAction::None;
        }
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) => {
                if self.browser_url_len < self.browser_url.len() {
                    self.browser_url[self.browser_url_len] = ch;
                    self.browser_url_len += 1;
                }
            }
            Some(ShellApp::Setup) => match self.setup_step {
                0 => {
                    if self.device_name_len < self.device_name.len() {
                        self.device_name[self.device_name_len] = ch;
                        self.device_name_len += 1;
                    }
                }
                1 => {
                    if self.wifi_pass_len < self.wifi_pass.len() {
                        self.wifi_pass[self.wifi_pass_len] = ch;
                        self.wifi_pass_len += 1;
                    }
                }
                3 => {
                    if self.ssh_input_focused {
                        if self.ssh_pubkey_len < self.ssh_pubkey.len() {
                            self.ssh_pubkey[self.ssh_pubkey_len] = ch;
                            self.ssh_pubkey_len += 1;
                        }
                        return ShellAction::Redraw;
                    }
                    return self.handle_setup_pin_digit(ch);
                }
                _ => {}
            },
            Some(ShellApp::Settings)
                if self.settings_category == SettingsCategory::Security && self.ssh_input_focused =>
            {
                if self.ssh_pubkey_len < self.ssh_pubkey.len() {
                    self.ssh_pubkey[self.ssh_pubkey_len] = ch;
                    self.ssh_pubkey_len += 1;
                }
            }
            Some(ShellApp::Store) if self.store.dpk_focused => {
                if self.store.dpk_path_len < self.store.dpk_path.len() {
                    self.store.dpk_path[self.store.dpk_path_len] = ch;
                    self.store.dpk_path_len += 1;
                }
            }
            Some(ShellApp::Messages) => {
                if self.msg_draft_len < self.msg_draft.len() {
                    self.msg_draft[self.msg_draft_len] = ch;
                    self.msg_draft_len += 1;
                }
            }
            Some(ShellApp::Dialer) => {
                if (ch.is_ascii_digit() || ch == b'*' || ch == b'#' || ch == b'+')
                    && self.dial_len < self.dial_buf.len()
                {
                    self.dial_buf[self.dial_len] = ch;
                    self.dial_len += 1;
                }
            }
            _ => {
                if self.term_input_len < self.term_input.len() {
                    self.term_input[self.term_input_len] = ch;
                    self.term_input_len += 1;
                }
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_backspace(&mut self) -> ShellAction<'_> {
        if self.mode == ShellMode::Desktop
            && let Some(ext_wid) = self.focused_external_window_id()
        {
            let _ = self.external_windows.push_shell_input(
                ext_wid,
                WindowEventMsg {
                    kind: WIN_EV_KEY_BACKSPACE,
                    window_id: ext_wid,
                    a: 0,
                    b: 0,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                },
            );
            return ShellAction::None;
        }
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) if self.browser_url_len > 0 => self.browser_url_len -= 1,
            Some(ShellApp::Setup) => match self.setup_step {
                0 if self.device_name_len > 0 => self.device_name_len -= 1,
                1 if self.wifi_pass_len > 0 => self.wifi_pass_len -= 1,
                3 => {
                    if self.ssh_input_focused {
                        if self.ssh_pubkey_len > 0 {
                            self.ssh_pubkey_len -= 1;
                            self.ssh_pubkey[self.ssh_pubkey_len] = 0;
                        }
                        return ShellAction::Redraw;
                    }
                    return self.handle_setup_pin_backspace();
                }
                _ => {}
            },
            Some(ShellApp::Settings)
                if self.settings_category == SettingsCategory::Security && self.ssh_input_focused =>
            {
                if self.ssh_pubkey_len > 0 {
                    self.ssh_pubkey_len -= 1;
                    self.ssh_pubkey[self.ssh_pubkey_len] = 0;
                }
            }
            Some(ShellApp::Store) if self.store.dpk_focused => {
                if self.store.dpk_path_len > 0 {
                    self.store.dpk_path_len -= 1;
                    self.store.dpk_path[self.store.dpk_path_len] = 0;
                }
            }
            Some(ShellApp::Messages) if self.msg_draft_len > 0 => self.msg_draft_len -= 1,
            Some(ShellApp::Dialer) if self.dial_len > 0 => self.dial_len -= 1,
            _ if self.term_input_len > 0 => self.term_input_len -= 1,
            _ => {}
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_enter(&mut self) -> ShellAction<'_> {
        if self.mode == ShellMode::Desktop
            && let Some(ext_wid) = self.focused_external_window_id()
        {
            let _ = self.external_windows.push_shell_input(
                ext_wid,
                WindowEventMsg {
                    kind: WIN_EV_KEY_ENTER,
                    window_id: ext_wid,
                    a: 0,
                    b: 0,
                    mods: 0,
                    _pad: 0,
                    timestamp_ns: 0,
                },
            );
            return ShellAction::None;
        }
        let target = self.active_typing_app();
        match target {
            Some(ShellApp::Browser) if self.browser_url_len > 0 => {
                let u = core::str::from_utf8(&self.browser_url[..self.browser_url_len])
                    .unwrap_or("");
                ShellAction::FetchUrl(u)
            }
            Some(ShellApp::Messages) if self.msg_draft_len > 0 => self.send_draft_message(),
            Some(ShellApp::Setup) => {
                if self.setup_step == 3 && self.ssh_input_focused {
                    self.ssh_input_focused = false;
                    return ShellAction::ConfigureSsh {
                        enabled: self.ssh_enabled,
                        password_auth: self.ssh_password_auth,
                        pubkey: self.ssh_pubkey_str(),
                    };
                }
                if self.setup_step < 4 {
                    self.setup_step += 1;
                    if self.setup_step >= 2 && self.osk_visible {
                        self.set_osk_visible(false, false);
                    }
                }
                ShellAction::Redraw
            }
            Some(ShellApp::Settings)
                if self.settings_category == SettingsCategory::Security && self.ssh_input_focused =>
            {
                self.ssh_input_focused = false;
                ShellAction::ConfigureSsh {
                    enabled: self.ssh_enabled,
                    password_auth: self.ssh_password_auth,
                    pubkey: self.ssh_pubkey_str(),
                }
            }
            Some(ShellApp::Store) if self.store.dpk_focused => {
                self.store.dpk_focused = false;
                ShellAction::Redraw
            }
            _ if self.term_input_len > 0 => {
                self.term_last_exec_len = self.term_input_len;
                self.term_last_exec[..self.term_input_len]
                    .copy_from_slice(&self.term_input[..self.term_input_len]);
                self.term_input_len = 0;
                let cmd = core::str::from_utf8(&self.term_last_exec[..self.term_last_exec_len])
                    .unwrap_or("");
                if cmd.trim() == "clear" {
                    self.term_count = 0;
                    return ShellAction::Redraw;
                }
                ShellAction::SpawnCommand(cmd)
            }
            _ => ShellAction::None,
        }
    }

    pub(crate) fn send_draft_message(&mut self) -> ShellAction<'_> {
        self.msg_last_sent_len = self.msg_draft_len;
        self.msg_last_sent[..self.msg_draft_len]
            .copy_from_slice(&self.msg_draft[..self.msg_draft_len]);
        let mut tmp = [0u8; 44];
        tmp[..self.msg_draft_len].copy_from_slice(&self.msg_draft[..self.msg_draft_len]);
        let len = self.msg_draft_len;
        self.msg_draft_len = 0;
        if let Ok(s) = core::str::from_utf8(&tmp[..len]) {
            self.push_message(s, true);
        }
        let body =
            core::str::from_utf8(&self.msg_last_sent[..self.msg_last_sent_len]).unwrap_or("");
        ShellAction::SendSms { body }
    }
}
