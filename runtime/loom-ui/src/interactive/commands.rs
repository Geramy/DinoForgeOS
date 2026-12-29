//! Passphrase accessors and terminal command history / dispatch for `DesktopSession`.

use crate::interactive::state::DesktopSession;
use crate::interactive::types::{AppTab, SessionAction};

impl DesktopSession {
    /// Returns the currently entered passphrase string (ASCII) for authentication.
    pub fn passphrase(&self) -> &str {
        core::str::from_utf8(&self.pass_buf[..self.pass_len]).unwrap_or("")
    }

    /// Returns the live terminal command line currently being typed.
    pub fn current_command(&self) -> &str {
        core::str::from_utf8(&self.cmd_buf[..self.cmd_len]).unwrap_or("")
    }

    /// Commits the current terminal command buffer into `history[0]` (shifting older entries),
    /// clears `cmd_buf`, and returns the committed command as `Option<&str>`.
    pub fn submit_command(&mut self) -> Option<&str> {
        if self.cmd_len == 0 {
            return None;
        }
        for i in (1..4).rev() {
            self.history[i] = self.history[i - 1];
            self.history_lens[i] = self.history_lens[i - 1];
        }
        self.history[0] = [0u8; 64];
        self.history[0][..self.cmd_len].copy_from_slice(&self.cmd_buf[..self.cmd_len]);
        self.history_lens[0] = self.cmd_len;
        if self.history_count < 4 {
            self.history_count += 1;
        }
        for b in &mut self.cmd_buf[..self.cmd_len] {
            *b = 0;
        }
        self.cmd_len = 0;
        self.last_command()
    }

    /// Evaluates the most recently submitted terminal command and returns a typed `SessionAction`
    /// so `/services/sessiond` can execute built-ins (`clear`, `lock`, `files`, `sec`, `gpu`)
    /// or spawn real `/bin/*` binaries via `SessionAction::SpawnCommand(cmd)`!
    pub fn handle_terminal_command(&mut self) -> SessionAction<'_> {
        let cmd_len = if self.history_count > 0 {
            self.history_lens[0]
        } else {
            0
        };
        if cmd_len == 0 {
            return SessionAction::None;
        }
        let cmd_bytes = &self.history[0][..cmd_len];
        let trimmed = core::str::from_utf8(cmd_bytes).unwrap_or("").trim();
        if trimmed.is_empty() {
            return SessionAction::None;
        }
        match trimmed {
            "clear" => {
                self.clear_terminal_output();
                SessionAction::ClearTerminal
            }
            "lock" => {
                self.lock_vault();
                SessionAction::LockVault
            }
            "files" => {
                self.open_window(AppTab::Files);
                SessionAction::OpenWindow(AppTab::Files)
            }
            "sec" | "security" => {
                self.open_window(AppTab::Security);
                SessionAction::OpenWindow(AppTab::Security)
            }
            "gpu" => {
                self.open_window(AppTab::GpuDma);
                SessionAction::OpenWindow(AppTab::GpuDma)
            }
            _ => {
                let slice = core::str::from_utf8(&self.history[0][..self.history_lens[0]])
                    .unwrap_or("")
                    .trim();
                SessionAction::SpawnCommand(slice)
            }
        }
    }

    /// Returns the most recently submitted terminal command (available right after `UiAction::RunCommand`).
    pub fn last_command(&self) -> Option<&str> {
        self.history_entry(0)
    }

    /// Returns a historical terminal command (`0` = most recent, up to `3`).
    pub fn history_entry(&self, idx: usize) -> Option<&str> {
        if idx >= self.history_count || idx >= 4 {
            return None;
        }
        let len = self.history_lens[idx];
        core::str::from_utf8(&self.history[idx][..len]).ok()
    }

    /// Formatted cursor position (`"X:0640 Y:0360"`) stored without heap allocation.
    pub fn cursor_info_str(&self) -> &str {
        core::str::from_utf8(&self.cursor_label).unwrap_or("X:0000 Y:0000")
    }
}
