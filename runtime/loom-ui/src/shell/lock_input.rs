//! Lock screen keypad, biometric, and PIN entry handlers for `DinoShell`.

use crate::elements::primitives::contains;
use crate::shell::lock_screen::{MAX_PIN_ATTEMPTS, PIN_DIGITS};
use crate::shell::{DIRTY_ALL, DinoShell, ShellAction};

impl DinoShell {
    pub(crate) fn handle_lock_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        let digits: [u8; 12] = [
            b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', 0xFF, b'0', 0x08,
        ];
        for (i, &ch) in digits.iter().enumerate() {
            let kr = self.lock_keypad_cell_rect(i);
            if contains(kr, x, y) {
                if ch == 0xFF {
                    if self.fp_progress >= 100 {
                        self.locked = false;
                        self.vault_unlocked = true;
                        self.lock_error = false;
                        self.lock_failed_attempts = 0;
                        self.lock_input_len = 0;
                        self.dirty_layers = DIRTY_ALL;
                        self.full_damage = true;
                        return ShellAction::UnlockBiometric;
                    }
                    self.lock_error = true;
                    self.dirty_layers = DIRTY_ALL;
                    return ShellAction::Redraw;
                }
                if ch == 0x08 {
                    return self.handle_lock_backspace();
                }
                return self.handle_lock_digit(ch);
            }
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_lock_digit(&mut self, ch: u8) -> ShellAction<'_> {
        if !ch.is_ascii_digit() || self.lock_failed_attempts >= MAX_PIN_ATTEMPTS {
            return ShellAction::Redraw;
        }
        self.lock_error = false;
        if self.lock_input_len < PIN_DIGITS {
            self.lock_input[self.lock_input_len] = ch;
            self.lock_input_len += 1;
        }
        self.dirty_layers = DIRTY_ALL;
        if self.lock_input_len == PIN_DIGITS {
            return self.try_unlock_with_entered_pin();
        }
        ShellAction::Redraw
    }

    pub(crate) fn handle_lock_backspace(&mut self) -> ShellAction<'_> {
        if self.lock_input_len > 0 {
            self.lock_input_len -= 1;
            self.lock_input[self.lock_input_len] = 0;
        }
        self.lock_error = false;
        self.dirty_layers = DIRTY_ALL;
        ShellAction::Redraw
    }

    pub(crate) fn try_unlock_with_entered_pin(&mut self) -> ShellAction<'_> {
        let len = self.lock_input_len;
        let ok = self.verify_pin(&self.lock_input[..len]);
        if ok {
            self.lock_last_verified[..len].copy_from_slice(&self.lock_input[..len]);
            self.lock_last_verified_len = len;
            self.lock_input = [0; 16];
            self.lock_input_len = 0;
            self.locked = false;
            self.vault_unlocked = true;
            self.lock_error = false;
            self.lock_failed_attempts = 0;
            self.dirty_layers = DIRTY_ALL;
            self.full_damage = true;
            let pin = core::str::from_utf8(&self.lock_last_verified[..self.lock_last_verified_len])
                .unwrap_or("");
            ShellAction::UnlockWithPin(pin)
        } else {
            self.lock_input = [0; 16];
            self.lock_input_len = 0;
            self.lock_error = true;
            self.lock_failed_attempts = self.lock_failed_attempts.saturating_add(1);
            self.dirty_layers = DIRTY_ALL;
            ShellAction::Redraw
        }
    }
}
