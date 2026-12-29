//! On-screen keyboard (OSK) press handling and sliding-ribbon Swype prediction for `DinoShell`.

use crate::elements::element::contains;
use crate::shell::{DinoShell, ShellAction, ShellApp, ShellMode, layer_dirty_bit};
use runtime_abi::syscall::{WIN_EV_KEY_CHAR, WIN_MOD_SWYPE, WindowEventMsg};

impl DinoShell {
    pub(crate) fn handle_osk_press(&mut self, x: u32, y: u32) -> ShellAction<'_> {
        let kr = self.osk_rect();
        let sug_y = kr.y + 8;
        if y >= sug_y && y <= sug_y + 26 {
            let suggestions = self.current_suggestion_labels();
            for (i, &w) in suggestions.iter().enumerate() {
                let sr = self.osk_suggestion_rect(i);
                if contains(sr, x, y) {
                    if self.last_swype_inserted_len > 0 {
                        for _ in 0..self.last_swype_inserted_len {
                            let _ = self.handle_backspace();
                        }
                        self.last_swype_inserted_len = 0;
                    }
                    self.insert_word_plain(w, true);
                    self.swipe_active = false;
                    self.mark_typing_targets_dirty();
                    return ShellAction::Redraw;
                }
            }
        }
        if let Some(key_ch) = self.hit_osk_key(x, y) {
            self.osk_hover_key = Some(key_ch);
            self.last_swype_inserted_len = 0;
            match key_ch {
                0x08 => {
                    self.swipe_active = false;
                    return self.handle_backspace();
                }
                0x1B => {
                    self.swipe_active = false;
                    self.set_osk_visible(false, false);
                    return ShellAction::Redraw;
                }
                b'\n' => {
                    self.swipe_active = false;
                    return self.handle_enter();
                }
                0x0F => {
                    self.osk_shift = !self.osk_shift;
                    self.swipe_active = false;
                    return ShellAction::Redraw;
                }
                b' ' => {
                    self.swipe_active = false;
                    return self.insert_char(b' ');
                }
                c => {
                    self.record_swipe_point(x, y);
                    let out = if self.osk_shift {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    };
                    return self.insert_char(out);
                }
            }
        }
        ShellAction::Redraw
    }

    /// Distance-filtered sliding-ribbon trail recorder.
    pub(crate) fn record_swipe_point(&mut self, x: u32, y: u32) {
        let kr = self.osk_rect();
        let cx = x.clamp(kr.x + 6, kr.x + kr.w.saturating_sub(6));
        let cy = y.clamp(kr.y + 38, kr.y + kr.h.saturating_sub(6));
        let should_push = if self.swipe_pt_len == 0 {
            true
        } else {
            let (lx, ly) = self.swipe_pts[self.swipe_pt_len - 1];
            lx.abs_diff(cx) + ly.abs_diff(cy) >= 8
        };
        if should_push {
            if self.swipe_pt_len == self.swipe_pts.len() {
                for i in 0..self.swipe_pts.len() - 1 {
                    self.swipe_pts[i] = self.swipe_pts[i + 1];
                }
                self.swipe_pts[self.swipe_pts.len() - 1] = (cx, cy);
            } else {
                self.swipe_pts[self.swipe_pt_len] = (cx, cy);
                self.swipe_pt_len += 1;
            }
        }
        if let Some(ch) = self.nearest_osk_alpha_key(cx, cy) {
            self.osk_hover_key = Some(ch);
            if (self.swipe_key_len == 0 || self.swipe_keys[self.swipe_key_len - 1] != ch)
                && self.swipe_key_len < self.swipe_keys.len()
            {
                self.swipe_keys[self.swipe_key_len] = ch;
                self.swipe_key_len += 1;
            }
        }
    }

    pub(crate) fn resolve_swipe_top3(&self) -> [Option<&'static str>; 3] {
        crate::swype::decode_top3(&self.swipe_keys[..self.swipe_key_len])
    }

    pub(crate) fn current_suggestion_labels(&self) -> [&'static str; 3] {
        let cands = if self.swipe_active && self.swipe_key_len >= 2 {
            self.resolve_swipe_top3()
        } else {
            self.last_swype_cands
        };
        [
            cands[0].unwrap_or("dinoforge"),
            cands[1].unwrap_or("netstat"),
            cands[2].unwrap_or("hello"),
        ]
    }

    pub(crate) fn mark_typing_targets_dirty(&mut self) {
        self.mark_focused_dirty();
        if self.mode == ShellMode::Desktop {
            for i in 0..self.win_count {
                if self.windows[i].open
                    && !self.windows[i].minimized
                    && matches!(
                        self.windows[i].app,
                        ShellApp::Terminal | ShellApp::Messages | ShellApp::Setup | ShellApp::Settings
                    )
                {
                    self.dirty_layers |= layer_dirty_bit(self.windows[i].layer_id);
                }
            }
        }
    }

    pub(crate) fn insert_swyped_word(&mut self, word: &str) {
        let _ = self.handle_backspace();
        let add_space = !matches!(
            self.active_typing_app(),
            Some(ShellApp::Setup) if self.setup_step == 1
        );
        self.insert_word_plain(word, add_space);
    }

    fn insert_word_plain(&mut self, word: &str, trailing_space: bool) {
        if self.mode == ShellMode::Desktop
            && let Some(ext_wid) = self.focused_external_window_id()
        {
            let mut count = self.external_windows.push_swype_word(ext_wid, word, 0);
            if trailing_space
                && self.external_windows.push_shell_input(
                    ext_wid,
                    WindowEventMsg {
                        kind: WIN_EV_KEY_CHAR,
                        window_id: ext_wid,
                        a: b' ' as u32,
                        b: 0,
                        mods: WIN_MOD_SWYPE,
                        _pad: 0,
                        timestamp_ns: 0,
                    },
                )
            {
                count += 1;
            }
            self.last_swype_inserted_len = count;
            return;
        }
        let mut count = 0usize;
        for b in word.bytes() {
            let _ = self.insert_char(b);
            count += 1;
        }
        if trailing_space {
            let _ = self.insert_char(b' ');
            count += 1;
        }
        self.last_swype_inserted_len = count;
    }
}
