//! `DesktopSession` state container, telemetry injection, and window Z-order management.

use crate::interactive::types::{
    AppTab, MAX_WINDOWS, SessionMode, WindowState, copy_str_to_buf, split_two_lines,
};

/// Zero-heap interactive multi-window desktop session state machine with live telemetry state.
pub struct DesktopSession {
    pub width: u32,
    pub height: u32,
    pub mode: SessionMode,
    pub active_tab: AppTab,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub left_down: bool,
    pub win_dx: i32,
    pub win_dy: i32,
    pub dragging: bool,
    pub(crate) windows: [WindowState; MAX_WINDOWS],
    pub(crate) focused_window: usize,
    pub(crate) dragging_window: Option<usize>,
    pub(crate) next_z: u8,
    pub(crate) drag_start_x: u32,
    pub(crate) drag_start_y: u32,
    pub(crate) drag_start_dx: i32,
    pub(crate) drag_start_dy: i32,
    pub(crate) pass_buf: [u8; 32],
    pub(crate) pass_len: usize,
    pub(crate) pass_mask: [u8; 32],
    pub cmd_buf: [u8; 64],
    pub cmd_len: usize,
    pub history: [[u8; 64]; 4],
    pub(crate) history_lens: [usize; 4],
    pub(crate) history_count: usize,
    pub(crate) term_output: [[u8; 48]; 2],
    pub(crate) term_output_lens: [usize; 2],
    pub(crate) files_lines: [[u8; 48]; 4],
    pub(crate) files_lens: [usize; 4],
    pub(crate) files_count: usize,
    pub(crate) sec_line1: [u8; 48],
    pub(crate) sec_len1: usize,
    pub(crate) sec_line2: [u8; 48],
    pub(crate) sec_len2: usize,
    pub(crate) gpu_line1: [u8; 48],
    pub(crate) gpu_len1: usize,
    pub(crate) gpu_line2: [u8; 48],
    pub(crate) gpu_len2: usize,
    pub(crate) cursor_label: [u8; 13],
}

impl DesktopSession {
    /// Creates a new interactive desktop session starting in `SessionMode::LoginGreeter`.
    pub fn new(width: u32, height: u32) -> Self {
        let w = width.max(320);
        let h = height.max(200);
        let cx = w / 2;
        let cy = h / 2;
        let windows = [
            WindowState {
                id: 0,
                tab: AppTab::Terminal,
                open: true,
                dx: 0,
                dy: 0,
                z_order: 1,
            },
            WindowState {
                id: 1,
                tab: AppTab::Files,
                open: false,
                dx: 24,
                dy: 18,
                z_order: 0,
            },
            WindowState {
                id: 2,
                tab: AppTab::Security,
                open: false,
                dx: 48,
                dy: 36,
                z_order: 0,
            },
            WindowState {
                id: 3,
                tab: AppTab::GpuDma,
                open: false,
                dx: 72,
                dy: 54,
                z_order: 0,
            },
        ];
        let mut s = Self {
            width: w,
            height: h,
            mode: SessionMode::LoginGreeter,
            active_tab: AppTab::Terminal,
            cursor_x: cx,
            cursor_y: cy,
            left_down: false,
            win_dx: 0,
            win_dy: 0,
            dragging: false,
            windows,
            focused_window: 0,
            dragging_window: None,
            next_z: 2,
            drag_start_x: 0,
            drag_start_y: 0,
            drag_start_dx: 0,
            drag_start_dy: 0,
            pass_buf: [0u8; 32],
            pass_len: 0,
            pass_mask: [b'*'; 32],
            cmd_buf: [0u8; 64],
            cmd_len: 0,
            history: [[0u8; 64]; 4],
            history_lens: [0usize; 4],
            history_count: 0,
            term_output: [[0u8; 48]; 2],
            term_output_lens: [0; 2],
            files_lines: [[0u8; 48]; 4],
            files_lens: [0; 4],
            files_count: 0,
            sec_line1: [0u8; 48],
            sec_len1: 0,
            sec_line2: [0u8; 48],
            sec_len2: 0,
            gpu_line1: [0u8; 48],
            gpu_len1: 0,
            gpu_line2: [0u8; 48],
            gpu_len2: 0,
            cursor_label: *b"X:0000 Y:0000",
        };
        s.refresh_cursor_label();
        s
    }

    /// Injects REAL live OS telemetry into the `Files`, `Security`, and `GpuDma` tabs
    /// (replacing any placeholder text with live kernel/userspace state from `sessiond`).
    pub fn update_live_state(
        &mut self,
        files_list: &[&str],
        security_status: &str,
        gpu_status: &str,
    ) {
        self.files_count = 0;
        for (i, entry) in files_list.iter().take(4).enumerate() {
            self.files_lens[i] = copy_str_to_buf(entry, &mut self.files_lines[i]);
            self.files_count += 1;
        }
        let (s1, s2) = split_two_lines(security_status);
        self.sec_len1 = copy_str_to_buf(s1, &mut self.sec_line1);
        self.sec_len2 = copy_str_to_buf(s2, &mut self.sec_line2);

        let (g1, g2) = split_two_lines(gpu_status);
        self.gpu_len1 = copy_str_to_buf(g1, &mut self.gpu_line1);
        self.gpu_len2 = copy_str_to_buf(g2, &mut self.gpu_line2);
    }

    /// Appends a live stdout/status line into the Terminal window display buffer.
    pub fn push_terminal_output(&mut self, line: &str) {
        self.term_output[1] = self.term_output[0];
        self.term_output_lens[1] = self.term_output_lens[0];
        self.term_output_lens[0] = copy_str_to_buf(line, &mut self.term_output[0]);
    }

    /// Clears the terminal output display buffer.
    pub fn clear_terminal_output(&mut self) {
        self.term_output = [[0u8; 48]; 2];
        self.term_output_lens = [0; 2];
    }

    /// Returns the injected live file list entries (`0..files_count`).
    pub fn live_file_entry(&self, idx: usize) -> Option<&str> {
        if idx >= self.files_count || idx >= 4 {
            return None;
        }
        core::str::from_utf8(&self.files_lines[idx][..self.files_lens[idx]]).ok()
    }

    /// Returns the injected live security status line (`0` or `1`).
    pub fn live_security_line(&self, idx: usize) -> &str {
        match idx {
            0 if self.sec_len1 > 0 => {
                core::str::from_utf8(&self.sec_line1[..self.sec_len1]).unwrap_or("")
            }
            1 if self.sec_len2 > 0 => {
                core::str::from_utf8(&self.sec_line2[..self.sec_len2]).unwrap_or("")
            }
            _ => "",
        }
    }

    /// Returns the injected live GPU DMA status line (`0` or `1`).
    pub fn live_gpu_line(&self, idx: usize) -> &str {
        match idx {
            0 if self.gpu_len1 > 0 => {
                core::str::from_utf8(&self.gpu_line1[..self.gpu_len1]).unwrap_or("")
            }
            1 if self.gpu_len2 > 0 => {
                core::str::from_utf8(&self.gpu_line2[..self.gpu_len2]).unwrap_or("")
            }
            _ => "",
        }
    }

    /// Opens (or brings to front) a concurrent window for `tab` (up to `MAX_WINDOWS = 4`).
    pub fn open_window(&mut self, tab: AppTab) -> usize {
        let idx = tab.index();
        self.windows[idx].open = true;
        self.focus_window(idx);
        idx
    }

    /// Closes window `idx` if at least one other window remains open (or switches focus to an open window).
    pub fn close_window(&mut self, idx: usize) {
        if idx >= MAX_WINDOWS {
            return;
        }
        self.windows[idx].open = false;
        self.windows[idx].z_order = 0;
        if self.dragging_window == Some(idx) {
            self.dragging = false;
            self.dragging_window = None;
        }
        if self.focused_window == idx {
            let mut best: Option<(usize, u8)> = None;
            for (i, w) in self.windows.iter().enumerate() {
                if w.open && best.is_none_or(|(_, bz)| w.z_order > bz) {
                    best = Some((i, w.z_order));
                }
            }
            if let Some((next_idx, _)) = best {
                self.focus_window(next_idx);
            } else {
                self.open_window(AppTab::Terminal);
            }
        }
    }

    /// Focuses window `idx`, raises its z-order to top, and synchronizes `active_tab`/`win_dx`/`win_dy`.
    pub fn focus_window(&mut self, idx: usize) {
        if idx >= MAX_WINDOWS {
            return;
        }
        self.windows[idx].open = true;
        if self.next_z == u8::MAX {
            for (i, w) in self.windows.iter_mut().enumerate() {
                if w.open {
                    w.z_order = (i as u8) + 1;
                }
            }
            self.next_z = (MAX_WINDOWS as u8) + 2;
        }
        self.windows[idx].z_order = self.next_z;
        self.next_z = self.next_z.saturating_add(1);
        self.focused_window = idx;
        self.active_tab = self.windows[idx].tab;
        self.win_dx = self.windows[idx].dx;
        self.win_dy = self.windows[idx].dy;
    }

    #[inline]
    pub fn open_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.open).count()
    }

    #[inline]
    pub const fn focused_window_index(&self) -> usize {
        self.focused_window
    }

    #[inline]
    pub const fn windows(&self) -> &[WindowState; MAX_WINDOWS] {
        &self.windows
    }

    /// Transitions from `LoginGreeter` into `Workspace` after passphrase verification,
    /// zeroing the transient passphrase buffer.
    pub fn mark_unlocked(&mut self) {
        self.clear_passphrase();
        self.mode = SessionMode::Workspace;
        self.dragging = false;
        self.dragging_window = None;
    }

    /// Locks the desktop back to `LoginGreeter` and clears any transient passphrase bytes.
    pub fn lock_vault(&mut self) {
        self.clear_passphrase();
        self.mode = SessionMode::LoginGreeter;
        self.dragging = false;
        self.dragging_window = None;
    }

    /// Clears the in-memory passphrase buffer.
    pub fn clear_passphrase(&mut self) {
        for b in &mut self.pass_buf {
            *b = 0;
        }
        self.pass_len = 0;
    }
}
