//! Interactive Multi-Window Mouse & Keyboard Desktop Engine for `loom-ui` (`#![no_std]`, zero heap).
//!
//! Provides `DesktopSession` driving:
//! - `LoginGreeter` passphrase/unlock flow
//! - Up to `MAX_WINDOWS = 4` concurrent draggable, focusable, z-ordered glass windows
//! - Live data injection across ALL tabs (`Terminal`, `Files`, `Security`, `GpuDma`) via
//!   `update_live_state(files_list, security_status, gpu_status)` (zero hardcoded fake strings!)
//! - Clean `handle_terminal_command() -> SessionAction<'_>` (`SessionAction::SpawnCommand(&str)`)
//!   enabling `/services/sessiond` to spawn real `/bin/*` processes from the interactive terminal
//! - Hardware pointer cursor rendering directly onto `HardwareSurface`.

use crate::UiFrame;
use crate::layout::{FlexDir, Rect, Sizing, solve_flex};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};
use runtime_loom_gfx::HardwareSurface;

/// Maximum number of concurrent draggable/focusable windows supported by `DesktopSession`.
pub const MAX_WINDOWS: usize = 4;

/// Top-level session state of the graphical desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    LoginGreeter,
    Workspace,
}

/// Active application tab selectable via the floating `loom-ui` Dock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTab {
    Terminal,
    Files,
    Security,
    GpuDma,
}

impl AppTab {
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            Self::Terminal => 0,
            Self::Files => 1,
            Self::Security => 2,
            Self::GpuDma => 3,
        }
    }

    #[inline]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Files,
            2 => Self::Security,
            3 => Self::GpuDma,
            _ => Self::Terminal,
        }
    }
}

/// Per-window geometry and focus/z-order state for multi-window desktop management.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowState {
    pub id: u8,
    pub tab: AppTab,
    pub open: bool,
    pub dx: i32,
    pub dy: i32,
    pub z_order: u8,
}

/// Input events fed into `DesktopSession::handle_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiInputEvent {
    KeyChar(u8),
    KeyEnter,
    KeyBackspace,
    MouseMove { x: u32, y: u32 },
    MouseButton { left: bool, pressed: bool },
    TouchDown { x: u32, y: u32 },
    TouchMove { x: u32, y: u32 },
    TouchUp { x: u32, y: u32 },
}

/// Low-level UI action returned by `DesktopSession::handle_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAction {
    None,
    UnlockAttempt,
    RunCommand,
    LockVault,
    Redraw,
}

/// High-level session command action returned by `DesktopSession::handle_terminal_command`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAction<'a> {
    None,
    /// Requests `/services/sessiond` to spawn a real `/bin/*` command with optional args.
    SpawnCommand(&'a str),
    /// Clears the terminal output scrollback buffer.
    ClearTerminal,
    /// Opens and focuses one of the concurrent desktop windows.
    OpenWindow(AppTab),
    /// Locks the user FBE vault and returns to `LoginGreeter`.
    LockVault,
}

fn copy_str_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst.fill(0);
    dst[..n].copy_from_slice(&bytes[..n]);
    n
}

fn split_two_lines(src: &str) -> (&str, &str) {
    let trimmed = src.trim();
    if let Some(pos) = trimmed.find('\n') {
        (trimmed[..pos].trim(), trimmed[pos + 1..].trim())
    } else if trimmed.len() > 28 {
        if let Some(sp) = trimmed[..28].rfind(' ') {
            (trimmed[..sp].trim(), trimmed[sp + 1..].trim())
        } else {
            (&trimmed[..28], &trimmed[28..])
        }
    } else {
        (trimmed, "")
    }
}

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
    windows: [WindowState; MAX_WINDOWS],
    focused_window: usize,
    dragging_window: Option<usize>,
    next_z: u8,
    drag_start_x: u32,
    drag_start_y: u32,
    drag_start_dx: i32,
    drag_start_dy: i32,
    pass_buf: [u8; 32],
    pass_len: usize,
    pass_mask: [u8; 32],
    pub cmd_buf: [u8; 64],
    pub cmd_len: usize,
    pub history: [[u8; 64]; 4],
    history_lens: [usize; 4],
    history_count: usize,
    term_output: [[u8; 48]; 2],
    term_output_lens: [usize; 2],
    files_lines: [[u8; 48]; 4],
    files_lens: [usize; 4],
    files_count: usize,
    sec_line1: [u8; 48],
    sec_len1: usize,
    sec_line2: [u8; 48],
    sec_len2: usize,
    gpu_line1: [u8; 48],
    gpu_len1: usize,
    gpu_line2: [u8; 48],
    gpu_len2: usize,
    cursor_label: [u8; 13],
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
            // Focus the highest-z remaining open window, or reopen Terminal if none open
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
            // Compact z-orders cleanly without wrapping to 0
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
        // Shift history entries down: [2]->[3], [1]->[2], [0]->[1]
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

    /// Axis-aligned rectangle hit test (`x in [r.x, r.x+r.w)`, `y in [r.y, r.y+r.h)`).
    #[inline]
    pub const fn hit_test(r: Rect, x: u32, y: u32) -> bool {
        x >= r.x
            && y >= r.y
            && x < r.x.saturating_add(r.w)
            && y < r.y.saturating_add(r.h)
    }

    /// Centered Login Greeter card rectangle.
    pub fn greeter_card_rect(&self) -> Rect {
        let card_w = (self.width / 2).clamp(240, 420);
        let card_h = (self.height / 2).clamp(130, 220);
        Rect {
            x: self.width.saturating_sub(card_w) / 2,
            y: self.height.saturating_sub(card_h) / 2,
            w: card_w,
            h: card_h,
        }
    }

    /// Clickable "UNLOCK" button rectangle inside the Login Greeter card.
    pub fn greeter_unlock_rect(&self) -> Rect {
        let card = self.greeter_card_rect();
        let btn_w = 104u32.min(card.w.saturating_sub(32));
        let btn_h = 26u32;
        Rect {
            x: card.x + card.w.saturating_sub(btn_w) / 2,
            y: card.y + card.h.saturating_sub(btn_h + 14),
            w: btn_w,
            h: btn_h,
        }
    }

    /// Top-level Workspace Flexbox layout: `[topbar, body, dock_row]`.
    fn workspace_rows(&self) -> [Rect; 3] {
        solve_flex(
            Rect { x: 0, y: 0, w: self.width, h: self.height },
            FlexDir::Column,
            8,
            10,
            [Sizing::Fixed(24), Sizing::Grow(1), Sizing::Fixed(32)],
        )
    }

    /// Clickable "LOCK" button in the Workspace top status bar.
    pub fn topbar_lock_rect(&self) -> Rect {
        let [topbar, _, _] = self.workspace_rows();
        let w = 52u32.min(topbar.w / 4);
        Rect {
            x: topbar.x + topbar.w.saturating_sub(w + 4),
            y: topbar.y + 3,
            w,
            h: topbar.h.saturating_sub(6),
        }
    }

    fn base_window_rect(&self) -> Rect {
        let [_, body, _] = self.workspace_rows();
        let [base_win, _] = solve_flex(
            body,
            FlexDir::Row,
            4,
            12,
            [Sizing::Percent(62), Sizing::Grow(1)],
        );
        base_win
    }

    /// Computes the clamped screen rectangle of window `idx` (when open).
    pub fn window_rect(&self, idx: usize) -> Option<Rect> {
        let win = self.windows.get(idx)?;
        if !win.open {
            return None;
        }
        let base_win = self.base_window_rect();
        let max_x = self.width.saturating_sub(base_win.w) as i32;
        let max_y = self.height.saturating_sub(base_win.h) as i32;
        let nx = (base_win.x as i32 + win.dx).clamp(0, max_x) as u32;
        let ny = (base_win.y as i32 + win.dy).clamp(0, max_y) as u32;
        Some(Rect {
            x: nx,
            y: ny,
            w: base_win.w,
            h: base_win.h,
        })
    }

    /// Computes the draggable titlebar rectangle of window `idx` (when open).
    pub fn window_titlebar_rect(&self, idx: usize) -> Option<Rect> {
        let win = self.window_rect(idx)?;
        Some(Rect {
            x: win.x.saturating_add(2),
            y: win.y.saturating_add(2),
            w: win.w.saturating_sub(4),
            h: 20u32.min(win.h),
        })
    }

    /// Focused Workspace main window rectangle after applying its drag offset `(win_dx, win_dy)`.
    pub fn main_window_rect(&self) -> Rect {
        self.window_rect(self.focused_window).unwrap_or_else(|| {
            let base_win = self.base_window_rect();
            let max_x = self.width.saturating_sub(base_win.w) as i32;
            let max_y = self.height.saturating_sub(base_win.h) as i32;
            let nx = (base_win.x as i32 + self.win_dx).clamp(0, max_x) as u32;
            let ny = (base_win.y as i32 + self.win_dy).clamp(0, max_y) as u32;
            Rect {
                x: nx,
                y: ny,
                w: base_win.w,
                h: base_win.h,
            }
        })
    }

    /// Draggable titlebar rectangle at the top of the focused Workspace main window.
    pub fn main_titlebar_rect(&self) -> Rect {
        let win = self.main_window_rect();
        Rect {
            x: win.x.saturating_add(2),
            y: win.y.saturating_add(2),
            w: win.w.saturating_sub(4),
            h: 20u32.min(win.h),
        }
    }

    /// Floating Dock container rectangle.
    fn dock_container_rect(&self) -> Rect {
        let [_, _, dock_row] = self.workspace_rows();
        let min_w = 240u32.min(dock_row.w);
        let dock_w = ((dock_row.w * 68) / 100).clamp(min_w, dock_row.w);
        Rect {
            x: dock_row.x + dock_row.w.saturating_sub(dock_w) / 2,
            y: dock_row.y,
            w: dock_w,
            h: dock_row.h,
        }
    }

    /// Four clickable Dock button rectangles solved directly by `solve_flex`,
    /// ordered `[Terminal, Files, Security, GpuDma]`.
    pub fn dock_button_rects(&self) -> [Rect; 4] {
        solve_flex(
            self.dock_container_rect(),
            FlexDir::Row,
            4,
            6,
            [Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1), Sizing::Grow(1)],
        )
    }

    /// Returns indices of open windows sorted by ascending `z_order` (bottom to top).
    fn open_windows_z_sorted(&self) -> ([usize; MAX_WINDOWS], usize) {
        let mut order = [0usize; MAX_WINDOWS];
        let mut n = 0usize;
        for (i, w) in self.windows.iter().enumerate() {
            if w.open {
                order[n] = i;
                n += 1;
            }
        }
        // Simple insertion sort (n <= 4)
        for i in 1..n {
            let mut j = i;
            while j > 0 && self.windows[order[j - 1]].z_order > self.windows[order[j]].z_order {
                order.swap(j - 1, j);
                j -= 1;
            }
        }
        (order, n)
    }

    /// Processes an input event, updates desktop & multi-window state, and returns `UiAction`.
    pub fn handle_event(&mut self, ev: UiInputEvent) -> UiAction {
        match ev {
            UiInputEvent::MouseMove { x, y } => {
                let nx = x.min(self.width.saturating_sub(1));
                let ny = y.min(self.height.saturating_sub(1));
                self.cursor_x = nx;
                self.cursor_y = ny;
                self.refresh_cursor_label();

                if self.mode == SessionMode::Workspace && self.dragging {
                    let dx = nx as i32 - self.drag_start_x as i32;
                    let dy = ny as i32 - self.drag_start_y as i32;
                    let lim_x = self.width as i32;
                    let lim_y = self.height as i32;
                    let new_dx = (self.drag_start_dx + dx).clamp(-lim_x, lim_x);
                    let new_dy = (self.drag_start_dy + dy).clamp(-lim_y, lim_y);
                    let win_idx = self.dragging_window.unwrap_or(self.focused_window);
                    if win_idx < MAX_WINDOWS {
                        self.windows[win_idx].dx = new_dx;
                        self.windows[win_idx].dy = new_dy;
                    }
                    self.win_dx = new_dx;
                    self.win_dy = new_dy;
                }
                UiAction::Redraw
            }
            UiInputEvent::MouseButton { left, pressed } => {
                if !left {
                    return UiAction::None;
                }
                self.left_down = pressed;
                if !pressed {
                    if self.dragging {
                        self.dragging = false;
                        self.dragging_window = None;
                        return UiAction::Redraw;
                    }
                    return UiAction::None;
                }

                match self.mode {
                    SessionMode::LoginGreeter => {
                        if Self::hit_test(self.greeter_unlock_rect(), self.cursor_x, self.cursor_y)
                        {
                            UiAction::UnlockAttempt
                        } else {
                            UiAction::None
                        }
                    }
                    SessionMode::Workspace => {
                        if Self::hit_test(self.topbar_lock_rect(), self.cursor_x, self.cursor_y) {
                            return UiAction::LockVault;
                        }
                        let dock_rects = self.dock_button_rects();
                        let tabs = [
                            AppTab::Terminal,
                            AppTab::Files,
                            AppTab::Security,
                            AppTab::GpuDma,
                        ];
                        for (rect, tab) in dock_rects.iter().zip(tabs.iter()) {
                            if Self::hit_test(*rect, self.cursor_x, self.cursor_y) {
                                self.open_window(*tab);
                                return UiAction::Redraw;
                            }
                        }

                        // Hit-test open windows from top z-order down to bottom!
                        let (sorted, count) = self.open_windows_z_sorted();
                        for pos in (0..count).rev() {
                            let idx = sorted[pos];
                            if let Some(wrect) = self.window_rect(idx)
                                && Self::hit_test(wrect, self.cursor_x, self.cursor_y)
                            {
                                self.focus_window(idx);
                                if let Some(tb) = self.window_titlebar_rect(idx)
                                    && Self::hit_test(tb, self.cursor_x, self.cursor_y)
                                {
                                    self.dragging = true;
                                    self.dragging_window = Some(idx);
                                    self.drag_start_x = self.cursor_x;
                                    self.drag_start_y = self.cursor_y;
                                    self.drag_start_dx = self.windows[idx].dx;
                                    self.drag_start_dy = self.windows[idx].dy;
                                }
                                return UiAction::Redraw;
                            }
                        }
                        UiAction::None
                    }
                }
            }
            UiInputEvent::KeyChar(ch) => {
                if !(0x20..=0x7E).contains(&ch) {
                    return UiAction::None;
                }
                match self.mode {
                    SessionMode::LoginGreeter => {
                        if self.pass_len < self.pass_buf.len() {
                            self.pass_buf[self.pass_len] = ch;
                            self.pass_len += 1;
                            UiAction::Redraw
                        } else {
                            UiAction::None
                        }
                    }
                    SessionMode::Workspace => {
                        if self.active_tab == AppTab::Terminal && self.cmd_len < self.cmd_buf.len()
                        {
                            self.cmd_buf[self.cmd_len] = ch;
                            self.cmd_len += 1;
                            UiAction::Redraw
                        } else {
                            UiAction::None
                        }
                    }
                }
            }
            UiInputEvent::KeyBackspace => match self.mode {
                SessionMode::LoginGreeter => {
                    if self.pass_len > 0 {
                        self.pass_len -= 1;
                        self.pass_buf[self.pass_len] = 0;
                        UiAction::Redraw
                    } else {
                        UiAction::None
                    }
                }
                SessionMode::Workspace => {
                    if self.active_tab == AppTab::Terminal && self.cmd_len > 0 {
                        self.cmd_len -= 1;
                        self.cmd_buf[self.cmd_len] = 0;
                        UiAction::Redraw
                    } else {
                        UiAction::None
                    }
                }
            },
            UiInputEvent::KeyEnter => match self.mode {
                SessionMode::LoginGreeter => UiAction::UnlockAttempt,
                SessionMode::Workspace => {
                    if self.active_tab == AppTab::Terminal && self.submit_command().is_some() {
                        UiAction::RunCommand
                    } else {
                        UiAction::None
                    }
                }
            },
            UiInputEvent::TouchDown { x, y } => {
                let _ = self.handle_event(UiInputEvent::MouseMove { x, y });
                self.handle_event(UiInputEvent::MouseButton {
                    left: true,
                    pressed: true,
                })
            }
            UiInputEvent::TouchMove { x, y } => self.handle_event(UiInputEvent::MouseMove { x, y }),
            UiInputEvent::TouchUp { x, y } => {
                let _ = self.handle_event(UiInputEvent::MouseMove { x, y });
                self.handle_event(UiInputEvent::MouseButton {
                    left: true,
                    pressed: false,
                })
            }
        }
    }

    /// Composes a zero-heap `UiFrame` for either the interactive `LoginGreeter`
    /// or the full interactive multi-window `Workspace` desktop.
    pub fn compose_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        match self.mode {
            SessionMode::LoginGreeter => self.compose_greeter_frame(user, sec_chip),
            SessionMode::Workspace => self.compose_workspace_frame(user, sec_chip),
        }
    }

    fn compose_greeter_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        let mut f = UiFrame::new();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x070B19FF,
            color1: 0x162E42FF,
        });

        let card = self.greeter_card_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: card.x,
            y: card.y,
            w: card.w,
            h: card.h,
            radius: 16,
            color0: 0x101A2CE0,
            color1: 0x64DFDFFF,
        });

        // Passphrase input field
        let field = Rect {
            x: card.x + 16,
            y: card.y + 56,
            w: card.w.saturating_sub(32),
            h: 24,
        };
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: field.x,
            y: field.y,
            w: field.w,
            h: field.h,
            radius: 6,
            color0: 0x09111EF0,
            color1: 0,
        });

        // Clickable UNLOCK button
        let btn = self.greeter_unlock_rect();
        let hovered = Self::hit_test(btn, self.cursor_x, self.cursor_y);
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: btn.x,
            y: btn.y,
            w: btn.w,
            h: btn.h,
            radius: 8,
            color0: if hovered { 0x38B6FFFF } else { 0x227C9DFF },
            color1: 0,
        });

        f.push_text(card.x + 16, card.y + 14, 0xE0FBFBFF, "DINOFORGE OS SESSIOND");
        f.push_text(card.x + 16, card.y + 32, 0x7BF1A8FF, user);
        let masked = if self.pass_len == 0 {
            "ENTER PASSPHRASE"
        } else {
            core::str::from_utf8(&self.pass_mask[..self.pass_len]).unwrap_or("****")
        };
        f.push_text(field.x + 8, field.y + 8, 0x90E0EFFF, masked);
        f.push_text(btn.x + 24, btn.y + 9, 0xFFFFFFFF, "UNLOCK");
        f.push_text(card.x + 16, card.y + card.h.saturating_sub(14), 0xA0C4FFFF, sec_chip);
        f
    }

    fn tab_content<'a>(&'a self, tab: AppTab, sec_chip: &'a str) -> (u32, &'a str, &'a str, &'a str) {
        match tab {
            AppTab::Terminal => {
                let line1 = if self.term_output_lens[0] > 0 {
                    core::str::from_utf8(&self.term_output[0][..self.term_output_lens[0]])
                        .unwrap_or("")
                } else {
                    self.last_command().unwrap_or("PATH=/BIN READY")
                };
                let line2 = if self.cmd_len > 0 {
                    self.current_command()
                } else if self.term_output_lens[0] > 0 {
                    self.last_command().unwrap_or("TYPE CMD + ENTER")
                } else {
                    "TYPE CMD + ENTER"
                };
                (0x5BC0BEFF, "TERMINAL /BIN", line1, line2)
            }
            AppTab::Files => {
                let line1 = self.live_file_entry(0).unwrap_or("NO FILES LOADED");
                let line2 = self.live_file_entry(1).unwrap_or("");
                (0xFFD166FF, "FILES", line1, line2)
            }
            AppTab::Security => {
                let s1 = self.live_security_line(0);
                let s2 = self.live_security_line(1);
                let line1 = if !s1.is_empty() { s1 } else { sec_chip };
                let line2 = if !s2.is_empty() { s2 } else { "AWAITING SEC STATUS" };
                (0x7BF1A8FF, "SECURITY", line1, line2)
            }
            AppTab::GpuDma => {
                let g1 = self.live_gpu_line(0);
                let g2 = self.live_gpu_line(1);
                let line1 = if !g1.is_empty() { g1 } else { "AWAITING GPU STATUS" };
                (0xA0C4FFFF, "GPU DMA", line1, g2)
            }
        }
    }

    fn compose_workspace_frame<'a>(&'a self, user: &'a str, sec_chip: &'a str) -> UiFrame<'a> {
        let mut f = UiFrame::new();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: self.width,
            h: self.height,
            radius: 0,
            color0: 0x0B132BFF,
            color1: 0x1C3F52FF,
        });

        let [topbar, body, _] = self.workspace_rows();

        // Top status bar + LOCK button
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: topbar.x,
            y: topbar.y,
            w: topbar.w,
            h: topbar.h,
            radius: 8,
            color0: 0x090D16D8,
            color1: 0,
        });
        let lock_btn = self.topbar_lock_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: lock_btn.x,
            y: lock_btn.y,
            w: lock_btn.w,
            h: lock_btn.h,
            radius: 5,
            color0: 0x9E2A2BE0,
            color1: 0,
        });
        f.push_text(topbar.x + 8, topbar.y + 8, 0xE0FBFBFF, "LOOM-UI");
        f.push_text(topbar.x + topbar.w / 4, topbar.y + 8, 0x7BF1A8FF, user);
        f.push_text(
            topbar.x + (topbar.w * 55) / 100,
            topbar.y + 8,
            0x90E0EFFF,
            self.cursor_info_str(),
        );
        f.push_text(lock_btn.x + 8, lock_btn.y + 5, 0xFFFFFFFF, "LOCK");

        // Right telemetry cards (reflect real live state when injected)
        let [_, right_col] = solve_flex(
            body,
            FlexDir::Row,
            4,
            12,
            [Sizing::Percent(62), Sizing::Grow(1)],
        );
        let [sec_card, gpu_card] = solve_flex(
            right_col,
            FlexDir::Column,
            0,
            10,
            [Sizing::Grow(1), Sizing::Grow(1)],
        );
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: sec_card.x,
            y: sec_card.y,
            w: sec_card.w,
            h: sec_card.h,
            radius: 12,
            color0: 0x142230D4,
            color1: if self.active_tab == AppTab::Security { 0xFFFFFFFF } else { 0x7BF1A8FF },
        });
        f.push_text(sec_card.x + 10, sec_card.y + 10, 0x7BF1A8FF, "SECURITY");
        let sec_card_val = {
            let s1 = self.live_security_line(0);
            if !s1.is_empty() { s1 } else { sec_chip }
        };
        f.push_text(sec_card.x + 10, sec_card.y + 24, 0xE0FBFBFF, sec_card_val);

        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: gpu_card.x,
            y: gpu_card.y,
            w: gpu_card.w,
            h: gpu_card.h,
            radius: 12,
            color0: 0x181E34D4,
            color1: if self.active_tab == AppTab::GpuDma { 0xFFFFFFFF } else { 0xA0C4FFFF },
        });
        f.push_text(gpu_card.x + 10, gpu_card.y + 10, 0xA0C4FFFF, "GPU DMA");
        let gpu_card_val = {
            let g1 = self.live_gpu_line(0);
            if !g1.is_empty() { g1 } else { "NO GPU TELEMETRY" }
        };
        f.push_text(gpu_card.x + 10, gpu_card.y + 24, 0xE0FBFBFF, gpu_card_val);

        // Render ALL open windows in ascending z-order (focused window on top!)
        let (sorted, win_count) = self.open_windows_z_sorted();
        for &idx in sorted.iter().take(win_count) {
            let Some(wrect) = self.window_rect(idx) else {
                continue;
            };
            let Some(tb) = self.window_titlebar_rect(idx) else {
                continue;
            };
            let is_focused = idx == self.focused_window;
            let is_dragged = self.dragging && self.dragging_window == Some(idx);
            let tab = self.windows[idx].tab;
            let (win_border, win_title, body_line1, body_line2) = self.tab_content(tab, sec_chip);

            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_GLASS_PANEL,
                x: wrect.x,
                y: wrect.y,
                w: wrect.w,
                h: wrect.h,
                radius: 12,
                color0: if is_focused { 0x111A29EC } else { 0x0C1320C8 },
                color1: if is_focused { win_border } else { 0x3A506BFF },
            });
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_RECT,
                x: tb.x,
                y: tb.y,
                w: tb.w,
                h: tb.h,
                radius: 0,
                color0: if is_dragged {
                    0x2B4C7EE8
                } else if is_focused {
                    0x1D2D44E8
                } else {
                    0x141F30D0
                },
                color1: 0,
            });
            f.push_text(wrect.x + 10, wrect.y + 8, 0xFFFFFFFF, win_title);
            if !body_line1.is_empty() {
                f.push_text(wrect.x + 10, wrect.y + 30, 0x90E0EFFF, body_line1);
            }
            if !body_line2.is_empty() {
                f.push_text(wrect.x + 10, wrect.y + 46, 0x7BF1A8FF, body_line2);
            }
            if tab == AppTab::Files {
                if let Some(f3) = self.live_file_entry(2) {
                    f.push_text(wrect.x + 10, wrect.y + 62, 0xE0FBFBFF, f3);
                }
                if let Some(f4) = self.live_file_entry(3) {
                    f.push_text(wrect.x + 10, wrect.y + 78, 0xE0FBFBFF, f4);
                }
            }
        }

        // Floating Dock with 4 clickable solve_flex buttons
        let dock = self.dock_container_rect();
        f.push_cmd(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: dock.x,
            y: dock.y,
            w: dock.w,
            h: dock.h,
            radius: 14,
            color0: 0x0E1624DC,
            color1: 0x90E0EFFF,
        });

        let dock_btns = self.dock_button_rects();
        let tab_specs = [
            (AppTab::Terminal, "TERM"),
            (AppTab::Files, "FILES"),
            (AppTab::Security, "SEC"),
            (AppTab::GpuDma, "GPU"),
        ];
        for (btn, (tab, label)) in dock_btns.iter().zip(tab_specs.iter()) {
            let active = self.active_tab == *tab;
            let open = self.windows[tab.index()].open;
            f.push_cmd(LoomGfxCmd {
                op: GFX_OP_ROUNDED_RECT,
                x: btn.x,
                y: btn.y,
                w: btn.w,
                h: btn.h,
                radius: 8,
                color0: if active {
                    0x2A6F97F0
                } else if open {
                    0x1E3A54D8
                } else {
                    0x162235D0
                },
                color1: 0,
            });
            f.push_text(
                btn.x + 6,
                btn.y + btn.h.saturating_sub(8) / 2,
                if active { 0xFFFFFFFF } else { 0x90E0EFFF },
                label,
            );
        }
        f
    }

    fn refresh_cursor_label(&mut self) {
        let mut buf = *b"X:0000 Y:0000";
        write_u32_4digits(&mut buf[2..6], self.cursor_x);
        write_u32_4digits(&mut buf[9..13], self.cursor_y);
        self.cursor_label = buf;
    }
}

#[inline]
fn write_u32_4digits(dst: &mut [u8], val: u32) {
    let v = val.min(9999);
    dst[0] = b'0' + ((v / 1000) % 10) as u8;
    dst[1] = b'0' + ((v / 100) % 10) as u8;
    dst[2] = b'0' + ((v / 10) % 10) as u8;
    dst[3] = b'0' + (v % 10) as u8;
}

/// Crisp 10x14 pointer arrow bitmap: `0` = transparent, `1` = dark outline, `2` = white fill.
const CURSOR_BITMAP: [&[u8; 10]; 14] = [
    b"1000000000",
    b"1100000000",
    b"1210000000",
    b"1221000000",
    b"1222100000",
    b"1222210000",
    b"1222221000",
    b"1222222100",
    b"1222222210",
    b"1222211111",
    b"1221221000",
    b"1210122100",
    b"1100012210",
    b"1000001100",
];

/// Renders a crisp white arrow cursor with dark outline directly onto `HardwareSurface`.
pub fn render_cursor(surface: &mut HardwareSurface, x: u32, y: u32) {
    for (row_idx, row) in CURSOR_BITMAP.iter().enumerate() {
        let py = y.saturating_add(row_idx as u32);
        for (col_idx, &px) in row.iter().enumerate() {
            let color = match px {
                b'1' => 0x0A0E18FF,
                b'2' => 0xFFFFFFFF,
                _ => continue,
            };
            surface.put_pixel_blend(x.saturating_add(col_idx as u32), py, color);
        }
    }
}
