//! Core types, input/action enums, and string utilities for `DesktopSession`.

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
    /// Physical console / handheld / phone hardware button (`1=Power`, `2=VolUp`, `3=VolDown`).
    HwButton { key: u8, pressed: bool },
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

pub(crate) fn copy_str_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst.fill(0);
    dst[..n].copy_from_slice(&bytes[..n]);
    n
}

pub(crate) fn split_two_lines(src: &str) -> (&str, &str) {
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
