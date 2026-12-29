//! Interactive Multi-Window Mouse & Keyboard Desktop Engine for `loom-ui` (`#![no_std]`, zero heap).

pub mod commands;
pub mod input;
pub mod layout;
pub mod render;
pub mod state;
pub mod types;

pub use render::render_cursor;
pub use state::DesktopSession;
pub use types::{
    AppTab, MAX_WINDOWS, SessionAction, SessionMode, UiAction, UiInputEvent, WindowState,
};
