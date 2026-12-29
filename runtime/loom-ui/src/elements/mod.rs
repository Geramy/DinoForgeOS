//! Reusable, CRTP static-dispatch `UiElement` primitives for `DinoShell` (`#![no_std]`, zero heap).

pub mod app_squircle;
pub mod button;
pub mod card;
pub mod element;
pub mod keycap;
pub mod pill;
pub mod primitives;
pub mod progress_bar;
pub mod text_input;
pub mod toggle_switch;
pub mod window_chrome;

pub use app_squircle::{
    AppSquircle, InstalledAppSquircle, draw_app_squircle, draw_installed_app_squircle,
};
pub use button::{Button, draw_button};
pub use card::{Card, draw_card};
pub use element::{UiElement, contains, copy_str, emit_ui_element, render_ui_element};
pub use keycap::{Keycap, SuggestionPill, draw_keycap, draw_suggestion_pill, draw_swype_trail};
pub use pill::{Pill, draw_pill};
pub use progress_bar::{ProgressBar, draw_progress_bar};
pub use text_input::{TextInput, draw_text_input};
pub use toggle_switch::{ToggleSwitch, draw_toggle_switch};
pub use window_chrome::{
    WindowChrome, draw_window_chrome, titlebar_rect, traffic_close_rect, traffic_group_rect,
    traffic_max_rect, traffic_min_rect, window_body_rect,
};
