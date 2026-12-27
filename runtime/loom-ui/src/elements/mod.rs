//! Reusable, composable UI primitives for `DinoShell` (`#![no_std]`, zero heap).

pub mod keycap;
pub mod primitives;
pub mod window_chrome;

pub use keycap::{draw_keycap, draw_suggestion_pill, draw_swype_trail};
pub use primitives::{
    contains, copy_str, draw_app_squircle, draw_button, draw_card, draw_pill, draw_progress_bar,
    draw_toggle_switch,
};
pub use window_chrome::{
    draw_window_chrome, titlebar_rect, traffic_close_rect, traffic_group_rect, traffic_max_rect,
    traffic_min_rect, window_body_rect,
};
