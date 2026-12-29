//! Backwards-compatibility re-export facade for individual `elements/*` widget modules.

pub use crate::elements::app_squircle::{draw_app_squircle, draw_installed_app_squircle};
pub use crate::elements::button::draw_button;
pub use crate::elements::card::draw_card;
pub use crate::elements::element::{contains, copy_str};
pub use crate::elements::pill::draw_pill;
pub use crate::elements::progress_bar::draw_progress_bar;
pub use crate::elements::text_input::draw_text_input;
pub use crate::elements::toggle_switch::draw_toggle_switch;
