//! Unified Responsive Touch & Desktop OS Shell (`Phone` / `Tablet` / `LaptopDesktop`),
//! Swipe/Glide On-Screen Virtual Touch Keyboard, Low-Power Damage Tracking (`DirtyRect`),
//! and First-Boot Setup Wizard (OOBE) for `loom-ui` (`#![no_std]`, zero heap allocation).

pub mod input;
pub mod keyboard;
pub mod keyboard_layout;
pub mod layout;
pub mod oobe;
pub mod osk_input;
pub mod render;
pub mod render_apps;
pub mod state;
pub mod status_bar;
pub mod types;

pub use keyboard::{
    KeyHitbox, KeyboardMode, MAX_OSK_KEYS, MAX_SWIPE_KEYS, MAX_SWIPE_TRAIL, OskKey, TouchKeyboard,
};
pub use oobe::OobeStep;
pub use state::PhoneSession;
pub use status_bar::PhoneStatusBar;
pub(crate) use types::{rect_center, rect_contains};
pub use types::{
    CameraMode, DEFAULT_PHONE_HEIGHT, DEFAULT_PHONE_WIDTH, DEFAULT_WIFI_NETWORKS, DirtyRect,
    EDGE70_DPI_SCALE_X100, FormFactor, Orientation, PIN_LENGTH, PhoneAction, PhoneApp,
    PhoneLanguage, SimMode, WifiNetwork,
};
