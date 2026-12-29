//! `DinoShell` — Studio-Grade Frosted-Glass 2D Interactive Desktop & Mobile OS Shell (`#![no_std]`).
//!
//! Modular architecture split into focused single-responsibility components:
//! - `shell::types` / `shell::state` / `shell::telemetry` / `shell::windows`
//! - `shell::layout` / `shell::render` — retained-layer placement, OSK avoidance & Z-order raster
//! - `shell::menubar` / `shell::dock` / `shell::menus` / `shell::osk`
//! - `shell::phone_view` / `shell::tablet_view` / `shell::oobe_view` / `shell::lock_screen`
//! - `shell::input` — pointer, touch, keyboard, drag translation, & Swype decoding
//! - `shell::apps::*` — focused first-class applications

pub mod app_types;
pub mod apps;
pub mod consent_modal;
pub mod control_center;
pub mod dock;
pub mod ext_windows;
pub mod init;
pub mod input;
pub mod installed_apps;
pub mod layout;
pub mod lock_crypto;
pub mod lock_input;
pub mod lock_screen;
pub mod menubar;
pub mod menus;
pub mod oobe_view;
pub mod osk;
pub mod phone_home;
pub mod phone_view;
pub mod render;
pub mod state;
pub mod tablet_view;
pub mod telemetry;
pub mod types;
pub mod window_handle;
pub mod window_handle_chrome;
pub mod window_handle_types;
pub mod windows;

pub use apps::settings::{
    AppPermEntry, AppsSubTab, AutoLockTimeout, BootVerifyUiState, GrantCapKind, GrantFilterTab,
    GrantManageCmd, HwRootAnchor, LiveGrantEntry, LiveGrantsState, MAX_LIVE_GRANTS, PKI_ROOT_CA_CN,
    PKI_ROOT_CA_FP, PKI_TIERS, PkiTierSpec, SecuritySubTab, SettingsCategory, TrustUiState,
    UserProfileEntry, trust_tier_label,
};
pub use apps::store_types::{
    MAX_CAP_CHIPS, MAX_STORE_GENERATIONS, MAX_STORE_PACKAGES, PublisherTrust, StoreCap,
    StoreGeneration, StorePackage, StoreStage, StoreState, StoreTab,
};
pub use consent_modal::ConsentPromptState;
pub use installed_apps::{InstalledAppSlot, MAX_DOCK_INSTALLED, MAX_INSTALLED_APPS};
pub use lock_screen::{PIN_DIGITS, decode_hex, derive_pin_verifier, encode_hex};
pub use menus::MenuOpen;
pub use state::DinoShell;
pub(crate) use types::{NEARBY_PEERS, QUICK_CMDS, SETUP_COUNTRIES, SETUP_WIFIS};
pub use types::{
    DIRTY_ALL, DIRTY_DOCK, DIRTY_MENU, DIRTY_OSK, DIRTY_TOPBAR, LAYER_DOCK, LAYER_MENU, LAYER_OSK,
    LAYER_SHADOW_PAD, LAYER_TOPBAR, LAYER_WIN_BASE, MAX_MODERN_CMDS, MAX_MODERN_TEXTS,
    MAX_SHELL_WINDOWS, MAX_TOTAL_LAYERS, ModernFrame, NearbyPeerEntry, PowerProfile, ShellAction,
    ShellApp, ShellMode, ShellWindow, StyledTextSpan, layer_dirty_bit,
};
pub use window_handle::{
    COMPOSITOR_PROTO_MAGIC, COMPOSITOR_SOCKET_PATH, EXTERNAL_EVENT_QUEUE_CAP, EXTERNAL_TITLE_MAX,
    ExternalWindowHost, ExternalWindowSlot, MAX_EXTERNAL_WINDOWS, WIN_REQ_CLOSE, WIN_REQ_CREATE,
    WIN_REQ_RESIZE, WIN_REQ_SET_TITLE, WindowCreateReq, draw_external_window_chrome,
};
