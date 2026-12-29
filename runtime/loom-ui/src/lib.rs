#![no_std]

//! `loom-ui` — Native Compilable Zero-VM UI & Desktop System on `runtime/loom-gfx`.
//!
//! Uses a deterministic zero-allocation Flexbox layout engine and modular `DinoShell`
//! retained-layer compositor emitting hardware-direct `LoomGfxCmd` batches straight to
//! scanout buffers with zero GC, zero VM, and zero heap allocation.

pub mod elements;
pub mod frame;
pub mod interactive;
pub mod layout;
pub mod phone;
pub mod shell;
pub mod swype;

pub use frame::{TextSpan, UiFrame, compose_desktop_workspace, compose_login_greeter};
pub use interactive::{
    AppTab, DesktopSession, MAX_WINDOWS, SessionAction, SessionMode, UiAction, UiInputEvent,
    WindowState, render_cursor,
};
pub use layout::{FlexDir, Rect, Sizing, solve_flex};
pub use phone::{
    CameraMode, DEFAULT_PHONE_HEIGHT, DEFAULT_PHONE_WIDTH, DEFAULT_WIFI_NETWORKS, DirtyRect,
    EDGE70_DPI_SCALE_X100, FormFactor, KeyHitbox, KeyboardMode, MAX_OSK_KEYS, MAX_SWIPE_KEYS,
    MAX_SWIPE_TRAIL, OobeStep, Orientation, OskKey, PIN_LENGTH, PhoneAction, PhoneApp,
    PhoneLanguage, PhoneSession, PhoneStatusBar, SimMode, TouchKeyboard, WifiNetwork,
};
pub use runtime_app_registry as app_registry;
pub use shell::{
    AppPermEntry, AppsSubTab, AutoLockTimeout, BootVerifyUiState, DIRTY_ALL, DIRTY_DOCK,
    DIRTY_MENU, DIRTY_OSK, DIRTY_TOPBAR, DinoShell, EXTERNAL_EVENT_QUEUE_CAP, EXTERNAL_TITLE_MAX,
    ExternalWindowHost, ExternalWindowSlot, GrantCapKind, GrantFilterTab, GrantManageCmd,
    HwRootAnchor, InstalledAppSlot, LAYER_DOCK, LAYER_MENU, LAYER_OSK, LAYER_SHADOW_PAD,
    LAYER_TOPBAR, LAYER_WIN_BASE, LiveGrantEntry, LiveGrantsState, MAX_DOCK_INSTALLED,
    MAX_EXTERNAL_WINDOWS, MAX_INSTALLED_APPS, MAX_LIVE_GRANTS, MAX_MODERN_CMDS, MAX_MODERN_TEXTS,
    MAX_SHELL_WINDOWS, MAX_TOTAL_LAYERS, MenuOpen, ModernFrame, NearbyPeerEntry, PIN_DIGITS,
    PKI_ROOT_CA_CN, PKI_ROOT_CA_FP, PKI_TIERS, PkiTierSpec, PowerProfile, PublisherTrust,
    SecuritySubTab, SettingsCategory, ShellAction, ShellApp, ShellMode, ShellWindow, StoreCap,
    StoreGeneration, StorePackage, StoreStage, StoreState, StoreTab, StyledTextSpan, TrustUiState,
    UserProfileEntry, decode_hex, derive_pin_verifier, encode_hex, layer_dirty_bit,
    trust_tier_label,
};
