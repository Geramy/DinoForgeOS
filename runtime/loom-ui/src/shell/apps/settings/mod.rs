//! Adaptive Master-Detail System Settings (`Desktop` / `Tablet` Sidebar + `Phone` Drill-Down).

pub mod about;
pub mod apps_users_about;
pub mod display_battery;
pub mod network_connected;
pub mod panel;
pub mod permissions;
pub mod permissions_types;
pub mod security_privacy;
pub mod ssh_remote;
pub mod trust_pki;
pub mod trust_types;
pub mod types;

pub use permissions_types::{
    AppsSubTab, GrantCapKind, GrantFilterTab, GrantManageCmd, LiveGrantEntry, LiveGrantsState,
    MAX_LIVE_GRANTS,
};
pub use trust_types::{
    BootVerifyUiState, HwRootAnchor, PKI_ROOT_CA_CN, PKI_ROOT_CA_FP, PKI_TIERS, PkiTierSpec,
    SecuritySubTab, TrustUiState, trust_tier_label,
};
pub use types::{
    AppPermEntry, AutoLockTimeout, DEFAULT_APP_PERMS, SettingsCategory, UserProfileEntry,
};
