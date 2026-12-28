//! Fixed-capacity `#![no_std]` `AppRegistry` combining ELF64 inspection, `manifest.toml`
//! merging, constant-time publisher identity checks, and Dock/Launcher views.

use crate::elf_inspect::{DiscoveredApp, inspect_elf_app};
use crate::manifest_parse::{ParsedManifest, parse_manifest_toml};
use crate::spec::{
    APP_FLAG_PIN_DOCK, constant_time_eq_32, copy_str_buf, is_nonzero_key,
};

/// Maximum number of simultaneously registered discovered apps in `AppRegistry`.
pub const MAX_REGISTERED_APPS: usize = 32;

/// Fixed-capacity zero-allocation application registry.
pub struct AppRegistry {
    apps: [DiscoveredApp; MAX_REGISTERED_APPS],
    count: usize,
}

impl Default for AppRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AppRegistry {
    pub const fn new() -> Self {
        Self {
            apps: [DiscoveredApp::empty(); MAX_REGISTERED_APPS],
            count: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Returns all currently registered apps as a slice.
    pub fn apps(&self) -> &[DiscoveredApp] {
        &self.apps[..self.count]
    }

    /// Finds a registered app by its unique `id`.
    pub fn find_by_id(&self, id: &str) -> Option<&DiscoveredApp> {
        for i in 0..self.count {
            if self.apps[i].id_str() == id {
                return Some(&self.apps[i]);
            }
        }
        None
    }

    /// Registers (or updates in-place) an app by merging:
    /// 1. ELF64 `.dinoforge.app` + `.dinoforge.icon` + static capability audit (when `elf_bytes` is `Some`),
    /// 2. `/apps/<id>/manifest.toml` launcher metadata & sandbox rules (when `manifest_toml` is `Some`),
    /// 3. Path-derived fallback when neither metadata source is present.
    ///
    /// Security invariant: static `audited_caps` discovered from the ELF can never be masked out
    /// by `manifest.toml`, and an ELF-embedded non-zero publisher key takes precedence over a
    /// manifest key.
    pub fn register_from_elf_and_manifest(
        &mut self,
        exec_path: &str,
        elf_bytes: Option<&[u8]>,
        manifest_toml: Option<&str>,
    ) -> Option<&DiscoveredApp> {
        let mut app = match elf_bytes {
            Some(bytes) => inspect_elf_app(bytes, exec_path),
            None => DiscoveredApp::from_exec_path_fallback(exec_path),
        };

        if let Some(toml_str) = manifest_toml {
            let parsed = parse_manifest_toml(toml_str);
            merge_manifest(&mut app, &parsed);
        }

        // Update existing entry with matching ID or insert into next free slot.
        for i in 0..self.count {
            if self.apps[i].id_str() == app.id_str() {
                self.apps[i] = app;
                return Some(&self.apps[i]);
            }
        }
        if self.count >= MAX_REGISTERED_APPS {
            return None;
        }
        let idx = self.count;
        self.apps[idx] = app;
        self.count += 1;
        Some(&self.apps[idx])
    }

    /// Verifies in constant time whether `app_a` and `app_b` share the exact same
    /// non-zero 32-byte `publisher_pubkey_sha256`.
    ///
    /// Unsigned apps (all-zero pubkey digest) ALWAYS return `false` even when compared
    /// against another unsigned app.
    pub fn same_publisher(&self, app_a: &str, app_b: &str) -> bool {
        let (Some(a), Some(b)) = (self.find_by_id(app_a), self.find_by_id(app_b)) else {
            return false;
        };
        if !is_nonzero_key(&a.publisher_pubkey_sha256) || !is_nonzero_key(&b.publisher_pubkey_sha256)
        {
            return false;
        }
        constant_time_eq_32(&a.publisher_pubkey_sha256, &b.publisher_pubkey_sha256)
    }

    /// Iterates over all discovered apps that should appear pinned in the Desktop Dock.
    pub fn apps_for_dock(&self) -> impl Iterator<Item = &DiscoveredApp> {
        self.apps[..self.count]
            .iter()
            .filter(|a| !a.is_headless_service() && !a.is_hidden_launcher() && a.is_pinned_dock())
    }

    /// Iterates over all discovered apps visible in the Phone Home Grid / Tablet Launcher.
    pub fn apps_for_launcher(&self) -> impl Iterator<Item = &DiscoveredApp> {
        self.apps[..self.count]
            .iter()
            .filter(|a| !a.is_headless_service() && !a.is_hidden_launcher())
    }
}

fn merge_manifest(app: &mut DiscoveredApp, m: &ParsedManifest) {
    app.has_manifest = true;
    app.sandbox = m.sandbox;

    if m.id_len > 0 && !app.has_elf_meta {
        app.id_len = copy_str_buf(m.id_str(), &mut app.id);
    } else if m.id_len > 0 && app.id_len == 0 {
        app.id_len = copy_str_buf(m.id_str(), &mut app.id);
    }

    if m.name_len > 0 {
        app.display_name_len = copy_str_buf(m.name_str(), &mut app.display_name);
    }
    if m.exec_len > 0 {
        app.exec_path_len = copy_str_buf(m.exec_str(), &mut app.exec_path);
    }
    if m.category_len > 0 {
        app.category_len = copy_str_buf(m.category_str(), &mut app.category);
    }
    if m.has_icon {
        app.icon_builtin_id = m.icon_id;
    }
    if m.has_accent {
        app.accent_rgba = m.accent_rgba;
    }
    if m.has_pin_dock {
        if m.pin_dock {
            app.flags |= APP_FLAG_PIN_DOCK;
        } else {
            app.flags &= !APP_FLAG_PIN_DOCK;
        }
    }
    if m.publisher_len > 0 && (!app.has_elf_meta || app.publisher_str() == "unverified") {
        app.publisher_id_len = copy_str_buf(m.publisher_str(), &mut app.publisher_id);
    }
    // Preserve signed ELF pubkey if present; otherwise accept manifest key.
    if m.has_publisher_key && !is_nonzero_key(&app.publisher_pubkey_sha256) {
        app.publisher_pubkey_sha256 = m.publisher_pubkey_sha256;
    }
    if m.services_len > 0 && app.requested_services_len == 0 {
        app.requested_services_len = copy_str_buf(m.services_str(), &mut app.requested_services);
    }

    let manifest_caps = m.implied_caps();
    app.declared_caps |= manifest_caps;
    app.effective_caps = app.declared_caps | app.audited_caps;
}
