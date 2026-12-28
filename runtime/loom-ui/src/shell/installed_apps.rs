//! Dynamic installed application slots (`InstalledAppSlot`) and registration helpers
//! bridging `runtime-app-registry` (ELF64 inspection + `manifest.toml`) into `DinoShell`.

use crate::elements::primitives::copy_str;
use crate::shell::{DIRTY_DOCK, DinoShell, LAYER_WIN_BASE, layer_dirty_bit};
use runtime_app_registry::{AppRegistry, DiscoveredApp, format_caps_summary};

/// Maximum number of dynamically discovered installed apps held in `DinoShell`.
pub const MAX_INSTALLED_APPS: usize = 8;
/// Maximum number of dynamically pinned apps displayed concurrently in the Desktop Dock.
pub const MAX_DOCK_INSTALLED: usize = 4;

/// Zero-allocation slot representing one dynamically discovered application in `DinoShell`.
#[derive(Debug, Clone, Copy)]
pub struct InstalledAppSlot {
    pub id: [u8; 32],
    pub id_len: usize,
    pub title: [u8; 32],
    pub title_len: usize,
    pub exec_path: [u8; 64],
    pub exec_path_len: usize,
    pub icon_id: u32,
    pub accent_rgba: u32,
    pub publisher: [u8; 32],
    pub publisher_len: usize,
    pub audit_caps: [u8; 48],
    pub audit_caps_len: usize,
    pub pinned_dock: bool,
    pub granted: bool,
}

impl InstalledAppSlot {
    pub const fn empty() -> Self {
        Self {
            id: [0; 32],
            id_len: 0,
            title: [0; 32],
            title_len: 0,
            exec_path: [0; 64],
            exec_path_len: 0,
            icon_id: 14, // ICON_DINO
            accent_rgba: 0x38BDF8FF,
            publisher: [0; 32],
            publisher_len: 0,
            audit_caps: [0; 48],
            audit_caps_len: 0,
            pinned_dock: false,
            granted: true,
        }
    }

    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..self.title_len]).unwrap_or("App")
    }

    pub fn exec_path_str(&self) -> &str {
        core::str::from_utf8(&self.exec_path[..self.exec_path_len]).unwrap_or("")
    }

    pub fn publisher_str(&self) -> &str {
        core::str::from_utf8(&self.publisher[..self.publisher_len]).unwrap_or("unverified")
    }

    pub fn audit_caps_str(&self) -> &str {
        core::str::from_utf8(&self.audit_caps[..self.audit_caps_len]).unwrap_or("SANDBOX")
    }
}

impl DinoShell {
    /// Registers (or updates by `id`) a dynamically discovered app into `DinoShell::installed_apps`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_installed_app(
        &mut self,
        id: &str,
        title: &str,
        exec_path: &str,
        icon_id: u32,
        accent_rgba: u32,
        publisher: &str,
        audit_caps: &str,
        pinned_dock: bool,
    ) -> bool {
        if id.is_empty() || exec_path.is_empty() {
            return false;
        }
        let target_idx = if let Some(existing) = (0..self.installed_app_count)
            .find(|&i| self.installed_apps[i].id_str() == id)
        {
            existing
        } else if self.installed_app_count < MAX_INSTALLED_APPS {
            let idx = self.installed_app_count;
            self.installed_app_count += 1;
            idx
        } else {
            return false;
        };

        let slot = &mut self.installed_apps[target_idx];
        slot.id_len = copy_str(id, &mut slot.id);
        slot.title_len = copy_str(if title.is_empty() { id } else { title }, &mut slot.title);
        slot.exec_path_len = copy_str(exec_path, &mut slot.exec_path);
        slot.icon_id = if icon_id == 0 { 14 } else { icon_id };
        slot.accent_rgba = if accent_rgba == 0 { 0x38BDF8FF } else { accent_rgba };
        slot.publisher_len = copy_str(
            if publisher.is_empty() {
                "unverified"
            } else {
                publisher
            },
            &mut slot.publisher,
        );
        slot.audit_caps_len = copy_str(
            if audit_caps.is_empty() {
                "SANDBOX"
            } else {
                audit_caps
            },
            &mut slot.audit_caps,
        );
        slot.pinned_dock = pinned_dock;
        slot.granted = true;

        self.dirty_layers |= DIRTY_DOCK | layer_dirty_bit(LAYER_WIN_BASE);
        true
    }

    /// Registers a `DiscoveredApp` produced by `runtime-app-registry` into `DinoShell`.
    pub fn register_discovered_app(&mut self, app: &DiscoveredApp) -> bool {
        if app.is_headless_service() || app.is_hidden_launcher() {
            return false;
        }
        let mut caps_buf = [0u8; 48];
        let caps_len = format_caps_summary(app.effective_caps, &mut caps_buf);
        let caps_str = core::str::from_utf8(&caps_buf[..caps_len]).unwrap_or("SANDBOX");
        self.register_installed_app(
            app.id_str(),
            app.display_name_str(),
            app.exec_path_str(),
            app.icon_builtin_id,
            app.accent_rgba,
            app.publisher_str(),
            caps_str,
            app.is_pinned_dock(),
        )
    }

    /// Inspects optional ELF64 bytes and optional `manifest.toml` via `runtime-app-registry`,
    /// registering the merged app directly into `DinoShell` in a single `#![no_std]` call.
    pub fn register_app_from_elf_and_manifest(
        &mut self,
        exec_path: &str,
        elf_bytes: Option<&[u8]>,
        manifest_toml: Option<&str>,
    ) -> bool {
        let mut reg = AppRegistry::new();
        if let Some(app) = reg.register_from_elf_and_manifest(exec_path, elf_bytes, manifest_toml) {
            let copy = *app;
            return self.register_discovered_app(&copy);
        }
        false
    }

    /// Clears all dynamically registered installed apps from `DinoShell`.
    pub fn clear_installed_apps(&mut self) {
        self.installed_app_count = 0;
        for slot in &mut self.installed_apps {
            *slot = InstalledAppSlot::empty();
        }
        self.dirty_layers |= DIRTY_DOCK | layer_dirty_bit(LAYER_WIN_BASE);
    }

    /// Returns the indices (into `self.installed_apps`) and count of pinned apps shown in the Desktop Dock.
    pub(crate) fn dock_pinned_slots(&self) -> ([usize; MAX_DOCK_INSTALLED], usize) {
        let mut out = [0usize; MAX_DOCK_INSTALLED];
        let mut count = 0usize;
        for i in 0..self.installed_app_count {
            if self.installed_apps[i].pinned_dock && count < MAX_DOCK_INSTALLED {
                out[count] = i;
                count += 1;
            }
        }
        (out, count)
    }
}
