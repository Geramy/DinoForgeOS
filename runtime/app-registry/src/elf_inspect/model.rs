//! Discovered application record and path-derived fallback helpers.

use crate::manifest_parse::SandboxRules;
use crate::spec::{
    APP_FLAG_HEADLESS_SERVICE, APP_FLAG_HIDE_LAUNCHER, APP_FLAG_PIN_DOCK, copy_str_buf,
    is_nonzero_key,
};

/// Unified discovered application record produced from ELF64 inspection and/or `manifest.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredApp {
    pub id: [u8; 32],
    pub id_len: usize,
    pub display_name: [u8; 32],
    pub display_name_len: usize,
    pub exec_path: [u8; 64],
    pub exec_path_len: usize,
    pub category: [u8; 16],
    pub category_len: usize,
    pub publisher_id: [u8; 32],
    pub publisher_id_len: usize,
    pub publisher_pubkey_sha256: [u8; 32],
    pub requested_services: [u8; 64],
    pub requested_services_len: usize,
    pub icon_builtin_id: u32,
    pub accent_rgba: u32,
    pub flags: u16,
    pub declared_caps: u64,
    pub audited_caps: u64,
    pub effective_caps: u64,
    pub has_elf_meta: bool,
    pub has_embedded_icon: bool,
    pub icon_width: u16,
    pub icon_height: u16,
    pub icon_section_offset: usize,
    pub icon_section_size: usize,
    pub has_manifest: bool,
    pub sandbox: SandboxRules,
}

impl DiscoveredApp {
    /// Returns an empty unpopulated `DiscoveredApp`.
    pub const fn empty() -> Self {
        Self {
            id: [0; 32],
            id_len: 0,
            display_name: [0; 32],
            display_name_len: 0,
            exec_path: [0; 64],
            exec_path_len: 0,
            category: [0; 16],
            category_len: 0,
            publisher_id: [0; 32],
            publisher_id_len: 0,
            publisher_pubkey_sha256: [0; 32],
            requested_services: [0; 64],
            requested_services_len: 0,
            icon_builtin_id: 14, // ICON_DINO default
            accent_rgba: 0x38BDF8FF,
            flags: 0,
            declared_caps: 0,
            audited_caps: 0,
            effective_caps: 0,
            has_elf_meta: false,
            has_embedded_icon: false,
            icon_width: 0,
            icon_height: 0,
            icon_section_offset: 0,
            icon_section_size: 0,
            has_manifest: false,
            sandbox: SandboxRules::default_restricted(),
        }
    }

    /// Creates a fallback `DiscoveredApp` derived purely from an executable path
    /// (for zero-manifest binaries lacking `.dinoforge.app`).
    pub fn from_exec_path_fallback(exec_path: &str) -> Self {
        let mut app = Self::empty();
        app.exec_path_len = copy_str_buf(exec_path, &mut app.exec_path);
        let derived_id = derive_id_from_path(exec_path);
        app.id_len = copy_str_buf(derived_id, &mut app.id);
        app.display_name_len = titleize_into(derived_id, &mut app.display_name);
        app.category_len = copy_str_buf("apps", &mut app.category);
        app.publisher_id_len = copy_str_buf("unverified", &mut app.publisher_id);
        app.icon_builtin_id = 14; // ICON_DINO
        app.accent_rgba = 0x38BDF8FF;
        app
    }

    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
    }

    pub fn display_name_str(&self) -> &str {
        core::str::from_utf8(&self.display_name[..self.display_name_len]).unwrap_or("")
    }

    pub fn exec_path_str(&self) -> &str {
        core::str::from_utf8(&self.exec_path[..self.exec_path_len]).unwrap_or("")
    }

    pub fn category_str(&self) -> &str {
        core::str::from_utf8(&self.category[..self.category_len]).unwrap_or("")
    }

    pub fn publisher_str(&self) -> &str {
        core::str::from_utf8(&self.publisher_id[..self.publisher_id_len]).unwrap_or("")
    }

    pub fn services_str(&self) -> &str {
        core::str::from_utf8(&self.requested_services[..self.requested_services_len]).unwrap_or("")
    }

    pub const fn is_pinned_dock(&self) -> bool {
        (self.flags & APP_FLAG_PIN_DOCK) != 0
    }

    pub const fn is_headless_service(&self) -> bool {
        (self.flags & APP_FLAG_HEADLESS_SERVICE) != 0
    }

    pub const fn is_hidden_launcher(&self) -> bool {
        (self.flags & APP_FLAG_HIDE_LAUNCHER) != 0
    }

    pub fn has_publisher_key(&self) -> bool {
        is_nonzero_key(&self.publisher_pubkey_sha256)
    }
}

fn derive_id_from_path(exec_path: &str) -> &str {
    let clean = exec_path.trim().trim_matches('/');
    if let Some(rest) = clean.strip_prefix("apps/")
        && let Some((dir, _)) = rest.split_once('/')
        && !dir.is_empty()
    {
        return dir;
    }
    if let Some((_, file)) = clean.rsplit_once('/')
        && !file.is_empty()
    {
        return file;
    }
    if clean.is_empty() { "app" } else { clean }
}

fn titleize_into(id: &str, dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut cap_next = true;
    for b in id.bytes() {
        if pos >= dst.len() {
            break;
        }
        if b == b'-' || b == b'_' || b == b'.' {
            dst[pos] = b' ';
            pos += 1;
            cap_next = true;
        } else if cap_next {
            dst[pos] = b.to_ascii_uppercase();
            pos += 1;
            cap_next = false;
        } else {
            dst[pos] = b;
            pos += 1;
        }
    }
    for b in &mut dst[pos..] {
        *b = 0;
    }
    pos
}
