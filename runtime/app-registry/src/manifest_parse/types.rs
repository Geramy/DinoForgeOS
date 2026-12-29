//! Manifest model types (`SandboxRules`, `ParsedManifest`) and capability implication logic.

use crate::spec::{CAP_CAMERA, CAP_FS, CAP_GPU, CAP_IPC, CAP_MIC, CAP_NET, CAP_NFC};

/// Maximum number of explicit allow-listed paths or devices in a manifest sandbox block.
pub const MAX_SANDBOX_ITEMS: usize = 4;

/// Declarative sandbox constraints parsed from `/apps/<id>/manifest.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxRules {
    pub allow_paths: [[u8; 48]; MAX_SANDBOX_ITEMS],
    pub allow_path_lens: [usize; MAX_SANDBOX_ITEMS],
    pub allow_path_count: usize,
    pub allow_net: bool,
    pub allow_devices: [[u8; 24]; MAX_SANDBOX_ITEMS],
    pub allow_device_lens: [usize; MAX_SANDBOX_ITEMS],
    pub allow_device_count: usize,
    pub max_vmo_mib: u32,
}

impl SandboxRules {
    pub const fn default_restricted() -> Self {
        Self {
            allow_paths: [[0; 48]; MAX_SANDBOX_ITEMS],
            allow_path_lens: [0; MAX_SANDBOX_ITEMS],
            allow_path_count: 0,
            allow_net: false,
            allow_devices: [[0; 24]; MAX_SANDBOX_ITEMS],
            allow_device_lens: [0; MAX_SANDBOX_ITEMS],
            allow_device_count: 0,
            max_vmo_mib: 64,
        }
    }

    pub fn allow_path(&self, idx: usize) -> Option<&str> {
        if idx < self.allow_path_count {
            core::str::from_utf8(&self.allow_paths[idx][..self.allow_path_lens[idx]]).ok()
        } else {
            None
        }
    }

    pub fn allow_device(&self, idx: usize) -> Option<&str> {
        if idx < self.allow_device_count {
            core::str::from_utf8(&self.allow_devices[idx][..self.allow_device_lens[idx]]).ok()
        } else {
            None
        }
    }

    /// Derives `CAP_*` capability bits implied by this sandbox configuration.
    pub fn implied_caps(&self) -> u64 {
        let mut caps = 0u64;
        if self.allow_path_count > 0 {
            caps |= CAP_FS;
        }
        if self.allow_net {
            caps |= CAP_NET;
        }
        for i in 0..self.allow_device_count {
            if let Some(dev) = self.allow_device(i) {
                if contains_ascii_ci(dev, "gpu") || contains_ascii_ci(dev, "accel") {
                    caps |= CAP_GPU;
                }
                if contains_ascii_ci(dev, "cam") || contains_ascii_ci(dev, "isp") {
                    caps |= CAP_CAMERA;
                }
                if contains_ascii_ci(dev, "mic") || contains_ascii_ci(dev, "audio") {
                    caps |= CAP_MIC;
                }
                if contains_ascii_ci(dev, "nfc") {
                    caps |= CAP_NFC;
                }
            }
        }
        caps
    }
}

/// Parsed fields from `/apps/<id>/manifest.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedManifest {
    pub id: [u8; 32],
    pub id_len: usize,
    pub name: [u8; 32],
    pub name_len: usize,
    pub exec: [u8; 64],
    pub exec_len: usize,
    pub category: [u8; 16],
    pub category_len: usize,
    pub icon_id: u32,
    pub has_icon: bool,
    pub accent_rgba: u32,
    pub has_accent: bool,
    pub pin_dock: bool,
    pub has_pin_dock: bool,
    pub publisher: [u8; 32],
    pub publisher_len: usize,
    pub publisher_pubkey_sha256: [u8; 32],
    pub has_publisher_key: bool,
    pub services: [u8; 64],
    pub services_len: usize,
    pub sandbox: SandboxRules,
}

impl ParsedManifest {
    pub const fn empty() -> Self {
        Self {
            id: [0; 32],
            id_len: 0,
            name: [0; 32],
            name_len: 0,
            exec: [0; 64],
            exec_len: 0,
            category: [0; 16],
            category_len: 0,
            icon_id: 0,
            has_icon: false,
            accent_rgba: 0x38BDF8FF,
            has_accent: false,
            pin_dock: false,
            has_pin_dock: false,
            publisher: [0; 32],
            publisher_len: 0,
            publisher_pubkey_sha256: [0; 32],
            has_publisher_key: false,
            services: [0; 64],
            services_len: 0,
            sandbox: SandboxRules::default_restricted(),
        }
    }

    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    pub fn exec_str(&self) -> &str {
        core::str::from_utf8(&self.exec[..self.exec_len]).unwrap_or("")
    }

    pub fn category_str(&self) -> &str {
        core::str::from_utf8(&self.category[..self.category_len]).unwrap_or("")
    }

    pub fn publisher_str(&self) -> &str {
        core::str::from_utf8(&self.publisher[..self.publisher_len]).unwrap_or("")
    }

    pub fn services_str(&self) -> &str {
        core::str::from_utf8(&self.services[..self.services_len]).unwrap_or("")
    }

    /// Capabilities implied by manifest sandbox rules and requested IPC services.
    pub fn implied_caps(&self) -> u64 {
        let mut caps = self.sandbox.implied_caps();
        if self.services_len > 0 {
            caps |= CAP_IPC;
        }
        caps
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        let mut matched = true;
        for j in 0..n.len() {
            if h[i + j].to_ascii_lowercase() != n[j].to_ascii_lowercase() {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}
