//! Pure `#![no_std]` zero-alloc `/apps/<id>/manifest.toml` parser extracting
//! both launcher metadata and sandbox capability rules.

use crate::spec::{
    CAP_CAMERA, CAP_FS, CAP_GPU, CAP_IPC, CAP_MIC, CAP_NET, CAP_NFC, copy_str_buf, hex_decode_32,
    is_nonzero_key,
};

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

/// Resolves a numeric or friendly built-in icon name (matching `runtime_abi::syscall::ICON_*`)
/// to its `u32` built-in SDF icon ID.
pub fn resolve_icon_name(raw: &str) -> Option<u32> {
    let t = strip_quotes(raw);
    if let Some(num) = parse_u32_auto(t) {
        return Some(num);
    }
    match_icon_keyword(t)
}

fn match_icon_keyword(s: &str) -> Option<u32> {
    if eq_ascii_ci(s, "terminal") {
        Some(1)
    } else if eq_ascii_ci(s, "files") || eq_ascii_ci(s, "folder") {
        Some(2)
    } else if eq_ascii_ci(s, "camera") {
        Some(3)
    } else if eq_ascii_ci(s, "phone") || eq_ascii_ci(s, "dialer") {
        Some(4)
    } else if eq_ascii_ci(s, "messages") || eq_ascii_ci(s, "chat") {
        Some(5)
    } else if eq_ascii_ci(s, "security") || eq_ascii_ci(s, "shield") {
        Some(6)
    } else if eq_ascii_ci(s, "settings") || eq_ascii_ci(s, "gear") {
        Some(7)
    } else if eq_ascii_ci(s, "monitor") || eq_ascii_ci(s, "studio") || eq_ascii_ci(s, "gpu") {
        Some(8)
    } else if eq_ascii_ci(s, "wifi") {
        Some(9)
    } else if eq_ascii_ci(s, "lock") {
        Some(12)
    } else if eq_ascii_ci(s, "dino") || eq_ascii_ci(s, "app") || eq_ascii_ci(s, "default") {
        Some(14)
    } else if eq_ascii_ci(s, "bolt") || eq_ascii_ci(s, "perf") {
        Some(16)
    } else if eq_ascii_ci(s, "search") {
        Some(17)
    } else if eq_ascii_ci(s, "nfc") {
        Some(23)
    } else if eq_ascii_ci(s, "nearby") {
        Some(24)
    } else if eq_ascii_ci(s, "setup") {
        Some(26)
    } else if eq_ascii_ci(s, "browser") || eq_ascii_ci(s, "web") {
        Some(28)
    } else {
        None
    }
}

/// Parses a `/apps/<id>/manifest.toml` text document with zero heap allocation.
pub fn parse_manifest_toml(text: &str) -> ParsedManifest {
    let mut out = ParsedManifest::empty();
    for raw_line in text.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "id" => out.id_len = copy_str_buf(strip_quotes(val), &mut out.id),
            "name" | "display_name" => out.name_len = copy_str_buf(strip_quotes(val), &mut out.name),
            "exec" => out.exec_len = copy_str_buf(strip_quotes(val), &mut out.exec),
            "category" => out.category_len = copy_str_buf(strip_quotes(val), &mut out.category),
            "icon" | "icon_builtin_id" => {
                if let Some(id) = resolve_icon_name(val) {
                    out.icon_id = id;
                    out.has_icon = true;
                }
            }
            "accent" | "accent_rgba" => {
                if let Some(rgba) = parse_rgba_color(val) {
                    out.accent_rgba = rgba;
                    out.has_accent = true;
                }
            }
            "pin_dock" => {
                if let Some(b) = parse_bool(val) {
                    out.pin_dock = b;
                    out.has_pin_dock = true;
                }
            }
            "publisher" | "publisher_id" => {
                out.publisher_len = copy_str_buf(strip_quotes(val), &mut out.publisher);
            }
            "publisher_key_hex" | "publisher_pubkey_sha256" => {
                if let Some(digest) = hex_decode_32(strip_quotes(val))
                    && is_nonzero_key(&digest)
                {
                    out.publisher_pubkey_sha256 = digest;
                    out.has_publisher_key = true;
                }
            }
            "services" | "requested_services" => {
                out.services_len = parse_services_value(val, &mut out.services);
            }
            "allow_paths" => {
                parse_string_array_48(
                    val,
                    &mut out.sandbox.allow_paths,
                    &mut out.sandbox.allow_path_lens,
                    &mut out.sandbox.allow_path_count,
                );
            }
            "allow_net" => {
                if let Some(b) = parse_bool(val) {
                    out.sandbox.allow_net = b;
                }
            }
            "allow_devices" => {
                parse_string_array_24(
                    val,
                    &mut out.sandbox.allow_devices,
                    &mut out.sandbox.allow_device_lens,
                    &mut out.sandbox.allow_device_count,
                );
            }
            "max_vmo_mib" => {
                if let Some(n) = parse_u32_auto(strip_quotes(val)) {
                    out.sandbox.max_vmo_mib = n;
                }
            }
            _ => {}
        }
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    for (idx, b) in line.bytes().enumerate() {
        match b {
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match strip_quotes(s) {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_rgba_color(raw: &str) -> Option<u32> {
    let t = strip_quotes(raw);
    if let Some(hex) = t.strip_prefix('#') {
        if hex.len() == 6 {
            let rgb = u32::from_str_radix(hex, 16).ok()?;
            return Some((rgb << 8) | 0xFF);
        }
        if hex.len() == 8 {
            return u32::from_str_radix(hex, 16).ok();
        }
        return None;
    }
    parse_u32_auto(t)
}

fn parse_services_value(raw: &str, dst: &mut [u8; 64]) -> usize {
    let t = raw.trim();
    if !t.starts_with('[') {
        return copy_str_buf(strip_quotes(t), dst);
    }
    let inner = t.trim_start_matches('[').trim_end_matches(']');
    let mut pos = 0usize;
    for part in inner.split(',') {
        let item = strip_quotes(part).trim();
        if item.is_empty() {
            continue;
        }
        if pos > 0 {
            if pos >= dst.len() {
                break;
            }
            dst[pos] = b',';
            pos += 1;
        }
        let bytes = item.as_bytes();
        let n = bytes.len().min(dst.len().saturating_sub(pos));
        dst[pos..pos + n].copy_from_slice(&bytes[..n]);
        pos += n;
    }
    for b in &mut dst[pos..] {
        *b = 0;
    }
    pos
}

fn parse_string_array_48(
    raw: &str,
    dst: &mut [[u8; 48]; MAX_SANDBOX_ITEMS],
    lens: &mut [usize; MAX_SANDBOX_ITEMS],
    count: &mut usize,
) {
    *count = 0;
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    for part in inner.split(',') {
        let item = strip_quotes(part).trim();
        if item.is_empty() || *count >= MAX_SANDBOX_ITEMS {
            continue;
        }
        lens[*count] = copy_str_buf(item, &mut dst[*count]);
        *count += 1;
    }
}

fn parse_string_array_24(
    raw: &str,
    dst: &mut [[u8; 24]; MAX_SANDBOX_ITEMS],
    lens: &mut [usize; MAX_SANDBOX_ITEMS],
    count: &mut usize,
) {
    *count = 0;
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    for part in inner.split(',') {
        let item = strip_quotes(part).trim();
        if item.is_empty() || *count >= MAX_SANDBOX_ITEMS {
            continue;
        }
        lens[*count] = copy_str_buf(item, &mut dst[*count]);
        *count += 1;
    }
}

fn eq_ascii_ci(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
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
