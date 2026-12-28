//! Binary ELF64 section specifications (`.dinoforge.app` and `.dinoforge.icon`),
//! capability bitmasks, constant-time publisher key comparison, and the
//! `declare_dinoforge_app!` compile-time metadata macro.

use core::mem::{align_of, size_of};

/// Magic bytes identifying a `.dinoforge.app` metadata section (`"DFAP"`).
pub const DINO_APP_MAGIC: [u8; 4] = *b"DFAP";
/// Current binary metadata schema version.
pub const DINO_APP_VERSION: u16 = 1;

/// Magic bytes identifying a `.dinoforge.icon` RGBA icon header (`"DFIC"`).
pub const DINO_ICON_MAGIC: [u8; 4] = *b"DFIC";
/// Pixel format `1` = tightly-packed little-endian RGBA8888 (4 bytes/pixel).
pub const DINO_ICON_FMT_RGBA8888: u32 = 1;

/// ELF section name carrying `DinoAppMetaV1`.
pub const SECTION_APP_META: &str = ".dinoforge.app";
/// ELF section name carrying `DinoIconHeaderV1` followed by raw pixel bytes.
pub const SECTION_APP_ICON: &str = ".dinoforge.icon";

// App metadata flags (`DinoAppMetaV1::flags`).
pub const APP_FLAG_PIN_DOCK: u16 = 1 << 0;
pub const APP_FLAG_HEADLESS_SERVICE: u16 = 1 << 1;
pub const APP_FLAG_SYSTEM_APP: u16 = 1 << 2;
pub const APP_FLAG_HIDE_LAUNCHER: u16 = 1 << 3;

// Capability audit & declaration bitmasks (`u64`).
pub const CAP_FS: u64 = 1 << 0;
pub const CAP_NET: u64 = 1 << 1;
pub const CAP_GPU: u64 = 1 << 2;
pub const CAP_IPC: u64 = 1 << 3;
pub const CAP_CAMERA: u64 = 1 << 4;
pub const CAP_MIC: u64 = 1 << 5;
pub const CAP_NFC: u64 = 1 << 6;
pub const CAP_DISPLAY: u64 = 1 << 7;
pub const CAP_INPUT: u64 = 1 << 8;
pub const CAP_SECURITY: u64 = 1 << 9;
pub const CAP_PROC: u64 = 1 << 10;
pub const CAP_DMA: u64 = 1 << 11;

/// Binary application metadata embedded in the `.dinoforge.app` ELF64 section.
///
/// All string fields are UTF-8, NUL-padded fixed arrays so the struct is strictly POD,
/// pointer-free, and identical across `x86_64`, `aarch64`, and `riscv64`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoAppMetaV1 {
    pub magic: [u8; 4],
    pub version: u16,
    pub flags: u16,
    pub id: [u8; 32],
    pub display_name: [u8; 32],
    pub category: [u8; 16],
    pub publisher_id: [u8; 32],
    pub publisher_pubkey_sha256: [u8; 32],
    pub icon_builtin_id: u32,
    pub accent_rgba: u32,
    /// Comma-separated IPC service names (e.g. `"fs,net,gpu"`).
    pub requested_services: [u8; 64],
    /// Declared capability bitmask (`CAP_*`).
    pub declared_caps: u64,
}

/// Binary icon header embedded at offset 0 of the `.dinoforge.icon` ELF64 section,
/// immediately followed by `width * height * 4` bytes of RGBA8888 pixel data.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoIconHeaderV1 {
    pub magic: [u8; 4],
    pub width: u16,
    pub height: u16,
    pub format: u32,
}

// Compile-time ABI layout assertions (zero implicit padding across all 64-bit targets).
const _: () = {
    assert!(size_of::<DinoAppMetaV1>() == 232);
    assert!(align_of::<DinoAppMetaV1>() == 8);
    assert!(size_of::<DinoIconHeaderV1>() == 12);
    assert!(align_of::<DinoIconHeaderV1>() == 4);
};

impl DinoAppMetaV1 {
    /// Returns a zeroed `DinoAppMetaV1` stamped with valid `DFAP` magic and version `1`.
    pub const fn empty() -> Self {
        Self {
            magic: DINO_APP_MAGIC,
            version: DINO_APP_VERSION,
            flags: 0,
            id: [0; 32],
            display_name: [0; 32],
            category: [0; 16],
            publisher_id: [0; 32],
            publisher_pubkey_sha256: [0; 32],
            icon_builtin_id: 0,
            accent_rgba: 0x38BDF8FF,
            requested_services: [0; 64],
            declared_caps: 0,
        }
    }

    /// Serializes this metadata header into a canonical little-endian 232-byte array.
    pub fn to_le_bytes(&self) -> [u8; 232] {
        let mut out = [0u8; 232];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..40].copy_from_slice(&self.id);
        out[40..72].copy_from_slice(&self.display_name);
        out[72..88].copy_from_slice(&self.category);
        out[88..120].copy_from_slice(&self.publisher_id);
        out[120..152].copy_from_slice(&self.publisher_pubkey_sha256);
        out[152..156].copy_from_slice(&self.icon_builtin_id.to_le_bytes());
        out[156..160].copy_from_slice(&self.accent_rgba.to_le_bytes());
        out[160..224].copy_from_slice(&self.requested_services);
        out[224..232].copy_from_slice(&self.declared_caps.to_le_bytes());
        out
    }

    /// Parses a `DinoAppMetaV1` from raw little-endian bytes, validating magic and version.
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 232 {
            return None;
        }
        if bytes[0..4] != DINO_APP_MAGIC {
            return None;
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != DINO_APP_VERSION {
            return None;
        }
        let mut meta = Self::empty();
        meta.version = version;
        meta.flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        meta.id.copy_from_slice(&bytes[8..40]);
        meta.display_name.copy_from_slice(&bytes[40..72]);
        meta.category.copy_from_slice(&bytes[72..88]);
        meta.publisher_id.copy_from_slice(&bytes[88..120]);
        meta.publisher_pubkey_sha256.copy_from_slice(&bytes[120..152]);
        meta.icon_builtin_id = u32::from_le_bytes([bytes[152], bytes[153], bytes[154], bytes[155]]);
        meta.accent_rgba = u32::from_le_bytes([bytes[156], bytes[157], bytes[158], bytes[159]]);
        meta.requested_services.copy_from_slice(&bytes[160..224]);
        meta.declared_caps = u64::from_le_bytes([
            bytes[224], bytes[225], bytes[226], bytes[227], bytes[228], bytes[229], bytes[230],
            bytes[231],
        ]);
        Some(meta)
    }
}

impl DinoIconHeaderV1 {
    pub const fn new_rgba8888(width: u16, height: u16) -> Self {
        Self {
            magic: DINO_ICON_MAGIC,
            width,
            height,
            format: DINO_ICON_FMT_RGBA8888,
        }
    }

    pub fn to_le_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.width.to_le_bytes());
        out[6..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.format.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 || bytes[0..4] != DINO_ICON_MAGIC {
            return None;
        }
        let width = u16::from_le_bytes([bytes[4], bytes[5]]);
        let height = u16::from_le_bytes([bytes[6], bytes[7]]);
        let format = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if width == 0 || height == 0 || width > 256 || height > 256 || format != DINO_ICON_FMT_RGBA8888
        {
            return None;
        }
        Some(Self {
            magic: DINO_ICON_MAGIC,
            width,
            height,
            format,
        })
    }
}

/// Copies a `&str` into a NUL-padded fixed byte array at compile time.
pub const fn fixed_str<const N: usize>(s: &str) -> [u8; N] {
    let mut buf = [0u8; N];
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && i < N {
        buf[i] = bytes[i];
        i += 1;
    }
    buf
}

/// Copies a UTF-8 string into `dst` (zeroing any remaining bytes) and returns the written length.
#[inline]
pub fn copy_str_buf(s: &str, dst: &mut [u8]) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    for b in &mut dst[n..] {
        *b = 0;
    }
    n
}

/// Extracts a trimmed UTF-8 string slice up to the first NUL byte in a fixed field.
pub fn parse_cstr_field(bytes: &[u8]) -> &str {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..len]).unwrap_or("").trim()
}

/// Constant-time 32-byte equality comparison (no early exit on mismatch).
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Returns `true` if a 32-byte publisher key digest has at least one non-zero byte.
#[inline]
pub fn is_nonzero_key(key: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= key[i];
        i += 1;
    }
    acc != 0
}

/// Decodes a 64-character hexadecimal SHA-256 digest into 32 bytes.
pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim().strip_prefix("0x").unwrap_or(hex.trim());
    let b = trimmed.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Formats a `CAP_*` bitmask into a compact human-readable badge (e.g. `"FS · NET · GPU"`).
pub fn format_caps_summary(caps: u64, out: &mut [u8]) -> usize {
    const ITEMS: [(u64, &str); 12] = [
        (CAP_FS, "FS"),
        (CAP_NET, "NET"),
        (CAP_GPU, "GPU"),
        (CAP_IPC, "IPC"),
        (CAP_CAMERA, "CAM"),
        (CAP_MIC, "MIC"),
        (CAP_NFC, "NFC"),
        (CAP_DISPLAY, "GFX"),
        (CAP_INPUT, "IN"),
        (CAP_SECURITY, "SEC"),
        (CAP_PROC, "PROC"),
        (CAP_DMA, "DMA"),
    ];
    if caps == 0 {
        return copy_str_buf("SANDBOX", out);
    }
    let mut pos = 0usize;
    for &(bit, label) in &ITEMS {
        if (caps & bit) == 0 {
            continue;
        }
        let sep = if pos > 0 { " · " } else { "" };
        let need = sep.len() + label.len();
        if pos + need > out.len() {
            break;
        }
        out[pos..pos + sep.len()].copy_from_slice(sep.as_bytes());
        pos += sep.len();
        out[pos..pos + label.len()].copy_from_slice(label.as_bytes());
        pos += label.len();
    }
    for b in &mut out[pos..] {
        *b = 0;
    }
    pos
}

/// Embeds a `DinoAppMetaV1` descriptor directly into the binary's `.dinoforge.app` ELF section.
///
/// Minimal 5-line usage:
/// ```ignore
/// runtime_app_registry::declare_dinoforge_app! {
///     id: "org.dinoforge.demo",
///     name: "Demo Studio",
///     publisher: "org.dinoforge",
/// }
/// ```
///
/// Full usage supports `category`, `publisher_pubkey_sha256`, `icon_builtin_id`,
/// `accent_rgba`, `flags`, `services`, and `caps`.
#[macro_export]
macro_rules! declare_dinoforge_app {
    (
        id: $id:expr,
        name: $name:expr,
        publisher: $publisher:expr
        $(, category: $category:expr)?
        $(, publisher_pubkey_sha256: $pubkey:expr)?
        $(, icon_builtin_id: $icon:expr)?
        $(, accent_rgba: $accent:expr)?
        $(, flags: $flags:expr)?
        $(, services: $services:expr)?
        $(, caps: $caps:expr)?
        $(,)?
    ) => {
        #[used]
        #[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".dinoforge.app"))]
        #[cfg_attr(target_vendor = "apple", unsafe(link_section = "__DATA,__dfapp"))]
        #[unsafe(no_mangle)]
        pub static DINOFORGE_APP_META: $crate::DinoAppMetaV1 = {
            #[allow(unused_mut)]
            let mut meta = $crate::DinoAppMetaV1::empty();
            meta.id = $crate::fixed_str::<32>($id);
            meta.display_name = $crate::fixed_str::<32>($name);
            meta.publisher_id = $crate::fixed_str::<32>($publisher);
            $(meta.category = $crate::fixed_str::<16>($category);)?
            $(meta.publisher_pubkey_sha256 = $pubkey;)?
            $(meta.icon_builtin_id = $icon;)?
            $(meta.accent_rgba = $accent;)?
            $(meta.flags = $flags;)?
            $(meta.requested_services = $crate::fixed_str::<64>($services);)?
            $(meta.declared_caps = $caps;)?
            meta
        };
    };
}
