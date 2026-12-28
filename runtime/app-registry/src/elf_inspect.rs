//! Platform-independent ELF64 section-header inspector & static capability auditor.
//!
//! Safely parses ELF64 headers (`e_shoff`/`e_shentsize`/`e_shnum`/`e_shstrndx`), extracts
//! `.dinoforge.app` (`DinoAppMetaV1`) and `.dinoforge.icon` (`DinoIconHeaderV1`), and
//! statically scans executable & read-only sections for capability hints and DinoForgeOS
//! syscall patterns (`x86_64`, `aarch64`, and `riscv64`) without executing the binary.

use crate::manifest_parse::SandboxRules;
use crate::spec::{
    APP_FLAG_HEADLESS_SERVICE, APP_FLAG_HIDE_LAUNCHER, APP_FLAG_PIN_DOCK, CAP_CAMERA, CAP_DISPLAY,
    CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_MIC, CAP_NET, CAP_NFC, CAP_PROC,
    CAP_SECURITY, DinoAppMetaV1, DinoIconHeaderV1, SECTION_APP_ICON, SECTION_APP_META,
    copy_str_buf, is_nonzero_key, parse_cstr_field,
};

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_PROGBITS: u32 = 1;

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

#[derive(Clone, Copy)]
struct Elf64Header {
    e_machine: u16,
    e_shoff: usize,
    e_shentsize: usize,
    e_shnum: usize,
    e_shstrndx: usize,
}

#[derive(Clone, Copy)]
struct Elf64Section {
    sh_name: usize,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: usize,
    sh_size: usize,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_elf64_header(bytes: &[u8]) -> Option<Elf64Header> {
    if bytes.len() < 64 {
        return None;
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return None;
    }
    let e_machine = read_u16_le(bytes, 18)?;
    let e_shoff = usize::try_from(read_u64_le(bytes, 40)?).ok()?;
    let e_shentsize = read_u16_le(bytes, 58)? as usize;
    let e_shnum = read_u16_le(bytes, 60)? as usize;
    let e_shstrndx = read_u16_le(bytes, 62)? as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    let table_bytes = e_shnum.checked_mul(e_shentsize)?;
    let table_end = e_shoff.checked_add(table_bytes)?;
    if table_end > bytes.len() {
        return None;
    }
    Some(Elf64Header {
        e_machine,
        e_shoff,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    })
}

fn parse_section_header(bytes: &[u8], hdr: &Elf64Header, idx: usize) -> Option<Elf64Section> {
    if idx >= hdr.e_shnum {
        return None;
    }
    let off = hdr.e_shoff.checked_add(idx.checked_mul(hdr.e_shentsize)?)?;
    let sh_name = read_u32_le(bytes, off)? as usize;
    let sh_type = read_u32_le(bytes, off + 4)?;
    let sh_flags = read_u64_le(bytes, off + 8)?;
    let sh_offset = usize::try_from(read_u64_le(bytes, off + 24)?).ok()?;
    let sh_size = usize::try_from(read_u64_le(bytes, off + 32)?).ok()?;
    Some(Elf64Section {
        sh_name,
        sh_type,
        sh_flags,
        sh_offset,
        sh_size,
    })
}

fn section_bytes<'a>(bytes: &'a [u8], sec: &Elf64Section) -> Option<&'a [u8]> {
    let end = sec.sh_offset.checked_add(sec.sh_size)?;
    bytes.get(sec.sh_offset..end)
}

fn section_name<'a>(shstrtab: &'a [u8], name_off: usize) -> &'a str {
    let Some(tail) = shstrtab.get(name_off..) else {
        return "";
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    core::str::from_utf8(&tail[..end]).unwrap_or("")
}

/// Extracts `DinoAppMetaV1` directly from an ELF64 image's `.dinoforge.app` section, if present.
pub fn parse_elf_meta(elf_bytes: &[u8]) -> Option<DinoAppMetaV1> {
    let hdr = parse_elf64_header(elf_bytes)?;
    let shstr_sec = parse_section_header(elf_bytes, &hdr, hdr.e_shstrndx)?;
    let shstrtab = section_bytes(elf_bytes, &shstr_sec)?;
    for idx in 0..hdr.e_shnum {
        let Some(sec) = parse_section_header(elf_bytes, &hdr, idx) else {
            continue;
        };
        if section_name(shstrtab, sec.sh_name) == SECTION_APP_META {
            let data = section_bytes(elf_bytes, &sec)?;
            return DinoAppMetaV1::from_le_bytes(data);
        }
    }
    None
}

/// Extracts `DinoIconHeaderV1` and its validated RGBA8888 pixel slice from `.dinoforge.icon`.
pub fn parse_elf_icon_header(elf_bytes: &[u8]) -> Option<(DinoIconHeaderV1, &[u8])> {
    let hdr = parse_elf64_header(elf_bytes)?;
    let shstr_sec = parse_section_header(elf_bytes, &hdr, hdr.e_shstrndx)?;
    let shstrtab = section_bytes(elf_bytes, &shstr_sec)?;
    for idx in 0..hdr.e_shnum {
        let Some(sec) = parse_section_header(elf_bytes, &hdr, idx) else {
            continue;
        };
        if section_name(shstrtab, sec.sh_name) == SECTION_APP_ICON {
            let data = section_bytes(elf_bytes, &sec)?;
            let icon = DinoIconHeaderV1::from_le_bytes(data)?;
            let pixel_bytes = (icon.width as usize)
                .checked_mul(icon.height as usize)?
                .checked_mul(4)?;
            let pixels = data.get(12..12usize.checked_add(pixel_bytes)?)?;
            return Some((icon, pixels));
        }
    }
    None
}

/// Inspects an ELF64 binary image, parsing `.dinoforge.app`, `.dinoforge.icon`, and statically
/// auditing executable/read-only sections for capability hints & DinoForgeOS syscall patterns.
pub fn inspect_elf_app(elf_bytes: &[u8], exec_path: &str) -> DiscoveredApp {
    let mut app = DiscoveredApp::from_exec_path_fallback(exec_path);

    let Some(hdr) = parse_elf64_header(elf_bytes) else {
        // Non-ELF or truncated image: still scan raw bytes for string capability hints.
        app.audited_caps = scan_string_hints(elf_bytes);
        app.effective_caps = app.audited_caps;
        return app;
    };

    let Some(shstr_sec) = parse_section_header(elf_bytes, &hdr, hdr.e_shstrndx) else {
        return app;
    };
    let Some(shstrtab) = section_bytes(elf_bytes, &shstr_sec) else {
        return app;
    };

    let mut audited = 0u64;

    for idx in 0..hdr.e_shnum {
        let Some(sec) = parse_section_header(elf_bytes, &hdr, idx) else {
            continue;
        };
        let name = section_name(shstrtab, sec.sh_name);
        let Some(data) = section_bytes(elf_bytes, &sec) else {
            continue;
        };

        if name == SECTION_APP_META {
            if let Some(meta) = DinoAppMetaV1::from_le_bytes(data) {
                apply_elf_meta(&mut app, &meta);
            }
        } else if name == SECTION_APP_ICON {
            if let Some(icon) = DinoIconHeaderV1::from_le_bytes(data) {
                let need = (icon.width as usize)
                    .saturating_mul(icon.height as usize)
                    .saturating_mul(4);
                if data.len() >= 12usize.saturating_add(need) {
                    app.has_embedded_icon = true;
                    app.icon_width = icon.width;
                    app.icon_height = icon.height;
                    app.icon_section_offset = sec.sh_offset;
                    app.icon_section_size = sec.sh_size;
                }
            }
        } else {
            if (sec.sh_flags & SHF_EXECINSTR) != 0 {
                audited |= scan_syscalls_for_machine(hdr.e_machine, data);
                audited |= scan_string_hints(data);
            } else if sec.sh_type == SHT_PROGBITS
                && (name == ".rodata"
                    || name.starts_with(".rodata.")
                    || name == ".data"
                    || name == ".text")
            {
                audited |= scan_string_hints(data);
            }
        }
    }

    app.audited_caps = audited;
    app.effective_caps = app.declared_caps | app.audited_caps;
    app
}

fn apply_elf_meta(app: &mut DiscoveredApp, meta: &DinoAppMetaV1) {
    app.has_elf_meta = true;
    app.flags = meta.flags;
    let id = parse_cstr_field(&meta.id);
    if !id.is_empty() {
        app.id_len = copy_str_buf(id, &mut app.id);
    }
    let title = parse_cstr_field(&meta.display_name);
    if !title.is_empty() {
        app.display_name_len = copy_str_buf(title, &mut app.display_name);
    }
    let cat = parse_cstr_field(&meta.category);
    if !cat.is_empty() {
        app.category_len = copy_str_buf(cat, &mut app.category);
    }
    let publisher = parse_cstr_field(&meta.publisher_id);
    if !publisher.is_empty() {
        app.publisher_id_len = copy_str_buf(publisher, &mut app.publisher_id);
    }
    if is_nonzero_key(&meta.publisher_pubkey_sha256) {
        app.publisher_pubkey_sha256 = meta.publisher_pubkey_sha256;
    }
    if meta.icon_builtin_id != 0 {
        app.icon_builtin_id = meta.icon_builtin_id;
    }
    if meta.accent_rgba != 0 {
        app.accent_rgba = meta.accent_rgba;
    }
    let services = parse_cstr_field(&meta.requested_services);
    if !services.is_empty() {
        app.requested_services_len = copy_str_buf(services, &mut app.requested_services);
    }
    app.declared_caps = meta.declared_caps;
}

/// Maps a DinoForgeOS `SyscallNr` number to the corresponding static capability bit.
const fn syscall_nr_to_cap(nr: u32) -> u64 {
    match nr {
        3 | 15 | 27 => CAP_PROC,
        19..=22 | 84 => CAP_DMA,
        32..=38 => CAP_IPC,
        48..=62 => CAP_FS,
        64..=67 => CAP_GPU,
        80..=83 | 85..=91 => CAP_NET,
        96..=98 => CAP_DISPLAY,
        99 => CAP_INPUT,
        100..=106 => CAP_SECURITY,
        _ => 0,
    }
}

/// ISA-agnostic bytecode scanner for DinoForgeOS syscall instruction sequences
/// (`x86_64`, `aarch64`, and `riscv64`) with zero `#[cfg(target_arch)]`.
fn scan_syscalls_for_machine(e_machine: u16, code: &[u8]) -> u64 {
    match e_machine {
        EM_X86_64 => scan_x86_64_syscalls(code),
        EM_AARCH64 => scan_aarch64_syscalls(code),
        EM_RISCV => scan_riscv_syscalls(code),
        _ => 0,
    }
}

fn scan_x86_64_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 2 <= code.len() {
        // `mov eax, imm32` (0xB8 imm32) followed within 24 bytes by `syscall` (0x0F 0x05)
        if code[i] == 0xB8 && i + 5 <= code.len() {
            let nr = u32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
            if nr <= 128 && has_x86_syscall_within(code, i + 5, 24) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        // `mov rax, imm32` (0x48 0xC7 0xC0 imm32) followed within 24 bytes by `syscall`
        if i + 7 <= code.len() && code[i] == 0x48 && code[i + 1] == 0xC7 && code[i + 2] == 0xC0 {
            let nr = u32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
            if nr <= 128 && has_x86_syscall_within(code, i + 7, 24) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 1;
    }
    caps
}

fn has_x86_syscall_within(code: &[u8], start: usize, window: usize) -> bool {
    let end = start.saturating_add(window).min(code.len());
    let mut j = start;
    while j + 1 < end {
        if code[j] == 0x0F && code[j + 1] == 0x05 {
            return true;
        }
        j += 1;
    }
    false
}

fn scan_aarch64_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        // `movz x8, #imm16` (0xD280_0008 | (imm16 << 5)) or `movz w8, #imm16` (0x5280_0008 | (imm16 << 5))
        if (insn & 0x7FE0_001F) == 0x5280_0008 {
            let nr = (insn >> 5) & 0xFFFF;
            if nr <= 128 && has_aarch64_svc_within(code, i + 4, 8) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 4;
    }
    caps
}

fn has_aarch64_svc_within(code: &[u8], start: usize, insns: usize) -> bool {
    let end = start.saturating_add(insns * 4).min(code.len());
    let mut j = start;
    while j + 4 <= end {
        let insn = u32::from_le_bytes([code[j], code[j + 1], code[j + 2], code[j + 3]]);
        if insn == 0xD400_0001 {
            return true;
        }
        j += 4;
    }
    false
}

fn scan_riscv_syscalls(code: &[u8]) -> u64 {
    let mut caps = 0u64;
    let mut i = 0usize;
    while i + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        // `addi a7 (x17), x0, imm12`: opcode=0x13, rd=17, funct3=0, rs1=0 => mask 0x000F_FFFF == 0x0000_0893
        if (insn & 0x000F_FFFF) == 0x0000_0893 {
            let nr = (insn >> 20) & 0xFFF;
            if nr <= 128 && has_riscv_ecall_within(code, i + 4, 8) {
                caps |= syscall_nr_to_cap(nr);
            }
        }
        i += 4;
    }
    caps
}

fn has_riscv_ecall_within(code: &[u8], start: usize, insns: usize) -> bool {
    let end = start.saturating_add(insns * 4).min(code.len());
    let mut j = start;
    while j + 4 <= end {
        let insn = u32::from_le_bytes([code[j], code[j + 1], code[j + 2], code[j + 3]]);
        if insn == 0x0000_0073 {
            return true;
        }
        j += 4;
    }
    false
}

/// Scans section bytes for explicit capability markers and device/service strings.
fn scan_string_hints(data: &[u8]) -> u64 {
    const HINTS: [(&[u8], u64); 19] = [
        (b"CAP_FS", CAP_FS),
        (b"CAP_NET", CAP_NET),
        (b"CAP_GPU", CAP_GPU),
        (b"CAP_IPC", CAP_IPC),
        (b"CAP_CAMERA", CAP_CAMERA),
        (b"CAP_MIC", CAP_MIC),
        (b"CAP_NFC", CAP_NFC),
        (b"/dev/camera", CAP_CAMERA),
        (b"/dev/cam", CAP_CAMERA),
        (b"/dev/mic", CAP_MIC),
        (b"/dev/audio", CAP_MIC),
        (b"/dev/nfc", CAP_NFC),
        (b"/dev/gpu", CAP_GPU),
        (b"/sys/loom", CAP_GPU),
        (b"tcp://", CAP_NET),
        (b"https://", CAP_NET),
        (b"http://", CAP_NET),
        (b"/services/ipc", CAP_IPC),
        (b"config/", CAP_FS),
    ];
    let mut caps = 0u64;
    for &(needle, bit) in &HINTS {
        if (caps & bit) == 0 && contains_subslice(data, needle) {
            caps |= bit;
        }
    }
    caps
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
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
