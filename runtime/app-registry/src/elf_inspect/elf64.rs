//! ELF64 section-header parser and `.dinoforge.app` / `.dinoforge.icon` extractor.

use crate::spec::{
    DinoAppMetaV1, DinoIconHeaderV1, SECTION_APP_ICON, SECTION_APP_META, copy_str_buf,
    is_nonzero_key, parse_cstr_field,
};

use super::audit::{scan_string_hints, scan_syscalls_for_machine};
use super::model::DiscoveredApp;

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_PROGBITS: u32 = 1;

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
        } else if (sec.sh_flags & SHF_EXECINSTR) != 0 {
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
