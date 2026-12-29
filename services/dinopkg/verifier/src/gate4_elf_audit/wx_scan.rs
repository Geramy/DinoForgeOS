//! ELF64 W^X program/section header validation and extended syscall opcode scanner.

use kernel_core::elf_audit::{EM_AARCH64, EM_RISCV, EM_X86_64};

use super::GATE_NUM;
use crate::events::GateDiagnostic;

pub(super) const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub(super) const ELFCLASS64: u8 = 2;
pub(super) const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PT_GNU_STACK: u32 = 0x6474_E551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHF_WRITE: u64 = 0x1;
const SHF_EXECINSTR: u64 = 0x4;

#[derive(Default)]
pub(super) struct ExtendedSyscalls {
    pub(super) has_fs_flock: bool,
    pub(super) has_fs_link: bool,
    pub(super) has_sysconfig_apply: bool,
    pub(super) has_fs_ioctl: bool,
}

pub(super) fn check_program_headers_wx(
    path: &str,
    elf: &[u8],
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    let e_phoff = read_u64_le(elf, 32).unwrap_or(0) as usize;
    let e_phentsize = read_u16_le(elf, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(elf, 56).unwrap_or(0) as usize;

    if e_phentsize < 56 || e_phnum == 0 {
        diagnostics.push(GateDiagnostic::error(
            GATE_NUM,
            path,
            1,
            "G4_NO_PHDRS",
            "ELF64 binary has no valid program headers",
        ));
        return;
    }

    for i in 0..e_phnum.min(64) {
        let Some(ph) = e_phoff.checked_add(i * e_phentsize) else {
            break;
        };
        if ph + 56 > elf.len() {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                path,
                1,
                "G4_TRUNCATED_PHDR",
                format!("program header {i} extends past end of file"),
            ));
            break;
        }
        let p_type = read_u32_le(elf, ph).unwrap_or(0);
        let p_flags = read_u32_le(elf, ph + 4).unwrap_or(0);
        let p_vaddr = read_u64_le(elf, ph + 16).unwrap_or(0);

        if p_type == PT_LOAD && (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                format!("{path}#PHDR[{i}]"),
                1,
                "G4_WX_VIOLATION",
                format!(
                    "W^X violation in PT_LOAD segment {i} at vaddr {p_vaddr:#x}: PF_W | PF_X both set (p_flags={p_flags:#x})"
                ),
            ));
        }

        if p_type == PT_GNU_STACK && (p_flags & PF_X) != 0 {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                format!("{path}#PT_GNU_STACK"),
                1,
                "G4_WX_EXEC_STACK",
                format!(
                    "W^X violation: PT_GNU_STACK has PF_X executable stack flag set (p_flags={p_flags:#x})"
                ),
            ));
        }
    }
}

pub(super) fn check_section_headers_wx(
    path: &str,
    elf: &[u8],
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    let e_shoff = read_u64_le(elf, 40).unwrap_or(0) as usize;
    let e_shentsize = read_u16_le(elf, 58).unwrap_or(0) as usize;
    let e_shnum = read_u16_le(elf, 60).unwrap_or(0) as usize;
    let e_shstrndx = read_u16_le(elf, 62).unwrap_or(0) as usize;

    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return;
    }

    let shstrtab: &[u8] = if e_shstrndx < e_shnum {
        if let Some(sh) = e_shoff.checked_add(e_shstrndx * e_shentsize)
            && sh + 64 <= elf.len()
        {
            let off = read_u64_le(elf, sh + 24).unwrap_or(0) as usize;
            let sz = read_u64_le(elf, sh + 32).unwrap_or(0) as usize;
            elf.get(off..off.saturating_add(sz).min(elf.len())).unwrap_or(&[])
        } else {
            &[]
        }
    } else {
        &[]
    };

    for i in 0..e_shnum.min(512) {
        let Some(sh) = e_shoff.checked_add(i * e_shentsize) else {
            break;
        };
        if sh + 64 > elf.len() {
            break;
        }
        let sh_name_off = read_u32_le(elf, sh).unwrap_or(0) as usize;
        let sh_flags = read_u64_le(elf, sh + 8).unwrap_or(0);
        let sh_addr = read_u64_le(elf, sh + 16).unwrap_or(0);

        if (sh_flags & (SHF_WRITE | SHF_EXECINSTR)) == (SHF_WRITE | SHF_EXECINSTR) {
            let sec_name = read_cstr(shstrtab, sh_name_off).unwrap_or("<unnamed>");
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                format!("{path}:{sec_name}"),
                1,
                "G4_WX_SECTION_VIOLATION",
                format!(
                    "W^X violation in ELF section '{sec_name}' (addr={sh_addr:#x}): SHF_WRITE | SHF_EXECINSTR both set"
                ),
            ));
        }
    }
}

pub(super) fn scan_extended_syscalls(elf: &[u8], e_machine: u16) -> ExtendedSyscalls {
    let mut ext = ExtendedSyscalls::default();
    let e_phoff = read_u64_le(elf, 32).unwrap_or(0) as usize;
    let e_phentsize = read_u16_le(elf, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(elf, 56).unwrap_or(0) as usize;
    if e_phentsize < 56 {
        return ext;
    }

    for i in 0..e_phnum.min(32) {
        let Some(ph) = e_phoff.checked_add(i * e_phentsize) else {
            break;
        };
        if ph + 56 > elf.len() {
            break;
        }
        let p_type = read_u32_le(elf, ph).unwrap_or(0);
        let p_flags = read_u32_le(elf, ph + 4).unwrap_or(0);
        let p_offset = read_u64_le(elf, ph + 8).unwrap_or(0) as usize;
        let p_filesz = read_u64_le(elf, ph + 32).unwrap_or(0) as usize;
        if p_type != PT_LOAD || (p_flags & PF_X) == 0 {
            continue;
        }
        let Some(seg) = elf.get(p_offset..p_offset.saturating_add(p_filesz).min(elf.len())) else {
            continue;
        };

        let mut record_nr = |nr: u64| match nr {
            128 => ext.has_fs_flock = true,
            129 => ext.has_fs_link = true,
            130 => ext.has_sysconfig_apply = true,
            132 => ext.has_fs_ioctl = true,
            _ => {}
        };

        match e_machine {
            EM_X86_64 => {
                let mut pos = 0usize;
                while pos + 1 < seg.len() {
                    if seg[pos] == 0x0F && seg[pos + 1] == 0x05 {
                        let start = pos.saturating_sub(32);
                        for j in start..pos {
                            // `B8 <imm32>` (`mov eax, imm32`)
                            if j + 5 <= pos && seg[j] == 0xB8 {
                                let imm = u32::from_le_bytes([
                                    seg[j + 1],
                                    seg[j + 2],
                                    seg[j + 3],
                                    seg[j + 4],
                                ]);
                                record_nr(imm as u64);
                            }
                            // `48 C7 C0 <imm32>` (`mov rax, imm32`)
                            if j + 7 <= pos
                                && seg[j] == 0x48
                                && seg[j + 1] == 0xC7
                                && seg[j + 2] == 0xC0
                            {
                                let imm = u32::from_le_bytes([
                                    seg[j + 3],
                                    seg[j + 4],
                                    seg[j + 5],
                                    seg[j + 6],
                                ]);
                                record_nr(imm as u64);
                            }
                        }
                        pos += 2;
                    } else {
                        pos += 1;
                    }
                }
            }
            EM_AARCH64 => {
                let mut pos = 0usize;
                while pos + 4 <= seg.len() {
                    let word = u32::from_le_bytes([
                        seg[pos],
                        seg[pos + 1],
                        seg[pos + 2],
                        seg[pos + 3],
                    ]);
                    if word == 0xD400_0001 {
                        let start = pos.saturating_sub(32);
                        let mut j = start;
                        while j + 4 <= pos {
                            let prev = u32::from_le_bytes([
                                seg[j],
                                seg[j + 1],
                                seg[j + 2],
                                seg[j + 3],
                            ]);
                            if (prev & 0x7FE0_001F) == 0x5280_0008 {
                                let imm16 = (prev >> 5) & 0xFFFF;
                                record_nr(imm16 as u64);
                            }
                            j += 4;
                        }
                    }
                    pos += 4;
                }
            }
            EM_RISCV => {
                let mut pos = 0usize;
                while pos + 4 <= seg.len() {
                    let word = u32::from_le_bytes([
                        seg[pos],
                        seg[pos + 1],
                        seg[pos + 2],
                        seg[pos + 3],
                    ]);
                    if word == 0x0000_0073 {
                        let start = pos.saturating_sub(32);
                        let mut j = start;
                        while j + 4 <= pos {
                            let prev = u32::from_le_bytes([
                                seg[j],
                                seg[j + 1],
                                seg[j + 2],
                                seg[j + 3],
                            ]);
                            if (prev & 0x000F_FFFF) == 0x0000_0893 {
                                let imm = (prev >> 20) & 0xFFF;
                                record_nr(imm as u64);
                            }
                            j += 4;
                        }
                    }
                    pos += 4;
                }
            }
            _ => {}
        }
    }

    ext
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_cstr(strtab: &[u8], off: usize) -> Option<&str> {
    let slice = strtab.get(off..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(&slice[..end]).ok()
}
