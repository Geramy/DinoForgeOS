//! ELF64 W^X, architecture, and `.dinoforge.app` capability static check helpers.

use dinopkg_core::{
    CAP_CAMERA, CAP_DISPLAY, CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_MIC, CAP_NET,
    CAP_NFC, CAP_PROC, CAP_SECURITY, PackageArch, PackageManifest,
};
use runtime_app_registry::inspect_elf_app;
use serde::Serialize;

use crate::error::{CliError, Result};

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const SHF_WRITE: u64 = 0x1;
const SHF_EXECINSTR: u64 = 0x4;

#[derive(Debug, Clone, Serialize)]
pub struct BinaryCheckReport {
    pub path: String,
    pub is_elf64: bool,
    pub arch: Option<String>,
    pub wx_ok: bool,
    pub declared_caps: u64,
    pub audited_caps: u64,
    pub elf_meta_caps: u64,
}

pub fn check_binary_bytes(
    manifest: &PackageManifest,
    implied_caps: u64,
    rel_path: &str,
    bytes: &[u8],
) -> Result<BinaryCheckReport> {
    if bytes.len() < 64 || bytes[0..4] != ELF_MAGIC {
        // Script or non-ELF entrypoint (e.g. Python `app.py`).
        return Ok(BinaryCheckReport {
            path: rel_path.to_owned(),
            is_elf64: false,
            arch: None,
            wx_ok: true,
            declared_caps: implied_caps,
            audited_caps: 0,
            elf_meta_caps: 0,
        });
    }

    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(CliError::CheckFailed(format!(
            "binary '{rel_path}' must be little-endian ELF64"
        )));
    }

    let e_machine = read_u16_le(bytes, 18)
        .ok_or_else(|| CliError::CheckFailed(format!("truncated ELF64 header in '{rel_path}'")))?;

    let elf_arch = match e_machine {
        EM_AARCH64 => Some(PackageArch::Aarch64),
        EM_X86_64 => Some(PackageArch::X86_64),
        _ => None,
    };

    match (manifest.arch, elf_arch) {
        (PackageArch::Aarch64, Some(PackageArch::X86_64)) => {
            return Err(CliError::CheckFailed(format!(
                "binary '{rel_path}' is x86_64 ELF64, but Package.toml declares arch = \"aarch64\""
            )));
        }
        (PackageArch::X86_64, Some(PackageArch::Aarch64)) => {
            return Err(CliError::CheckFailed(format!(
                "binary '{rel_path}' is aarch64 ELF64, but Package.toml declares arch = \"x86_64\""
            )));
        }
        (PackageArch::Aarch64 | PackageArch::X86_64, None) => {
            return Err(CliError::CheckFailed(format!(
                "binary '{rel_path}' has unsupported ELF e_machine={e_machine} for arch = \"{}\"",
                manifest.arch.as_str()
            )));
        }
        _ => {}
    }

    verify_elf64_wx(rel_path, bytes)?;

    let inspected = inspect_elf_app(bytes, rel_path);
    let missing_audited = inspected.audited_caps & !implied_caps;
    if missing_audited != 0 {
        return Err(CliError::CheckFailed(format!(
            "capability mismatch in '{rel_path}': binary uses undeclared capabilities [{}] missing from Package.toml [permissions]",
            format_cap_names(missing_audited)
        )));
    }

    if inspected.has_elf_meta {
        let missing_meta = inspected.declared_caps & !implied_caps;
        if missing_meta != 0 {
            return Err(CliError::CheckFailed(format!(
                "capability mismatch in '{rel_path}': .dinoforge.app requests [{}] missing from Package.toml [permissions]",
                format_cap_names(missing_meta)
            )));
        }
    }

    Ok(BinaryCheckReport {
        path: rel_path.to_owned(),
        is_elf64: true,
        arch: elf_arch.map(|a| a.as_str().to_owned()),
        wx_ok: true,
        declared_caps: implied_caps,
        audited_caps: inspected.audited_caps,
        elf_meta_caps: inspected.declared_caps,
    })
}

fn verify_elf64_wx(rel_path: &str, bytes: &[u8]) -> Result<()> {
    let e_phoff = usize::try_from(read_u64_le(bytes, 32).unwrap_or(0)).unwrap_or(0);
    let e_phentsize = read_u16_le(bytes, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(bytes, 56).unwrap_or(0) as usize;

    if e_phoff != 0 && e_phnum > 0 {
        if e_phentsize < 56 {
            return Err(CliError::CheckFailed(format!(
                "invalid ELF64 e_phentsize={e_phentsize} in '{rel_path}'"
            )));
        }
        let ph_end = e_phoff
            .checked_add(e_phnum.saturating_mul(e_phentsize))
            .ok_or_else(|| CliError::CheckFailed(format!("ELF64 phdr overflow in '{rel_path}'")))?;
        if ph_end > bytes.len() {
            return Err(CliError::CheckFailed(format!(
                "truncated ELF64 program header table in '{rel_path}'"
            )));
        }
        for idx in 0..e_phnum {
            let off = e_phoff + idx * e_phentsize;
            let p_type = read_u32_le(bytes, off).unwrap_or(0);
            let p_flags = read_u32_le(bytes, off + 4).unwrap_or(0);
            if p_type == PT_LOAD && (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                return Err(CliError::CheckFailed(format!(
                    "W^X violation in '{rel_path}': PT_LOAD segment #{idx} has both PF_W and PF_X (flags={p_flags:#x})"
                )));
            }
        }
    }

    let e_shoff = usize::try_from(read_u64_le(bytes, 40).unwrap_or(0)).unwrap_or(0);
    let e_shentsize = read_u16_le(bytes, 58).unwrap_or(0) as usize;
    let e_shnum = read_u16_le(bytes, 60).unwrap_or(0) as usize;
    if e_shoff != 0 && e_shnum > 0 && e_shentsize >= 64 {
        let sh_end = e_shoff
            .checked_add(e_shnum.saturating_mul(e_shentsize))
            .unwrap_or(usize::MAX);
        if sh_end <= bytes.len() {
            for idx in 0..e_shnum {
                let off = e_shoff + idx * e_shentsize;
                let sh_flags = read_u64_le(bytes, off + 8).unwrap_or(0);
                if (sh_flags & SHF_WRITE) != 0 && (sh_flags & SHF_EXECINSTR) != 0 {
                    return Err(CliError::CheckFailed(format!(
                        "W^X violation in '{rel_path}': ELF section #{idx} has both SHF_WRITE and SHF_EXECINSTR"
                    )));
                }
            }
        }
    }

    Ok(())
}

pub fn format_cap_names(mask: u64) -> String {
    const TABLE: [(u64, &str); 12] = [
        (CAP_FS, "CAP_FS"),
        (CAP_NET, "CAP_NET"),
        (CAP_GPU, "CAP_GPU"),
        (CAP_IPC, "CAP_IPC"),
        (CAP_CAMERA, "CAP_CAMERA"),
        (CAP_MIC, "CAP_MIC"),
        (CAP_NFC, "CAP_NFC"),
        (CAP_DISPLAY, "CAP_DISPLAY"),
        (CAP_INPUT, "CAP_INPUT"),
        (CAP_SECURITY, "CAP_SECURITY"),
        (CAP_PROC, "CAP_PROC"),
        (CAP_DMA, "CAP_DMA"),
    ];
    let mut names = Vec::new();
    for &(bit, name) in &TABLE {
        if (mask & bit) != 0 {
            names.push(name);
        }
    }
    if names.is_empty() {
        format!("{mask:#x}")
    } else {
        names.join(", ")
    }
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
