mod emit;
mod inspect;

use anyhow::{Result, bail};
use runtime_abi::sysconfig::SysConfigBlob;

pub use emit::{emit_libsysconfig_so, emit_libsysconfig_so_with_pki};
pub use inspect::inspect_libsysconfig_so;

pub const SYSCONFIG_DSO_SONAME: &str = "libsysconfig.so";
pub const SYSCONFIG_DSO_BLOB_SYMBOL: &str = "dinoforge_sysconfig_blob";
pub const SYSCONFIG_DSO_BLOB_LEN_SYMBOL: &str = "dinoforge_sysconfig_blob_len";
pub const SYSCONFIG_DSO_PKI_SYMBOL: &str = "dinoforge_sysconfig_pki_bundle";
pub const SYSCONFIG_DSO_PKI_LEN_SYMBOL: &str = "dinoforge_sysconfig_pki_bundle_len";

pub(crate) const ELFMAG: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub(crate) const ELFCLASS64: u8 = 2;
pub(crate) const ELFDATA2LSB: u8 = 1;
pub(crate) const EV_CURRENT: u8 = 1;
pub(crate) const ET_DYN: u16 = 3;
pub(crate) const EM_X86_64: u16 = 62;
pub(crate) const EM_AARCH64: u16 = 183;
pub(crate) const EM_RISCV: u16 = 243;

pub(crate) const PT_LOAD: u32 = 1;
pub(crate) const PT_DYNAMIC: u32 = 2;
pub(crate) const PT_GNU_STACK: u32 = 0x6474_e551;

pub(crate) const PF_X: u32 = 1;
pub(crate) const PF_W: u32 = 2;
pub(crate) const PF_R: u32 = 4;

pub(crate) const DT_NULL: i64 = 0;
pub(crate) const DT_SONAME: i64 = 14;
pub(crate) const DT_STRTAB: i64 = 5;
pub(crate) const DT_SYMTAB: i64 = 6;
pub(crate) const DT_STRSZ: i64 = 10;
pub(crate) const DT_GNU_HASH: i64 = 0x6fff_fef5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfTargetArch {
    AArch64,
    X86_64,
    Riscv64,
}

impl ElfTargetArch {
    pub const fn e_machine(self) -> u16 {
        match self {
            Self::AArch64 => EM_AARCH64,
            Self::X86_64 => EM_X86_64,
            Self::Riscv64 => EM_RISCV,
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aarch64" | "arm64" => Ok(Self::AArch64),
            "x86_64" | "amd64" | "x64" => Ok(Self::X86_64),
            "riscv64" => Ok(Self::Riscv64),
            other => bail!("unsupported ELF target arch '{other}' (expected aarch64|x86_64|riscv64)"),
        }
    }

    pub fn host_default() -> Self {
        match std::env::consts::ARCH {
            "aarch64" => Self::AArch64,
            "riscv64" => Self::Riscv64,
            _ => Self::X86_64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsoInspection {
    pub e_machine: u16,
    pub soname: String,
    pub load_segment_count: usize,
    pub has_writable_segment: bool,
    pub has_executable_segment: bool,
    pub blob_vaddr: u64,
    pub blob_size: u64,
    pub blob_len_vaddr: u64,
    pub blob: SysConfigBlob,
    pub pki_bundle_json: Option<Vec<u8>>,
}

pub(crate) const fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    let mut i = 0;
    while i < name.len() {
        h = h.wrapping_shl(5).wrapping_add(h).wrapping_add(name[i] as u32);
        i += 1;
    }
    h
}

pub(crate) fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn read_u64(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}
