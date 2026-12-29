use alloc::string::String;

use crate::elf64::{Elf64Error, Elf64Machine, Elf64Phdr, PAGE_SIZE, align_down};

// AArch64 ELF64 relocation types (`EM_AARCH64 = 183`).
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_TLS_DTPMOD: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL: u32 = 1029;
pub const R_AARCH64_TLS_TPREL: u32 = 1030;
pub const R_AARCH64_TLSDESC: u32 = 1031;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// x86_64 ELF64 relocation types (`EM_X86_64 = 62`).
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_DTPMOD64: u32 = 16;
pub const R_X86_64_DTPOFF64: u32 = 17;
pub const R_X86_64_TPOFF64: u32 = 18;
pub const R_X86_64_IRELATIVE: u32 = 37;

/// Resolved Thread-Local Storage module binding for `TLS_DTPMOD` / `TLS_DTPREL` / `TLS_TPREL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRelocBinding {
    /// Dynamic TLS module ID (1-based).
    pub mod_id: u64,
    /// Symbol offset within the module's TLS block (`st_value`).
    pub sym_offset: u64,
    /// Static TLS offset relative to the hardware thread pointer (`TP`).
    pub static_tp_offset: i64,
}

/// Static-dispatch symbol resolver trait (monomorphized; zero `dyn` overhead).
pub trait SymbolResolver {
    /// Resolves `name` to its runtime virtual address in the active DSO graph.
    fn resolve(&mut self, name: &str) -> Option<u64>;

    /// Resolves a TLS relocation binding (`name == None` for module-local `sym_index == 0`).
    fn resolve_tls(&mut self, _name: Option<&str>) -> Option<TlsRelocBinding> {
        None
    }

    /// Optional resolver callback pointer stored in slot+0 of `R_AARCH64_TLSDESC`.
    fn tlsdesc_resolver_addr(&self) -> u64 {
        0
    }
}

/// Errors produced while decoding or applying ELF64 relocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelocError {
    /// Underlying ELF64 metadata error.
    Elf(Elf64Error),
    /// `DT_RELR` table is malformed.
    InvalidRelrTable,
    /// `DT_RELA` or `DT_JMPREL` table size/stride is malformed or out of bounds.
    InvalidRelaTable,
    /// Relocation target offset falls outside the mapped writable image bounds.
    OutOfBoundsTarget(u64),
    /// Relocation attempted to patch a read-only (`.text`/`.rodata`) segment.
    WriteToReadOnlyTarget(u64),
    /// Unsupported relocation type for the DSO's `Elf64Machine`.
    UnsupportedRelocType { machine: Elf64Machine, r_type: u32 },
    /// Non-weak symbol could not be resolved in the DSO dependency graph.
    UnresolvedSymbol(String),
    /// Address calculation overflowed 64-bit arithmetic.
    Overflow,
}

impl From<Elf64Error> for RelocError {
    #[inline]
    fn from(err: Elf64Error) -> Self {
        Self::Elf(err)
    }
}

/// Computed `PT_GNU_RELRO` protection range for a loaded DSO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelroRange {
    pub raw_start: u64,
    pub raw_end: u64,
    pub page_start: u64,
    pub page_end: u64,
}

impl RelroRange {
    /// Builds a `RelroRange` from a `PT_GNU_RELRO` program header and runtime `load_bias`.
    pub fn from_phdr(phdr: Elf64Phdr, load_bias: u64) -> Result<Self, RelocError> {
        let raw_start = load_bias
            .checked_add(phdr.p_vaddr)
            .ok_or(RelocError::Overflow)?;
        let raw_end = raw_start
            .checked_add(phdr.p_memsz)
            .ok_or(RelocError::Overflow)?;
        let page_start = align_down(raw_start, PAGE_SIZE);
        let page_end = align_down(raw_end, PAGE_SIZE);
        Ok(Self {
            raw_start,
            raw_end,
            page_start,
            page_end,
        })
    }

    /// Number of 4 KiB pages protected read-only after eager relocation.
    #[inline]
    pub const fn page_count(&self) -> u64 {
        if self.page_end > self.page_start {
            (self.page_end - self.page_start) / PAGE_SIZE
        } else {
            0
        }
    }

    /// Returns `true` if `runtime_vaddr` lies within the locked RELRO page range.
    #[inline]
    pub const fn contains_runtime_vaddr(&self, runtime_vaddr: u64) -> bool {
        runtime_vaddr >= self.page_start && runtime_vaddr < self.page_end
    }
}

/// Summary of relocations applied to a single DSO.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelocReport {
    pub relr_applied: u64,
    pub rela_applied: u64,
    pub jmprel_applied: u64,
    pub tls_relocations: u64,
    pub relro: Option<RelroRange>,
}

impl RelocReport {
    /// Total number of relocations applied across `DT_RELR`, `DT_RELA`, and `DT_JMPREL`.
    #[inline]
    pub const fn total(&self) -> u64 {
        self.relr_applied + self.rela_applied + self.jmprel_applied
    }
}

/// Writable target abstraction for relocation patching with strict W^X enforcement.
pub trait RelocTarget {
    fn read_u64_vaddr(&self, vaddr: u64) -> Result<u64, RelocError>;
    fn write_u64_vaddr(&mut self, vaddr: u64, value: u64) -> Result<(), RelocError>;
}
