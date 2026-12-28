//! ELF64 `DT_RELR` packed-bitmap decoder and `RELA`/`JMPREL` relocation engine.
//!
//! Dispatches statically on [`Elf64Machine`] (`EM_AARCH64` and `EM_X86_64`) with
//! zero `#[cfg(target_arch)]` conditionals and zero `dyn` trait dispatch on the
//! relocation hot path. Enforces strict bounds and W^X checks and reports exact
//! `PT_GNU_RELRO` protection ranges.

use alloc::string::String;
use alloc::vec::Vec;

use crate::elf64::{
    DynamicSection, ELF64_RELA_SIZE, ELF64_RELR_SIZE, Elf64Error, Elf64Image, Elf64Machine,
    Elf64Phdr, Elf64Rela, PAGE_SIZE, align_down,
};

// AArch64 ELF64 relocation types (`EM_AARCH64 = 183`).
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;

// x86_64 ELF64 relocation types (`EM_X86_64 = 62`).
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;

/// Static-dispatch symbol resolver trait (monomorphized; zero `dyn` overhead).
pub trait SymbolResolver {
    /// Resolves `name` to its runtime virtual address in the active DSO graph.
    fn resolve(&mut self, name: &str) -> Option<u64>;
}

/// Errors produced while decoding or applying ELF64 relocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelocError {
    /// Underlying ELF64 metadata error.
    Elf(Elf64Error),
    /// `DT_RELR` table is malformed (e.g., non-8-byte stride or bitmap before address).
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
    /// Exact runtime virtual start address (`load_bias + p_vaddr`).
    pub raw_start: u64,
    /// Exact runtime virtual end address (`load_bias + p_vaddr + p_memsz`).
    pub raw_end: u64,
    /// Page-aligned runtime start address (`align_down(raw_start, PAGE_SIZE)`).
    pub page_start: u64,
    /// Page-aligned runtime end address (`align_down(raw_end, PAGE_SIZE)`).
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
    /// Number of relative pointer updates performed by `DT_RELR`.
    pub relr_applied: u64,
    /// Number of `DT_RELA` entries applied.
    pub rela_applied: u64,
    /// Number of `DT_JMPREL` (`JUMP_SLOT`) entries eagerly bound (`DF_BIND_NOW`).
    pub jmprel_applied: u64,
    /// Computed `PT_GNU_RELRO` protection range to lock read-only after relocation.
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
///
/// Implemented statically by the loader's segment table so `RelocEngine` never
/// uses `dyn` dispatch and can patch private writable segments directly while
/// rejecting writes into shared read-only `.text`/`.rodata` VMOs.
pub trait RelocTarget {
    /// Reads a little-endian `u64` at link-time image virtual address `vaddr`.
    fn read_u64_vaddr(&self, vaddr: u64) -> Result<u64, RelocError>;
    /// Writes a little-endian `u64` at link-time image virtual address `vaddr`.
    fn write_u64_vaddr(&mut self, vaddr: u64, value: u64) -> Result<(), RelocError>;
}

/// Stateless ELF64 relocation engine supporting `DT_RELR`, `DT_RELA`, and `DT_JMPREL`
/// for both `EM_AARCH64` and `EM_X86_64`.
pub struct RelocEngine;

impl RelocEngine {
    /// Applies `DT_RELR`, `DT_RELA`, and eager `DT_JMPREL` (`DF_BIND_NOW`) relocations
    /// and computes the `PT_GNU_RELRO` protection range.
    pub fn apply_all<T, R>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        load_bias: u64,
        target: &mut T,
        resolver: &mut R,
    ) -> Result<RelocReport, RelocError>
    where
        T: RelocTarget,
        R: SymbolResolver,
    {
        let mut report = RelocReport::default();

        // 1. Compact `DT_RELR` packed-bitmap relative relocations first.
        if let Some(relr_vaddr) = dyn_sec.relr
            && dyn_sec.relrsz > 0
        {
            if dyn_sec.relrent != ELF64_RELR_SIZE as u64
                || !dyn_sec.relrsz.is_multiple_of(ELF64_RELR_SIZE as u64)
            {
                return Err(RelocError::InvalidRelrTable);
            }
            let relr_len =
                usize::try_from(dyn_sec.relrsz).map_err(|_| RelocError::InvalidRelrTable)?;
            let relr_bytes = image
                .slice_at_vaddr(relr_vaddr, relr_len)
                .ok_or(RelocError::InvalidRelrTable)?;
            report.relr_applied = Self::apply_relr(relr_bytes, load_bias, target)?;
        }

        // 2. General `DT_RELA` relocations (`RELATIVE`, `ABS64`/`64`, `GLOB_DAT`, etc.).
        if let Some(rela_vaddr) = dyn_sec.rela
            && dyn_sec.relasz > 0
        {
            report.rela_applied = Self::apply_rela_table(
                image,
                dyn_sec,
                rela_vaddr,
                dyn_sec.relasz,
                dyn_sec.relaent,
                load_bias,
                target,
                resolver,
            )?;
        }

        // 3. Eager PLT/GOT binding (`DT_JMPREL` — always bound now for zero lazy-PLT overhead).
        if let Some(jmprel_vaddr) = dyn_sec.jmprel
            && dyn_sec.pltrelsz > 0
        {
            report.jmprel_applied = Self::apply_rela_table(
                image,
                dyn_sec,
                jmprel_vaddr,
                dyn_sec.pltrelsz,
                ELF64_RELA_SIZE as u64,
                load_bias,
                target,
                resolver,
            )?;
        }

        // 4. Report `PT_GNU_RELRO` range so caller locks GOT/RELRO pages read-only.
        if let Some(relro_phdr) = image.relro_phdr() {
            report.relro = Some(RelroRange::from_phdr(relro_phdr, load_bias)?);
        }

        Ok(report)
    }

    /// Decodes a `DT_RELR` table and rebases all encoded 64-bit slots by `load_bias`.
    ///
    /// Uses hardware `trailing_zeros()` bit-scanning over 63-bit bitmaps to skip
    /// zero runs in O(popcount) time.
    pub fn apply_relr<T: RelocTarget>(
        relr_bytes: &[u8],
        load_bias: u64,
        target: &mut T,
    ) -> Result<u64, RelocError> {
        let (chunks, remainder) = relr_bytes.as_chunks::<ELF64_RELR_SIZE>();
        if !remainder.is_empty() {
            return Err(RelocError::InvalidRelrTable);
        }

        let mut count = 0u64;
        let mut where_addr: Option<u64> = None;

        for chunk in chunks {
            let entry = u64::from_le_bytes(*chunk);
            if (entry & 1) == 0 {
                // Even entry: direct relative vaddr of a single pointer slot.
                let cur = target.read_u64_vaddr(entry)?;
                target.write_u64_vaddr(entry, cur.wrapping_add(load_bias))?;
                count += 1;
                where_addr = Some(entry.checked_add(8).ok_or(RelocError::Overflow)?);
            } else {
                // Odd entry: 63-bit bitmap covering [where_addr, where_addr + 63 * 8).
                let base = where_addr.ok_or(RelocError::InvalidRelrTable)?;
                let mut bitmap = entry >> 1;
                while bitmap != 0 {
                    let bit = bitmap.trailing_zeros() as u64;
                    let slot_vaddr = base
                        .checked_add(bit.checked_mul(8).ok_or(RelocError::Overflow)?)
                        .ok_or(RelocError::Overflow)?;
                    let cur = target.read_u64_vaddr(slot_vaddr)?;
                    target.write_u64_vaddr(slot_vaddr, cur.wrapping_add(load_bias))?;
                    count += 1;
                    bitmap &= bitmap - 1;
                }
                where_addr = Some(base.checked_add(63 * 8).ok_or(RelocError::Overflow)?);
            }
        }

        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_rela_table<T, R>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        table_vaddr: u64,
        table_size: u64,
        entry_size: u64,
        load_bias: u64,
        target: &mut T,
        resolver: &mut R,
    ) -> Result<u64, RelocError>
    where
        T: RelocTarget,
        R: SymbolResolver,
    {
        if entry_size < ELF64_RELA_SIZE as u64 || !table_size.is_multiple_of(entry_size) {
            return Err(RelocError::InvalidRelaTable);
        }
        let byte_len = usize::try_from(table_size).map_err(|_| RelocError::InvalidRelaTable)?;
        let stride = usize::try_from(entry_size).map_err(|_| RelocError::InvalidRelaTable)?;
        let table_bytes = image
            .slice_at_vaddr(table_vaddr, byte_len)
            .ok_or(RelocError::InvalidRelaTable)?;

        let machine = image.header().machine;
        let mut applied = 0u64;
        let mut cursor = 0usize;

        while cursor < table_bytes.len() {
            let rela = Elf64Rela::parse(&table_bytes[cursor..cursor + ELF64_RELA_SIZE])
                .ok_or(RelocError::InvalidRelaTable)?;
            cursor += stride;

            Self::apply_single_rela(image, dyn_sec, machine, &rela, load_bias, target, resolver)?;
            applied += 1;
        }

        Ok(applied)
    }

    fn apply_single_rela<T, R>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        machine: Elf64Machine,
        rela: &Elf64Rela,
        load_bias: u64,
        target: &mut T,
        resolver: &mut R,
    ) -> Result<(), RelocError>
    where
        T: RelocTarget,
        R: SymbolResolver,
    {
        let r_type = rela.reloc_type();

        match (machine, r_type) {
            // No-op relocations.
            (Elf64Machine::AArch64, R_AARCH64_NONE) | (Elf64Machine::X86_64, R_X86_64_NONE) => {
                Ok(())
            }
            // Relative relocations: B + A.
            (Elf64Machine::AArch64, R_AARCH64_RELATIVE)
            | (Elf64Machine::X86_64, R_X86_64_RELATIVE) => {
                let value = load_bias.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)
            }
            // Symbol + Addend relocations: S + A.
            (Elf64Machine::AArch64, R_AARCH64_ABS64)
            | (Elf64Machine::AArch64, R_AARCH64_GLOB_DAT)
            | (Elf64Machine::AArch64, R_AARCH64_JUMP_SLOT)
            | (Elf64Machine::X86_64, R_X86_64_64) => {
                let sym_addr = Self::resolve_rela_symbol(image, dyn_sec, rela, resolver)?;
                let value = sym_addr.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)
            }
            // x86_64 GOT/PLT symbol bindings: S (SysV x86-64 psABI).
            (Elf64Machine::X86_64, R_X86_64_GLOB_DAT)
            | (Elf64Machine::X86_64, R_X86_64_JUMP_SLOT) => {
                let sym_addr = Self::resolve_rela_symbol(image, dyn_sec, rela, resolver)?;
                target.write_u64_vaddr(rela.r_offset, sym_addr)
            }
            _ => Err(RelocError::UnsupportedRelocType { machine, r_type }),
        }
    }

    fn resolve_rela_symbol<R: SymbolResolver>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        rela: &Elf64Rela,
        resolver: &mut R,
    ) -> Result<u64, RelocError> {
        let sym_idx = rela.sym_index();
        let sym = image.read_dyn_sym(dyn_sec, sym_idx)?;
        let strtab = dyn_sec
            .strtab
            .ok_or(RelocError::Elf(Elf64Error::InvalidStringTable))?;
        let name = image.dynstr_at(strtab, dyn_sec.strsz, sym.st_name)?;

        match resolver.resolve(name) {
            Some(addr) => Ok(addr),
            None if sym.is_weak() => Ok(0),
            None => Err(RelocError::UnresolvedSymbol(String::from(name))),
        }
    }
}

/// Compact `DT_RELR` encoder converting sorted 8-byte-aligned relative relocation
/// virtual addresses into packed ELF64 `DT_RELR` address + 63-bit bitmap words.
pub struct RelrEncoder;

impl RelrEncoder {
    /// Encodes `offsets` (automatically sorted and deduplicated) into `DT_RELR` `u64` words.
    pub fn encode(offsets: &[u64]) -> Result<Vec<u64>, RelocError> {
        if offsets.is_empty() {
            return Ok(Vec::new());
        }

        let mut sorted: Vec<u64> = offsets.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let mut words: Vec<u64> = Vec::new();
        let mut idx = 0usize;

        while idx < sorted.len() {
            let addr = sorted[idx];
            if (addr & 1) != 0 {
                return Err(RelocError::InvalidRelrTable);
            }
            words.push(addr);
            idx += 1;

            let mut where_addr = addr.checked_add(8).ok_or(RelocError::Overflow)?;

            // Pack subsequent offsets into 63-bit bitmaps whenever they stay aligned
            // and within reach of the running window.
            while idx < sorted.len() {
                let mut bitmap = 0u64;
                let window_end = where_addr.checked_add(63 * 8).ok_or(RelocError::Overflow)?;

                let mut scan = idx;
                while scan < sorted.len() && sorted[scan] < window_end {
                    let delta = sorted[scan] - where_addr;
                    if !delta.is_multiple_of(8) {
                        break;
                    }
                    let bit = delta / 8;
                    bitmap |= 1u64 << bit;
                    scan += 1;
                }

                if bitmap == 0 {
                    // If the next offset is still within a short skip distance (one empty
                    // bitmap would be worse than emitting a fresh even address entry), emit
                    // a new address entry on the next outer iteration.
                    break;
                }

                words.push((bitmap << 1) | 1);
                idx = scan;
                where_addr = window_end;
            }
        }

        Ok(words)
    }

    /// Serializes `DT_RELR` words to raw little-endian section bytes.
    pub fn encode_bytes(offsets: &[u64]) -> Result<Vec<u8>, RelocError> {
        let words = Self::encode(offsets)?;
        let mut bytes = Vec::with_capacity(words.len() * ELF64_RELR_SIZE);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        Ok(bytes)
    }
}
