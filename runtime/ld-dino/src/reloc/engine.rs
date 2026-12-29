use alloc::string::String;

use crate::elf64::{
    DynamicSection, ELF64_RELA_SIZE, ELF64_RELR_SIZE, Elf64Error, Elf64Image, Elf64Machine,
    Elf64Rela,
};

use super::types::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT,
    R_AARCH64_NONE, R_AARCH64_RELATIVE, R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL,
    R_AARCH64_TLS_TPREL, R_AARCH64_TLSDESC, R_X86_64_64, R_X86_64_DTPMOD64, R_X86_64_DTPOFF64,
    R_X86_64_GLOB_DAT, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_NONE, R_X86_64_RELATIVE,
    R_X86_64_TPOFF64, RelocError, RelocReport, RelocTarget, RelroRange, SymbolResolver,
    TlsRelocBinding,
};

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

        if let Some(rela_vaddr) = dyn_sec.rela
            && dyn_sec.relasz > 0
        {
            let (applied, tls_cnt) = Self::apply_rela_table(
                image,
                dyn_sec,
                rela_vaddr,
                dyn_sec.relasz,
                dyn_sec.relaent,
                load_bias,
                target,
                resolver,
            )?;
            report.rela_applied = applied;
            report.tls_relocations += tls_cnt;
        }

        if let Some(jmprel_vaddr) = dyn_sec.jmprel
            && dyn_sec.pltrelsz > 0
        {
            let (applied, tls_cnt) = Self::apply_rela_table(
                image,
                dyn_sec,
                jmprel_vaddr,
                dyn_sec.pltrelsz,
                ELF64_RELA_SIZE as u64,
                load_bias,
                target,
                resolver,
            )?;
            report.jmprel_applied = applied;
            report.tls_relocations += tls_cnt;
        }

        if let Some(relro_phdr) = image.relro_phdr() {
            report.relro = Some(RelroRange::from_phdr(relro_phdr, load_bias)?);
        }

        Ok(report)
    }

    /// Decodes a `DT_RELR` table and rebases all encoded 64-bit slots by `load_bias`.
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
                let cur = target.read_u64_vaddr(entry)?;
                target.write_u64_vaddr(entry, cur.wrapping_add(load_bias))?;
                count += 1;
                where_addr = Some(entry.checked_add(8).ok_or(RelocError::Overflow)?);
            } else {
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
    ) -> Result<(u64, u64), RelocError>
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
        let mut tls_cnt = 0u64;
        let mut cursor = 0usize;

        while cursor < table_bytes.len() {
            let rela = Elf64Rela::parse(&table_bytes[cursor..cursor + ELF64_RELA_SIZE])
                .ok_or(RelocError::InvalidRelaTable)?;
            cursor += stride;

            if Self::apply_single_rela(image, dyn_sec, machine, &rela, load_bias, target, resolver)?
            {
                tls_cnt += 1;
            }
            applied += 1;
        }

        Ok((applied, tls_cnt))
    }

    fn apply_single_rela<T, R>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        machine: Elf64Machine,
        rela: &Elf64Rela,
        load_bias: u64,
        target: &mut T,
        resolver: &mut R,
    ) -> Result<bool, RelocError>
    where
        T: RelocTarget,
        R: SymbolResolver,
    {
        let r_type = rela.reloc_type();

        match (machine, r_type) {
            (Elf64Machine::AArch64, R_AARCH64_NONE) | (Elf64Machine::X86_64, R_X86_64_NONE) => {
                Ok(false)
            }
            (Elf64Machine::AArch64, R_AARCH64_RELATIVE)
            | (Elf64Machine::X86_64, R_X86_64_RELATIVE) => {
                let value = load_bias.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)?;
                Ok(false)
            }
            (Elf64Machine::AArch64, R_AARCH64_IRELATIVE)
            | (Elf64Machine::X86_64, R_X86_64_IRELATIVE) => {
                let value = load_bias.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)?;
                Ok(false)
            }
            (Elf64Machine::AArch64, R_AARCH64_ABS64)
            | (Elf64Machine::AArch64, R_AARCH64_GLOB_DAT)
            | (Elf64Machine::AArch64, R_AARCH64_JUMP_SLOT)
            | (Elf64Machine::X86_64, R_X86_64_64) => {
                let sym_addr = Self::resolve_rela_symbol(image, dyn_sec, rela, resolver)?;
                let value = sym_addr.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)?;
                Ok(false)
            }
            (Elf64Machine::X86_64, R_X86_64_GLOB_DAT)
            | (Elf64Machine::X86_64, R_X86_64_JUMP_SLOT) => {
                let sym_addr = Self::resolve_rela_symbol(image, dyn_sec, rela, resolver)?;
                target.write_u64_vaddr(rela.r_offset, sym_addr)?;
                Ok(false)
            }
            (Elf64Machine::AArch64, R_AARCH64_TLS_DTPMOD)
            | (Elf64Machine::X86_64, R_X86_64_DTPMOD64) => {
                let tls = Self::resolve_rela_tls(image, dyn_sec, rela, resolver)?;
                target.write_u64_vaddr(rela.r_offset, tls.mod_id)?;
                Ok(true)
            }
            (Elf64Machine::AArch64, R_AARCH64_TLS_DTPREL)
            | (Elf64Machine::X86_64, R_X86_64_DTPOFF64) => {
                let tls = Self::resolve_rela_tls(image, dyn_sec, rela, resolver)?;
                let value = tls.sym_offset.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)?;
                Ok(true)
            }
            (Elf64Machine::AArch64, R_AARCH64_TLS_TPREL)
            | (Elf64Machine::X86_64, R_X86_64_TPOFF64) => {
                let tls = Self::resolve_rela_tls(image, dyn_sec, rela, resolver)?;
                let base = (tls.static_tp_offset as u64).wrapping_add(tls.sym_offset);
                let value = base.wrapping_add_signed(rela.r_addend);
                target.write_u64_vaddr(rela.r_offset, value)?;
                Ok(true)
            }
            (Elf64Machine::AArch64, R_AARCH64_TLSDESC) => {
                let tls = Self::resolve_rela_tls(image, dyn_sec, rela, resolver)?;
                let resolver_fn = resolver.tlsdesc_resolver_addr();
                let tp_off = if tls.mod_id == 0 {
                    0
                } else {
                    (tls.static_tp_offset as u64)
                        .wrapping_add(tls.sym_offset)
                        .wrapping_add_signed(rela.r_addend)
                };
                target.write_u64_vaddr(rela.r_offset, resolver_fn)?;
                let second_off = rela.r_offset.checked_add(8).ok_or(RelocError::Overflow)?;
                target.write_u64_vaddr(second_off, tp_off)?;
                Ok(true)
            }
            _ => Err(RelocError::UnsupportedRelocType { machine, r_type }),
        }
    }

    fn resolve_rela_tls<R: SymbolResolver>(
        image: &Elf64Image<'_>,
        dyn_sec: &DynamicSection,
        rela: &Elf64Rela,
        resolver: &mut R,
    ) -> Result<TlsRelocBinding, RelocError> {
        let sym_idx = rela.sym_index();
        if sym_idx == 0 {
            return resolver
                .resolve_tls(None)
                .ok_or_else(|| RelocError::UnresolvedSymbol(String::from("<local-tls>")));
        }
        let sym = image.read_dyn_sym(dyn_sec, sym_idx)?;
        if (sym.st_info >> 4) == 0 && sym.st_shndx != 0 {
            let mut b = resolver
                .resolve_tls(None)
                .ok_or_else(|| RelocError::UnresolvedSymbol(String::from("<local-tls>")))?;
            b.sym_offset = sym.st_value;
            return Ok(b);
        }
        let strtab = dyn_sec
            .strtab
            .ok_or(RelocError::Elf(Elf64Error::InvalidStringTable))?;
        let name = image.dynstr_at(strtab, dyn_sec.strsz, sym.st_name)?;
        match resolver.resolve_tls(Some(name)) {
            Some(b) => Ok(b),
            None if sym.is_weak() => Ok(TlsRelocBinding {
                mod_id: 0,
                sym_offset: 0,
                static_tp_offset: 0,
            }),
            None => Err(RelocError::UnresolvedSymbol(String::from(name))),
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
