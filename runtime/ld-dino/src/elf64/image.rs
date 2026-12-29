use alloc::string::String;
use alloc::vec::Vec;

use super::constants::{
    DF_1_NOW, DF_BIND_NOW, DF_SYMBOLIC, DT_BIND_NOW, DT_FINI, DT_FINI_ARRAY, DT_FINI_ARRAYSZ,
    DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL,
    DT_NEEDED, DT_NULL, DT_PLTREL, DT_PLTRELSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, DT_RELA,
    DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT, DT_RELRSZ, DT_RPATH, DT_RUNPATH, DT_SONAME,
    DT_STRSZ, DT_STRTAB, DT_SYMBOLIC, DT_SYMENT, DT_SYMTAB, ELF64_DYN_SIZE, ELF64_EHDR_SIZE,
    ELF64_PHDR_SIZE, ELF64_RELA_SIZE, ELF64_RELR_SIZE, ELF64_SYM_SIZE, ELFCLASS64, ELFDATA2LSB,
    ELFMAG, ET_DYN, ET_EXEC, EV_CURRENT, Elf64Error, Elf64Machine, PAGE_SIZE, PT_DYNAMIC,
    PT_GNU_RELRO, PT_LOAD, PT_TLS,
};
use super::types::{
    DynamicSection, Elf64Header, Elf64Phdr, Elf64Sym, Elf64TlsTemplate, ProgramHeaderIter,
    align_down, align_up, cstr_from_table, read_i64_le, read_u16_le, read_u32_le, read_u64_le,
};

/// Zero-copy parsed view over an ELF64 image byte buffer.
#[derive(Debug, Clone, Copy)]
pub struct Elf64Image<'a> {
    bytes: &'a [u8],
    header: Elf64Header,
}

impl<'a> Elf64Image<'a> {
    /// Validates the ELF64 header and program header table bounds with zero allocations.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Elf64Error> {
        if bytes.len() < ELF64_EHDR_SIZE {
            return Err(Elf64Error::Truncated);
        }
        if bytes[0..4] != ELFMAG {
            return Err(Elf64Error::InvalidMagic);
        }
        if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB || bytes[6] != EV_CURRENT {
            return Err(Elf64Error::UnsupportedFormat);
        }

        let e_type = read_u16_le(bytes, 16).ok_or(Elf64Error::Truncated)?;
        if e_type != ET_DYN && e_type != ET_EXEC {
            return Err(Elf64Error::UnsupportedType(e_type));
        }

        let raw_machine = read_u16_le(bytes, 18).ok_or(Elf64Error::Truncated)?;
        let machine = Elf64Machine::from_raw(raw_machine)
            .ok_or(Elf64Error::UnsupportedMachine(raw_machine))?;

        let e_version = read_u32_le(bytes, 20).ok_or(Elf64Error::Truncated)?;
        if e_version != EV_CURRENT as u32 {
            return Err(Elf64Error::UnsupportedFormat);
        }

        let header = Elf64Header {
            e_type,
            machine,
            e_version,
            e_entry: read_u64_le(bytes, 24).ok_or(Elf64Error::Truncated)?,
            e_phoff: read_u64_le(bytes, 32).ok_or(Elf64Error::Truncated)?,
            e_shoff: read_u64_le(bytes, 40).ok_or(Elf64Error::Truncated)?,
            e_flags: read_u32_le(bytes, 48).ok_or(Elf64Error::Truncated)?,
            e_ehsize: read_u16_le(bytes, 52).ok_or(Elf64Error::Truncated)?,
            e_phentsize: read_u16_le(bytes, 54).ok_or(Elf64Error::Truncated)?,
            e_phnum: read_u16_le(bytes, 56).ok_or(Elf64Error::Truncated)?,
            e_shentsize: read_u16_le(bytes, 58).ok_or(Elf64Error::Truncated)?,
            e_shnum: read_u16_le(bytes, 60).ok_or(Elf64Error::Truncated)?,
            e_shstrndx: read_u16_le(bytes, 62).ok_or(Elf64Error::Truncated)?,
        };

        if header.e_phnum == 0 || (header.e_phentsize as usize) < ELF64_PHDR_SIZE {
            return Err(Elf64Error::InvalidProgramHeaderTable);
        }

        let ph_table_len = (header.e_phnum as u64)
            .checked_mul(header.e_phentsize as u64)
            .ok_or(Elf64Error::Overflow)?;
        let ph_table_end = header
            .e_phoff
            .checked_add(ph_table_len)
            .ok_or(Elf64Error::Overflow)?;
        if ph_table_end > bytes.len() as u64 {
            return Err(Elf64Error::InvalidProgramHeaderTable);
        }

        let image = Self { bytes, header };

        let mut load_count = 0usize;
        for ph in image.program_headers() {
            if ph.p_type == PT_LOAD {
                load_count += 1;
                if ph.p_filesz > ph.p_memsz {
                    return Err(Elf64Error::InvalidLoadSegment);
                }
                let file_end = ph.file_end().ok_or(Elf64Error::Overflow)?;
                if file_end > bytes.len() as u64 {
                    return Err(Elf64Error::InvalidLoadSegment);
                }
                ph.vaddr_end().ok_or(Elf64Error::Overflow)?;
            }
        }
        if load_count == 0 {
            return Err(Elf64Error::NoLoadSegments);
        }

        Ok(image)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    pub const fn header(&self) -> &Elf64Header {
        &self.header
    }

    #[inline]
    pub fn program_headers(&self) -> ProgramHeaderIter<'a> {
        ProgramHeaderIter {
            bytes: self.bytes,
            offset: self.header.e_phoff as usize,
            entry_size: self.header.e_phentsize as usize,
            remaining: self.header.e_phnum as usize,
        }
    }

    #[inline]
    pub fn load_segments(&self) -> impl Iterator<Item = Elf64Phdr> + 'a {
        self.program_headers().filter(|ph| ph.p_type == PT_LOAD)
    }

    #[inline]
    pub fn dynamic_phdr(&self) -> Option<Elf64Phdr> {
        self.program_headers().find(|ph| ph.p_type == PT_DYNAMIC)
    }

    #[inline]
    pub fn relro_phdr(&self) -> Option<Elf64Phdr> {
        self.program_headers().find(|ph| ph.p_type == PT_GNU_RELRO)
    }

    #[inline]
    pub fn tls_template(&self) -> Option<Elf64TlsTemplate> {
        self.program_headers()
            .find(|ph| ph.p_type == PT_TLS)
            .map(|ph| Elf64TlsTemplate {
                vaddr: ph.p_vaddr,
                offset: ph.p_offset,
                filesz: ph.p_filesz,
                memsz: ph.p_memsz,
                align: ph.p_align.max(1),
            })
    }

    /// Computes `(min_vaddr_aligned, total_span_aligned)` covering all `PT_LOAD` segments.
    pub fn address_span(&self) -> Result<(u64, u64), Elf64Error> {
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;
        for ph in self.load_segments() {
            let start = align_down(ph.p_vaddr, PAGE_SIZE);
            let end_raw = ph.vaddr_end().ok_or(Elf64Error::Overflow)?;
            let end = align_up(end_raw, PAGE_SIZE).ok_or(Elf64Error::Overflow)?;
            if start < min_vaddr {
                min_vaddr = start;
            }
            if end > max_vaddr {
                max_vaddr = end;
            }
        }
        if min_vaddr == u64::MAX || max_vaddr < min_vaddr {
            return Err(Elf64Error::NoLoadSegments);
        }
        Ok((min_vaddr, max_vaddr - min_vaddr))
    }

    #[inline]
    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<usize> {
        for ph in self.load_segments() {
            let seg_file_end = ph.p_vaddr.checked_add(ph.p_filesz)?;
            if vaddr >= ph.p_vaddr && vaddr < seg_file_end {
                let delta = vaddr - ph.p_vaddr;
                let file_off = ph.p_offset.checked_add(delta)?;
                return usize::try_from(file_off).ok();
            }
        }
        None
    }

    #[inline]
    pub fn tail_slice_at_vaddr(&self, vaddr: u64) -> Option<&'a [u8]> {
        for ph in self.load_segments() {
            let seg_file_end = ph.p_vaddr.checked_add(ph.p_filesz)?;
            if vaddr >= ph.p_vaddr && vaddr < seg_file_end {
                let delta = vaddr - ph.p_vaddr;
                let file_off = usize::try_from(ph.p_offset.checked_add(delta)?).ok()?;
                let avail = usize::try_from(seg_file_end - vaddr).ok()?;
                let end = file_off.checked_add(avail)?;
                return self.bytes.get(file_off..end);
            }
        }
        None
    }

    #[inline]
    pub fn slice_at_vaddr(&self, vaddr: u64, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let tail = self.tail_slice_at_vaddr(vaddr)?;
        tail.get(..len)
    }

    pub fn dynstr_at(
        &self,
        strtab_vaddr: u64,
        strsz: u64,
        str_offset: u32,
    ) -> Result<&'a str, Elf64Error> {
        let len = usize::try_from(strsz).map_err(|_| Elf64Error::InvalidStringTable)?;
        let table = self
            .slice_at_vaddr(strtab_vaddr, len)
            .ok_or(Elf64Error::InvalidStringTable)?;
        cstr_from_table(table, str_offset as usize).ok_or(Elf64Error::InvalidStringTable)
    }

    pub fn read_dyn_sym(
        &self,
        dyn_sec: &DynamicSection,
        sym_index: u32,
    ) -> Result<Elf64Sym, Elf64Error> {
        let symtab = dyn_sec.symtab.ok_or(Elf64Error::InvalidSymbolTable)?;
        let syment = dyn_sec.syment;
        if syment < ELF64_SYM_SIZE as u64 {
            return Err(Elf64Error::InvalidSymbolTable);
        }
        let byte_off = (sym_index as u64)
            .checked_mul(syment)
            .ok_or(Elf64Error::Overflow)?;
        let sym_vaddr = symtab.checked_add(byte_off).ok_or(Elf64Error::Overflow)?;
        let slice = self
            .slice_at_vaddr(sym_vaddr, ELF64_SYM_SIZE)
            .ok_or(Elf64Error::InvalidSymbolTable)?;
        Elf64Sym::parse(slice).ok_or(Elf64Error::InvalidSymbolTable)
    }

    /// Parses the `PT_DYNAMIC` table and resolves `DT_NEEDED` / `DT_SONAME` strings.
    pub fn parse_dynamic(&self) -> Result<DynamicSection, Elf64Error> {
        let dyn_phdr = self
            .dynamic_phdr()
            .ok_or(Elf64Error::MissingDynamicSegment)?;
        let dyn_end = dyn_phdr.file_end().ok_or(Elf64Error::Overflow)?;
        if dyn_end > self.bytes.len() as u64 {
            return Err(Elf64Error::MissingDynamicSegment);
        }
        let dyn_bytes = &self.bytes[dyn_phdr.p_offset as usize..dyn_end as usize];

        let mut needed_offsets: Vec<u64> = Vec::new();
        let mut soname_offset: Option<u64> = None;
        let mut rpath_offset: Option<u64> = None;
        let mut runpath_offset: Option<u64> = None;
        let mut symtab = None;
        let mut syment = ELF64_SYM_SIZE as u64;
        let mut strtab = None;
        let mut strsz = 0u64;
        let mut gnu_hash = None;
        let mut rela = None;
        let mut relasz = 0u64;
        let mut relaent = ELF64_RELA_SIZE as u64;
        let mut jmprel = None;
        let mut pltrelsz = 0u64;
        let mut pltrel = None;
        let mut relr = None;
        let mut relrsz = 0u64;
        let mut relrent = ELF64_RELR_SIZE as u64;
        let mut init = None;
        let mut fini = None;
        let mut preinit_array = None;
        let mut preinit_arraysz = 0u64;
        let mut init_array = None;
        let mut init_arraysz = 0u64;
        let mut fini_array = None;
        let mut fini_arraysz = 0u64;
        let mut flags = 0u64;
        let mut flags_1 = 0u64;
        let mut explicit_bind_now = false;
        let mut explicit_symbolic = false;

        let mut cursor = 0usize;
        while cursor + ELF64_DYN_SIZE <= dyn_bytes.len() {
            let d_tag = read_i64_le(dyn_bytes, cursor).ok_or(Elf64Error::Truncated)?;
            let d_val = read_u64_le(dyn_bytes, cursor + 8).ok_or(Elf64Error::Truncated)?;
            cursor += ELF64_DYN_SIZE;

            if d_tag == DT_NULL {
                break;
            }
            match d_tag {
                DT_NEEDED => needed_offsets.push(d_val),
                DT_SONAME => soname_offset = Some(d_val),
                DT_RPATH => rpath_offset = Some(d_val),
                DT_RUNPATH => runpath_offset = Some(d_val),
                DT_SYMTAB => symtab = Some(d_val),
                DT_SYMENT => syment = d_val,
                DT_STRTAB => strtab = Some(d_val),
                DT_STRSZ => strsz = d_val,
                DT_GNU_HASH => gnu_hash = Some(d_val),
                DT_RELA => rela = Some(d_val),
                DT_RELASZ => relasz = d_val,
                DT_RELAENT => relaent = d_val,
                DT_JMPREL => jmprel = Some(d_val),
                DT_PLTRELSZ => pltrelsz = d_val,
                DT_PLTREL => pltrel = Some(d_val as i64),
                DT_RELR => relr = Some(d_val),
                DT_RELRSZ => relrsz = d_val,
                DT_RELRENT => relrent = d_val,
                DT_INIT => init = Some(d_val),
                DT_FINI => fini = Some(d_val),
                DT_PREINIT_ARRAY => preinit_array = Some(d_val),
                DT_PREINIT_ARRAYSZ => preinit_arraysz = d_val,
                DT_INIT_ARRAY => init_array = Some(d_val),
                DT_INIT_ARRAYSZ => init_arraysz = d_val,
                DT_FINI_ARRAY => fini_array = Some(d_val),
                DT_FINI_ARRAYSZ => fini_arraysz = d_val,
                DT_FLAGS => flags = d_val,
                DT_FLAGS_1 => flags_1 = d_val,
                DT_BIND_NOW => explicit_bind_now = true,
                DT_SYMBOLIC => explicit_symbolic = true,
                _ => {}
            }
        }

        let need_strtab = !needed_offsets.is_empty()
            || soname_offset.is_some()
            || rpath_offset.is_some()
            || runpath_offset.is_some();
        let mut needed = Vec::with_capacity(needed_offsets.len());
        if need_strtab {
            let st_vaddr = strtab.ok_or(Elf64Error::InvalidStringTable)?;
            for off in needed_offsets {
                let off_u32 = u32::try_from(off).map_err(|_| Elf64Error::InvalidStringTable)?;
                let name = self.dynstr_at(st_vaddr, strsz, off_u32)?;
                needed.push(String::from(name));
            }
        }

        let read_opt_str = |opt_off: Option<u64>| -> Result<Option<String>, Elf64Error> {
            match opt_off {
                Some(off) => {
                    let st_vaddr = strtab.ok_or(Elf64Error::InvalidStringTable)?;
                    let off_u32 = u32::try_from(off).map_err(|_| Elf64Error::InvalidStringTable)?;
                    Ok(Some(String::from(self.dynstr_at(st_vaddr, strsz, off_u32)?)))
                }
                None => Ok(None),
            }
        };
        let soname = read_opt_str(soname_offset)?;
        let rpath = read_opt_str(rpath_offset)?;
        let runpath = read_opt_str(runpath_offset)?;

        let bind_now =
            explicit_bind_now || (flags & DF_BIND_NOW) != 0 || (flags_1 & DF_1_NOW) != 0;
        let symbolic = explicit_symbolic || (flags & DF_SYMBOLIC) != 0;

        Ok(DynamicSection {
            needed,
            soname,
            rpath,
            runpath,
            symtab,
            syment,
            strtab,
            strsz,
            gnu_hash,
            rela,
            relasz,
            relaent,
            jmprel,
            pltrelsz,
            pltrel,
            relr,
            relrsz,
            relrent,
            init,
            fini,
            preinit_array,
            preinit_arraysz,
            init_array,
            init_arraysz,
            fini_array,
            fini_arraysz,
            flags,
            flags_1,
            bind_now,
            symbolic,
        })
    }
}
