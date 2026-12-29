use alloc::string::String;
use alloc::vec::Vec;

use crate::bloom::GnuHashTable;
use crate::elf64::{
    DF_1_NOW, DF_BIND_NOW, DF_SYMBOLIC, DT_BIND_NOW, DT_FINI, DT_FINI_ARRAY, DT_FINI_ARRAYSZ,
    DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL,
    DT_NEEDED, DT_NULL, DT_PLTREL, DT_PLTRELSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, DT_RELA,
    DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT, DT_RELRSZ, DT_RPATH, DT_RUNPATH, DT_SONAME,
    DT_STRSZ, DT_STRTAB, DT_SYMBOLIC, DT_SYMENT, DT_SYMTAB, DynamicSection, ELF64_DYN_SIZE,
    ELF64_RELA_SIZE, ELF64_RELR_SIZE, ELF64_SYM_SIZE, Elf64Error, PAGE_SIZE, cstr_from_table,
    read_i64_le, read_u32_le, read_u64_le,
};

use super::backend::LiveBackend;
use super::linker::LiveLinker;
use super::types::LiveLoadError;

#[inline]
pub(crate) const fn normalize_dyn_ptr(val: u64, load_bias: u64) -> u64 {
    if val >= load_bias {
        val
    } else {
        load_bias.wrapping_add(val)
    }
}

pub(crate) const fn empty_dynamic_section() -> DynamicSection {
    DynamicSection {
        needed: Vec::new(),
        soname: None,
        rpath: None,
        runpath: None,
        symtab: None,
        syment: ELF64_SYM_SIZE as u64,
        strtab: None,
        strsz: 0,
        gnu_hash: None,
        rela: None,
        relasz: 0,
        relaent: ELF64_RELA_SIZE as u64,
        jmprel: None,
        pltrelsz: 0,
        pltrel: None,
        relr: None,
        relrsz: 0,
        relrent: ELF64_RELR_SIZE as u64,
        init: None,
        fini: None,
        preinit_array: None,
        preinit_arraysz: 0,
        init_array: None,
        init_arraysz: 0,
        fini_array: None,
        fini_arraysz: 0,
        flags: 0,
        flags_1: 0,
        bind_now: false,
        symbolic: false,
    }
}

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn parse_dynamic_in_memory(
        &self,
        dyn_va: u64,
        dyn_memsz: u64,
        load_bias: u64,
    ) -> Result<DynamicSection, LiveLoadError> {
        let scan_len = (dyn_memsz as usize).clamp(ELF64_DYN_SIZE, 64 * 1024);
        let dyn_bytes = self
            .backend
            .read_mem_bytes(dyn_va, scan_len)
            .ok_or(Elf64Error::MissingDynamicSegment)?;

        let mut needed_offs = Vec::new();
        let mut soname_off = None;
        let mut rpath_off = None;
        let mut runpath_off = None;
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
            let d_tag = read_i64_le(&dyn_bytes, cursor).unwrap_or(DT_NULL);
            let d_val = read_u64_le(&dyn_bytes, cursor + 8).unwrap_or(0);
            cursor += ELF64_DYN_SIZE;
            if d_tag == DT_NULL {
                break;
            }
            match d_tag {
                DT_NEEDED => needed_offs.push(d_val),
                DT_SONAME => soname_off = Some(d_val),
                DT_RPATH => rpath_off = Some(d_val),
                DT_RUNPATH => runpath_off = Some(d_val),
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

        let strtab_rt = strtab.map(|v| normalize_dyn_ptr(v, load_bias));
        let str_len = match strtab_rt {
            Some(va) => {
                if strsz > 0 {
                    strsz.clamp(1, 1024 * 1024) as usize
                } else {
                    (PAGE_SIZE - (va & (PAGE_SIZE - 1))).clamp(1, PAGE_SIZE) as usize
                }
            }
            None => 0,
        };
        let str_bytes = match strtab_rt {
            Some(va) => self.backend.read_mem_bytes(va, str_len),
            None => None,
        };
        let read_str = |off: u64| -> Result<String, LiveLoadError> {
            let Some(ref tbl) = str_bytes else {
                return Err(LiveLoadError::Elf(Elf64Error::InvalidStringTable));
            };
            let s = cstr_from_table(tbl, off as usize)
                .ok_or(LiveLoadError::Elf(Elf64Error::InvalidStringTable))?;
            Ok(String::from(s))
        };

        let mut needed = Vec::with_capacity(needed_offs.len());
        for off in needed_offs {
            needed.push(read_str(off)?);
        }
        let soname = soname_off.map(&read_str).transpose()?;
        let rpath = rpath_off.map(&read_str).transpose()?;
        let runpath = runpath_off.map(read_str).transpose()?;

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
            bind_now: explicit_bind_now || (flags & DF_BIND_NOW) != 0 || (flags_1 & DF_1_NOW) != 0,
            symbolic: explicit_symbolic || (flags & DF_SYMBOLIC) != 0,
        })
    }

    pub(crate) fn parse_gnu_hash_in_memory(
        &self,
        dyn_sec: &DynamicSection,
        load_bias: u64,
    ) -> Result<Option<GnuHashTable>, LiveLoadError> {
        let Some(gh_vaddr) = dyn_sec.gnu_hash else {
            return Ok(None);
        };
        let gh_va = normalize_dyn_ptr(gh_vaddr, load_bias);
        let hdr_bytes = self
            .backend
            .read_mem_bytes(gh_va, 16)
            .ok_or(Elf64Error::UnmappedVaddr(gh_va))?;
        let nbuckets = read_u32_le(&hdr_bytes, 0).unwrap_or(0) as usize;
        let symoffset = read_u32_le(&hdr_bytes, 4).unwrap_or(0) as usize;
        let bloom_size = read_u32_le(&hdr_bytes, 8).unwrap_or(0) as usize;
        if nbuckets == 0 || bloom_size == 0 {
            return Err(LiveLoadError::Elf(Elf64Error::InvalidSymbolTable));
        }

        let buckets_off = 16 + bloom_size * 8;
        let chains_off = buckets_off + nbuckets * 4;
        let pre_chain = self
            .backend
            .read_mem_bytes(gh_va, chains_off)
            .ok_or(Elf64Error::UnmappedVaddr(gh_va))?;

        let mut max_sym = 0usize;
        for i in 0..nbuckets {
            let idx = read_u32_le(&pre_chain, buckets_off + i * 4).unwrap_or(0) as usize;
            if idx > max_sym {
                max_sym = idx;
            }
        }
        let mut chain_words = 0usize;
        if max_sym >= symoffset {
            let mut cur = max_sym - symoffset;
            loop {
                let word = self
                    .backend
                    .read_mem_bytes(gh_va + (chains_off + cur * 4) as u64, 4)
                    .and_then(|b| read_u32_le(&b, 0))
                    .ok_or(Elf64Error::UnmappedVaddr(gh_va))?;
                cur += 1;
                if (word & 1) != 0 {
                    chain_words = cur;
                    break;
                }
            }
        }
        let gh_total = chains_off + chain_words * 4;
        let gh_bytes = self
            .backend
            .read_mem_bytes(gh_va, gh_total)
            .ok_or(Elf64Error::UnmappedVaddr(gh_va))?;

        let symtab_vaddr = dyn_sec.symtab.ok_or(Elf64Error::InvalidSymbolTable)?;
        let symtab_va = normalize_dyn_ptr(symtab_vaddr, load_bias);
        let syment = dyn_sec.syment.max(ELF64_SYM_SIZE as u64) as usize;
        let total_syms = (symoffset + chain_words).max(1);
        let symtab_bytes = self
            .backend
            .read_mem_bytes(symtab_va, total_syms * syment)
            .ok_or(Elf64Error::InvalidSymbolTable)?;

        let strtab_vaddr = dyn_sec.strtab.ok_or(Elf64Error::InvalidStringTable)?;
        let strtab_va = normalize_dyn_ptr(strtab_vaddr, load_bias);
        let strsz = if dyn_sec.strsz > 0 {
            dyn_sec.strsz.clamp(1, 16 * 1024 * 1024) as usize
        } else {
            (PAGE_SIZE - (strtab_va & (PAGE_SIZE - 1))).clamp(1, PAGE_SIZE) as usize
        };
        let strtab_bytes = self
            .backend
            .read_mem_bytes(strtab_va, strsz)
            .ok_or(Elf64Error::InvalidStringTable)?;

        let tbl = GnuHashTable::parse(&gh_bytes, &symtab_bytes, syment, &strtab_bytes)
            .map_err(|_| LiveLoadError::Elf(Elf64Error::InvalidSymbolTable))?;
        Ok(Some(tbl))
    }
}
