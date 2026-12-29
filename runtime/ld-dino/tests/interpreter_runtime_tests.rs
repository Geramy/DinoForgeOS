//! Comprehensive host tests for `ld-dino` standalone `PT_INTERP` bootstrap:
//! - SysV stack & `auxv` parsing (`AT_PHDR`, `AT_BASE`, `AT_ENTRY`, `AT_DINO_BOOT_CAP`, etc.)
//! - Zero-alloc `self_relocate_at_base` (`DT_RELR` + `DT_RELA`)
//! - Full multi-DSO (`main -> liba.so -> libb.so`) `LiveLinker` simulation with `VmoMapFile`
//!   semantics, search paths (`LD_LIBRARY_PATH`, `DT_RUNPATH`, `DT_RPATH`, `/lib:/apps/firefox:...`),
//!   `DT_RELR`, `DT_GNU_HASH`, TLS (`TLS_DTPMOD`/`DTPREL`/`TPREL` + `__tls_get_addr`),
//!   `PT_GNU_RELRO` (`VmoProtect` `PROT_R` only), `.preinit_array`/`.init_array`, and
//!   `dlopen`/`dlsym`/`dladdr`/`dlerror`/`dlclose`
//! - `> 10 MiB` (`16 MiB`) `.rodata` demand-paging metadata + cross-process `SharedVmoRegistry`

use std::collections::BTreeMap;

use ld_dino::auxv::{
    AT_BASE, AT_DINO_BOOT_CAP, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL,
    AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM, AT_UID, DEFAULT_LIB_DIRS, SysvStackView,
    build_search_paths, parse_sysv_stack_raw, self_relocate_at_base,
};
use ld_dino::bloom::GnuHashBuilder;
use ld_dino::elf64::{
    DF_BIND_NOW, DT_BIND_NOW, DT_FINI_ARRAY, DT_FINI_ARRAYSZ, DT_FLAGS, DT_GNU_HASH,
    DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL, DT_NEEDED, DT_NULL, DT_PLTREL, DT_PLTRELSZ,
    DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, DT_RELA, DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT,
    DT_RELRSZ, DT_RPATH, DT_RUNPATH, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB,
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELF64_RELA_SIZE, ELF64_RELR_SIZE, ELF64_SYM_SIZE, ELFCLASS64,
    ELFDATA2LSB, ELFMAG, ET_DYN, EV_CURRENT, Elf64Machine, PAGE_SIZE, PF_R, PF_W, PF_X, PT_DYNAMIC,
    PT_GNU_RELRO, PT_LOAD, PT_PHDR, PT_TLS, SHN_UNDEF, STB_GLOBAL, STT_FUNC, STT_TLS,
};
use ld_dino::loader::{
    DynamicLinker, InMemoryDsoStore, SharedVmoRegistry, VmoMappingKind,
};
use ld_dino::reloc::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE,
    R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL, R_AARCH64_TLS_TPREL, R_X86_64_RELATIVE,
    RelrEncoder,
};
use ld_dino::runtime::{
    LiveBackend, LiveLinker, RTLD_DEFAULT_ADDR, RTLD_GLOBAL, RTLD_NOW, TlsIndex,
};
use runtime_abi::syscall::{PROT_R, PROT_W, PROT_X};

const RX_VADDR: u64 = 0x0000;
const RX_SIZE: u64 = 0x2000;
const RELRO_VADDR: u64 = 0x2000;
const RELRO_SIZE: u64 = 0x1000;
const DATA_SIZE: u64 = 0x1000;
const RW_TOTAL_SIZE: u64 = RELRO_SIZE + DATA_SIZE;
const TOTAL_IMAGE_SIZE: usize = (RX_SIZE + RW_TOTAL_SIZE) as usize;

struct Export {
    name: String,
    vaddr: u64,
    sym_type: u8,
}

struct Import {
    name: String,
    sym_type: u8,
}

struct RelaEnt {
    r_offset: u64,
    sym_name: Option<String>,
    r_type: u32,
    r_addend: i64,
}

struct ElfSpec {
    soname: String,
    machine: Elf64Machine,
    needed: Vec<String>,
    rpath: Option<String>,
    runpath: Option<String>,
    exports: Vec<Export>,
    imports: Vec<Import>,
    relr_slots: Vec<(u64, u64)>,
    rela_entries: Vec<RelaEnt>,
    jmprel_entries: Vec<RelaEnt>,
    preinit_vals: Vec<u64>,
    init_vals: Vec<u64>,
    fini_vals: Vec<u64>,
    tls_init_bytes: Option<Vec<u8>>,
    tls_memsz: u64,
    entry_vaddr: u64,
}

impl ElfSpec {
    fn new(soname: &str, machine: Elf64Machine) -> Self {
        Self {
            soname: soname.to_string(),
            machine,
            needed: Vec::new(),
            rpath: None,
            runpath: None,
            exports: Vec::new(),
            imports: Vec::new(),
            relr_slots: Vec::new(),
            rela_entries: Vec::new(),
            jmprel_entries: Vec::new(),
            preinit_vals: Vec::new(),
            init_vals: Vec::new(),
            fini_vals: Vec::new(),
            tls_init_bytes: None,
            tls_memsz: 0,
            entry_vaddr: 0x1000,
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut img = vec![0u8; TOTAL_IMAGE_SIZE];

        let mut dynstr: Vec<u8> = vec![0];
        let mut str_offs: BTreeMap<String, u32> = BTreeMap::new();
        let mut intern = |s: &str| -> u32 {
            if let Some(&off) = str_offs.get(s) {
                return off;
            }
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            str_offs.insert(s.to_string(), off);
            off
        };

        let soname_off = intern(&self.soname);
        let needed_offs: Vec<u32> = self.needed.iter().map(|n| intern(n)).collect();
        let rpath_off = self.rpath.as_deref().map(&mut intern);
        let runpath_off = self.runpath.as_deref().map(&mut intern);
        for imp in &self.imports {
            intern(&imp.name);
        }
        for exp in &self.exports {
            intern(&exp.name);
        }

        let symoffset = (1 + self.imports.len()) as u32;
        let export_names: Vec<&str> = self.exports.iter().map(|e| e.name.as_str()).collect();
        let gh_builder = GnuHashBuilder::tuned(symoffset, export_names.len());
        let built_gh = gh_builder.build(&export_names);

        let mut dynsym: Vec<u8> = Vec::new();
        let mut sym_idx_by_name: BTreeMap<String, u32> = BTreeMap::new();
        dynsym.extend_from_slice(&[0u8; ELF64_SYM_SIZE]);

        for (i, imp) in self.imports.iter().enumerate() {
            let sym_idx = 1 + i as u32;
            sym_idx_by_name.insert(imp.name.clone(), sym_idx);
            let st_info = (STB_GLOBAL << 4) | imp.sym_type;
            push_sym(&mut dynsym, str_offs[&imp.name], st_info, 0, SHN_UNDEF, 0, 0);
        }
        for (pos, &orig_idx) in built_gh.ordered_indices.iter().enumerate() {
            let exp = &self.exports[orig_idx];
            let sym_idx = symoffset + pos as u32;
            sym_idx_by_name.insert(exp.name.clone(), sym_idx);
            let st_info = (STB_GLOBAL << 4) | exp.sym_type;
            push_sym(&mut dynsym, str_offs[&exp.name], st_info, 0, 1, exp.vaddr, 64);
        }

        let preinit_array_vaddr = RELRO_VADDR + 0x180;
        let init_array_vaddr = RELRO_VADDR + 0x200;
        let fini_array_vaddr = RELRO_VADDR + 0x280;

        let mut relr_offs = Vec::new();
        for (i, &v) in self.preinit_vals.iter().enumerate() {
            let slot = preinit_array_vaddr + (i as u64) * 8;
            write_u64(&mut img, slot as usize, v);
            relr_offs.push(slot);
        }
        for (i, &v) in self.init_vals.iter().enumerate() {
            let slot = init_array_vaddr + (i as u64) * 8;
            write_u64(&mut img, slot as usize, v);
            relr_offs.push(slot);
        }
        for (i, &v) in self.fini_vals.iter().enumerate() {
            let slot = fini_array_vaddr + (i as u64) * 8;
            write_u64(&mut img, slot as usize, v);
            relr_offs.push(slot);
        }
        for &(slot, val) in &self.relr_slots {
            write_u64(&mut img, slot as usize, val);
            relr_offs.push(slot);
        }
        let relr_bytes = RelrEncoder::encode_bytes(&relr_offs).unwrap();

        let mut rela_bytes = Vec::new();
        for r in &self.rela_entries {
            let sym_idx = r.sym_name.as_ref().map_or(0u32, |n| sym_idx_by_name[n]);
            push_rela(&mut rela_bytes, r.r_offset, sym_idx, r.r_type, r.r_addend);
        }
        let mut jmprel_bytes = Vec::new();
        for r in &self.jmprel_entries {
            let sym_idx = r.sym_name.as_ref().map_or(0u32, |n| sym_idx_by_name[n]);
            push_rela(&mut jmprel_bytes, r.r_offset, sym_idx, r.r_type, r.r_addend);
        }

        let mut cursor = 0x0280usize;
        let place = |buf: &mut [u8], c: &mut usize, data: &[u8]| -> u64 {
            *c = (*c + 7) & !7;
            let start = *c;
            buf[start..start + data.len()].copy_from_slice(data);
            *c += data.len();
            start as u64
        };
        let dynstr_va = place(&mut img, &mut cursor, &dynstr);
        let dynsym_va = place(&mut img, &mut cursor, &dynsym);
        let gh_va = place(&mut img, &mut cursor, &built_gh.section_bytes);
        let relr_va = place(&mut img, &mut cursor, &relr_bytes);
        let rela_va = place(&mut img, &mut cursor, &rela_bytes);
        let jmprel_va = place(&mut img, &mut cursor, &jmprel_bytes);
        let tls_va = self
            .tls_init_bytes
            .as_ref()
            .map(|b| place(&mut img, &mut cursor, b));
        assert!(cursor <= 0x1f00);

        let dynamic_vaddr = RELRO_VADDR;
        let mut dyn_entries = Vec::new();
        for off in needed_offs {
            dyn_entries.push((DT_NEEDED, off as u64));
        }
        dyn_entries.push((DT_SONAME, soname_off as u64));
        if let Some(off) = rpath_off {
            dyn_entries.push((DT_RPATH, off as u64));
        }
        if let Some(off) = runpath_off {
            dyn_entries.push((DT_RUNPATH, off as u64));
        }
        dyn_entries.push((DT_STRTAB, dynstr_va));
        dyn_entries.push((DT_STRSZ, dynstr.len() as u64));
        dyn_entries.push((DT_SYMTAB, dynsym_va));
        dyn_entries.push((DT_SYMENT, ELF64_SYM_SIZE as u64));
        dyn_entries.push((DT_GNU_HASH, gh_va));
        if !relr_bytes.is_empty() {
            dyn_entries.push((DT_RELR, relr_va));
            dyn_entries.push((DT_RELRSZ, relr_bytes.len() as u64));
            dyn_entries.push((DT_RELRENT, ELF64_RELR_SIZE as u64));
        }
        if !rela_bytes.is_empty() {
            dyn_entries.push((DT_RELA, rela_va));
            dyn_entries.push((DT_RELASZ, rela_bytes.len() as u64));
            dyn_entries.push((DT_RELAENT, ELF64_RELA_SIZE as u64));
        }
        if !jmprel_bytes.is_empty() {
            dyn_entries.push((DT_JMPREL, jmprel_va));
            dyn_entries.push((DT_PLTRELSZ, jmprel_bytes.len() as u64));
            dyn_entries.push((DT_PLTREL, DT_RELA as u64));
        }
        if !self.preinit_vals.is_empty() {
            dyn_entries.push((DT_PREINIT_ARRAY, preinit_array_vaddr));
            dyn_entries.push((DT_PREINIT_ARRAYSZ, (self.preinit_vals.len() * 8) as u64));
        }
        if !self.init_vals.is_empty() {
            dyn_entries.push((DT_INIT_ARRAY, init_array_vaddr));
            dyn_entries.push((DT_INIT_ARRAYSZ, (self.init_vals.len() * 8) as u64));
        }
        if !self.fini_vals.is_empty() {
            dyn_entries.push((DT_FINI_ARRAY, fini_array_vaddr));
            dyn_entries.push((DT_FINI_ARRAYSZ, (self.fini_vals.len() * 8) as u64));
        }
        dyn_entries.push((DT_FLAGS, DF_BIND_NOW));
        dyn_entries.push((DT_BIND_NOW, 0));
        dyn_entries.push((DT_NULL, 0));

        let mut dc = dynamic_vaddr as usize;
        for (tag, val) in &dyn_entries {
            img[dc..dc + 8].copy_from_slice(&tag.to_le_bytes());
            img[dc + 8..dc + 16].copy_from_slice(&val.to_le_bytes());
            dc += 16;
        }
        let dyn_bytes_len = (dyn_entries.len() * 16) as u64;

        let has_tls = self.tls_init_bytes.is_some();
        let phnum: u16 = if has_tls { 6 } else { 5 };
        img[0..4].copy_from_slice(&ELFMAG);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = EV_CURRENT;
        write_u16(&mut img, 16, ET_DYN);
        write_u16(&mut img, 18, self.machine.to_raw());
        write_u32(&mut img, 20, EV_CURRENT as u32);
        write_u64(&mut img, 24, self.entry_vaddr);
        write_u64(&mut img, 32, ELF64_EHDR_SIZE as u64);
        write_u16(&mut img, 52, ELF64_EHDR_SIZE as u16);
        write_u16(&mut img, 54, ELF64_PHDR_SIZE as u16);
        write_u16(&mut img, 56, phnum);

        // Phdr 0: PT_PHDR
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE,
            PT_PHDR,
            PF_R,
            ELF64_EHDR_SIZE as u64,
            ELF64_EHDR_SIZE as u64,
            (phnum as u64) * (ELF64_PHDR_SIZE as u64),
            (phnum as u64) * (ELF64_PHDR_SIZE as u64),
            8,
        );
        // Phdr 1: PT_LOAD RX
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + ELF64_PHDR_SIZE,
            PT_LOAD,
            PF_R | PF_X,
            RX_VADDR,
            RX_VADDR,
            RX_SIZE,
            RX_SIZE,
            PAGE_SIZE,
        );
        // Phdr 2: PT_LOAD RW
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE,
            PT_LOAD,
            PF_R | PF_W,
            RELRO_VADDR,
            RELRO_VADDR,
            RW_TOTAL_SIZE,
            RW_TOTAL_SIZE,
            PAGE_SIZE,
        );
        // Phdr 3: PT_DYNAMIC
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + 3 * ELF64_PHDR_SIZE,
            PT_DYNAMIC,
            PF_R | PF_W,
            dynamic_vaddr,
            dynamic_vaddr,
            dyn_bytes_len,
            dyn_bytes_len,
            8,
        );
        // Phdr 4: PT_GNU_RELRO
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + 4 * ELF64_PHDR_SIZE,
            PT_GNU_RELRO,
            PF_R,
            RELRO_VADDR,
            RELRO_VADDR,
            RELRO_SIZE,
            RELRO_SIZE,
            PAGE_SIZE,
        );
        if let Some(tva) = tls_va {
            let filesz = self.tls_init_bytes.as_ref().map_or(0, |b| b.len() as u64);
            let memsz = self.tls_memsz.max(filesz);
            write_phdr(
                &mut img,
                ELF64_EHDR_SIZE + 5 * ELF64_PHDR_SIZE,
                PT_TLS,
                PF_R,
                tva,
                tva,
                filesz,
                memsz,
                16,
            );
        }

        img
    }
}

fn push_sym(
    out: &mut Vec<u8>,
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
) {
    out.extend_from_slice(&st_name.to_le_bytes());
    out.push(st_info);
    out.push(st_other);
    out.extend_from_slice(&st_shndx.to_le_bytes());
    out.extend_from_slice(&st_value.to_le_bytes());
    out.extend_from_slice(&st_size.to_le_bytes());
}

fn push_rela(out: &mut Vec<u8>, r_offset: u64, sym_idx: u32, r_type: u32, r_addend: i64) {
    let r_info = ((sym_idx as u64) << 32) | (r_type as u64);
    out.extend_from_slice(&r_offset.to_le_bytes());
    out.extend_from_slice(&r_info.to_le_bytes());
    out.extend_from_slice(&r_addend.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    buf: &mut [u8],
    offset: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    write_u32(buf, offset, p_type);
    write_u32(buf, offset + 4, p_flags);
    write_u64(buf, offset + 8, p_offset);
    write_u64(buf, offset + 16, p_vaddr);
    write_u64(buf, offset + 24, p_vaddr);
    write_u64(buf, offset + 32, p_filesz);
    write_u64(buf, offset + 40, p_memsz);
    write_u64(buf, offset + 48, p_align);
}

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Deterministic simulated OS backend implementing `LiveBackend` with sparse page-backed memory,
/// tracking `VmoMapFile`, `SharedVmoRegistry` RO sharing, `VmoProtect` RELRO locks, and `ProcSetTls`.
struct MockLiveBackend {
    files: BTreeMap<String, Vec<u8>>,
    open_caps: BTreeMap<u32, String>,
    next_cap: u32,
    next_anon_va: u64,
    pages: BTreeMap<u64, [u8; 4096]>,
    page_prot: BTreeMap<u64, u32>,
    shared_ro_vmos: BTreeMap<(String, u64), u64>,
    shared_ro_hits: usize,
    protect_calls: Vec<(u64, u64, u32)>,
    tls_base_set: Option<u64>,
}

impl MockLiveBackend {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            open_caps: BTreeMap::new(),
            next_cap: 10,
            next_anon_va: 0x0000_7200_0000_0000,
            pages: BTreeMap::new(),
            page_prot: BTreeMap::new(),
            shared_ro_vmos: BTreeMap::new(),
            shared_ro_hits: 0,
            protect_calls: Vec::new(),
            tls_base_set: None,
        }
    }

    fn insert_file(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
    }

    fn map_preloaded(&mut self, base_va: u64, bytes: &[u8], prot: u32) {
        let pages = bytes.len().div_ceil(4096);
        for p in 0..pages {
            let mut page = [0u8; 4096];
            let src_off = p * 4096;
            let n = (bytes.len() - src_off).min(4096);
            page[..n].copy_from_slice(&bytes[src_off..src_off + n]);
            let va = base_va + (p as u64) * 4096;
            self.pages.insert(va, page);
            self.page_prot.insert(va, prot);
        }
    }
}

impl LiveBackend for MockLiveBackend {
    fn open_and_read_header(&mut self, path: &str, max_bytes: usize) -> Result<(u32, Vec<u8>), isize> {
        let Some(data) = self.files.get(path) else {
            return Err(-2);
        };
        let cap = self.next_cap;
        self.next_cap += 1;
        self.open_caps.insert(cap, path.to_string());
        let n = data.len().min(max_bytes);
        Ok((cap, data[..n].to_vec()))
    }

    fn map_file_segment(
        &mut self,
        file_cap: u32,
        file_offset: u64,
        len: u64,
        prot: u32,
        hint_va: u64,
    ) -> Result<u64, isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        let path = self.open_caps.get(&file_cap).ok_or(-9isize)?.clone();
        let file_bytes = self.files.get(&path).ok_or(-2isize)?.clone();
        let pages = (len as usize).div_ceil(4096);
        let base_va = if hint_va != 0 {
            hint_va
        } else {
            let v = self.next_anon_va;
            self.next_anon_va += (pages as u64) * 4096 + 0x1000;
            v
        };

        for p in 0..pages {
            let page_va = base_va + (p as u64) * 4096;
            let foff = file_offset + (p as u64) * 4096;
            if (prot & PROT_W) == 0 {
                if let Some(&existing) = self.shared_ro_vmos.get(&(path.clone(), foff)) {
                    self.shared_ro_hits += 1;
                    let existing_page = self.pages[&existing];
                    self.pages.insert(page_va, existing_page);
                    self.page_prot.insert(page_va, prot);
                    continue;
                }
                self.shared_ro_vmos.insert((path.clone(), foff), page_va);
            }
            let mut page = [0u8; 4096];
            if (foff as usize) < file_bytes.len() {
                let n = (file_bytes.len() - foff as usize).min(4096);
                page[..n].copy_from_slice(&file_bytes[foff as usize..foff as usize + n]);
            }
            self.pages.insert(page_va, page);
            self.page_prot.insert(page_va, prot);
        }
        Ok(base_va)
    }

    fn mmap_anon(&mut self, hint_va: u64, len: u64, prot: u32, _flags: u32) -> Result<u64, isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        let pages = (len as usize).div_ceil(4096);
        let base_va = if hint_va != 0 {
            hint_va
        } else {
            let v = self.next_anon_va;
            self.next_anon_va += (pages as u64) * 4096 + 0x1000;
            v
        };
        for p in 0..pages {
            let va = base_va + (p as u64) * 4096;
            self.pages.insert(va, [0u8; 4096]);
            self.page_prot.insert(va, prot);
        }
        Ok(base_va)
    }

    fn protect_va(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        self.protect_calls.push((addr, len, prot));
        let pages = (len as usize).div_ceil(4096);
        for p in 0..pages {
            self.page_prot.insert(addr + (p as u64) * 4096, prot);
        }
        Ok(())
    }

    fn set_tls_base(&mut self, tp: u64) -> Result<(), isize> {
        self.tls_base_set = Some(tp);
        Ok(())
    }

    fn tls_base(&self) -> u64 {
        self.tls_base_set.unwrap_or(0)
    }

    fn tlsdesc_trampolines(&self) -> (u64, u64) {
        (0x0000_7000_0000_9000, 0x0000_7000_0000_9100)
    }

    fn close_cap(&mut self, cap_id: u32) {
        self.open_caps.remove(&cap_id);
    }

    fn read_mem_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let cur = va + i as u64;
            let pva = cur & !4095;
            let off = (cur & 4095) as usize;
            let page = self.pages.get(&pva)?;
            out.push(page[off]);
        }
        Some(out)
    }

    fn read_mem_cstr(&self, va: u64, max_len: usize) -> Option<String> {
        let mut bytes = Vec::new();
        for i in 0..max_len {
            let cur = va + i as u64;
            let pva = cur & !4095;
            let off = (cur & 4095) as usize;
            let page = self.pages.get(&pva)?;
            if page[off] == 0 {
                break;
            }
            bytes.push(page[off]);
        }
        String::from_utf8(bytes).ok()
    }

    fn read_mem_u64(&self, va: u64) -> Option<u64> {
        let bytes = self.read_mem_bytes(va, 8)?;
        Some(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn write_mem_u64(&mut self, va: u64, val: u64) -> bool {
        self.copy_to_mem(va, &val.to_le_bytes())
    }

    fn copy_to_mem(&mut self, dst_va: u64, src: &[u8]) -> bool {
        for (i, &b) in src.iter().enumerate() {
            let cur = dst_va + i as u64;
            let pva = cur & !4095;
            let off = (cur & 4095) as usize;
            let Some(page) = self.pages.get_mut(&pva) else {
                return false;
            };
            page[off] = b;
        }
        true
    }

    fn zero_mem(&mut self, dst_va: u64, len: usize) -> bool {
        for i in 0..len {
            let cur = dst_va + i as u64;
            let pva = cur & !4095;
            let off = (cur & 4095) as usize;
            let Some(page) = self.pages.get_mut(&pva) else {
                return false;
            };
            page[off] = 0;
        }
        true
    }
}

#[test]
fn test_sysv_stack_and_auxv_parser_plus_search_paths() {
    let arg0 = b"/apps/firefox/firefox\0";
    let arg1 = b"--headless\0";
    let env0 = b"PATH=/bin\0";
    let env1 = b"LD_LIBRARY_PATH=/apps/firefox:/custom/lib\0";
    let execfn = b"/apps/firefox/firefox\0";
    let rand_bytes = [0xA5u8; 16];

    let words: Vec<u64> = vec![
        2,
        arg0.as_ptr() as u64,
        arg1.as_ptr() as u64,
        0,
        env0.as_ptr() as u64,
        env1.as_ptr() as u64,
        0,
        AT_PHDR,
        0x0040_0040,
        AT_PHENT,
        56,
        AT_PHNUM,
        6,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0x0000_7000_0000_0000,
        AT_FLAGS,
        0,
        AT_ENTRY,
        0x0040_1234,
        AT_UID,
        1000,
        AT_EUID,
        1000,
        AT_GID,
        1000,
        AT_EGID,
        1000,
        AT_RANDOM,
        rand_bytes.as_ptr() as u64,
        AT_EXECFN,
        execfn.as_ptr() as u64,
        AT_DINO_BOOT_CAP,
        42,
        AT_NULL,
        0,
    ];

    let raw = unsafe { parse_sysv_stack_raw(words.as_ptr()) }.expect("parse raw auxv");
    assert_eq!(raw.argc, 2);
    assert_eq!(raw.envc, 2);
    assert_eq!(raw.auxv.phdr, 0x0040_0040);
    assert_eq!(raw.auxv.phent, 56);
    assert_eq!(raw.auxv.phnum, 6);
    assert_eq!(raw.auxv.pagesz, 4096);
    assert_eq!(raw.auxv.base, 0x0000_7000_0000_0000);
    assert_eq!(raw.auxv.entry, 0x0040_1234);
    assert_eq!(raw.auxv.uid, 1000);
    assert_eq!(raw.auxv.dino_boot_cap, 42);

    let view = unsafe { SysvStackView::from_raw(&raw) };
    assert_eq!(view.argv, vec!["/apps/firefox/firefox", "--headless"]);
    assert_eq!(
        view.ld_library_path(),
        Some("/apps/firefox:/custom/lib")
    );
    assert_eq!(view.execfn.as_deref(), Some("/apps/firefox/firefox"));

    // Verify search path priority (`LD_LIBRARY_PATH` + `DT_RUNPATH` + default system dirs).
    let dirs = build_search_paths(
        Some("/opt/runpath"),
        Some("/ignored/rpath"),
        view.ld_library_path(),
    );
    assert_eq!(dirs[0], "/apps/firefox");
    assert_eq!(dirs[1], "/custom/lib");
    assert_eq!(dirs[2], "/opt/runpath");
    for d in DEFAULT_LIB_DIRS {
        assert!(dirs.iter().any(|x| x == d), "missing default dir {d}");
    }
}

#[test]
fn test_zero_alloc_self_relocate_at_base_for_aarch64_and_x86_64() {
    for (machine, rel_type) in [
        (Elf64Machine::AArch64, R_AARCH64_RELATIVE),
        (Elf64Machine::X86_64, R_X86_64_RELATIVE),
    ] {
        let mut interp = ElfSpec::new("ld-dino.so", machine);
        interp.relr_slots = vec![
            (RELRO_VADDR + 0x400, 0x1100),
            (RELRO_VADDR + 0x408, 0x1200),
        ];
        interp.rela_entries = vec![RelaEnt {
            r_offset: RELRO_VADDR + 0x480,
            sym_name: None,
            r_type: rel_type,
            r_addend: 0x1337,
        }];
        let mut image = interp.build();
        let at_base = image.as_mut_ptr() as u64;
        let count = unsafe { self_relocate_at_base(at_base) }.expect("self-relocate");
        assert_eq!(count, 3);

        let r0 = u64::from_le_bytes(
            image[(RELRO_VADDR + 0x400) as usize..(RELRO_VADDR + 0x408) as usize]
                .try_into()
                .unwrap(),
        );
        let r1 = u64::from_le_bytes(
            image[(RELRO_VADDR + 0x408) as usize..(RELRO_VADDR + 0x410) as usize]
                .try_into()
                .unwrap(),
        );
        let r2 = u64::from_le_bytes(
            image[(RELRO_VADDR + 0x480) as usize..(RELRO_VADDR + 0x488) as usize]
                .try_into()
                .unwrap(),
        );
        assert_eq!(r0, at_base + 0x1100);
        assert_eq!(r1, at_base + 0x1200);
        assert_eq!(r2, at_base + 0x1337);
    }
}

#[test]
fn test_full_pt_interp_multi_dso_bootstrap_tls_relro_and_dl_cabi() {
    let mut backend = MockLiveBackend::new();

    // 1. `/sdk/lib/libb.so`: leaf DSO with TLS variable `tls_counter` + exported `b_compute`
    let mut libb = ElfSpec::new("libb.so", Elf64Machine::AArch64);
    libb.tls_init_bytes = Some(vec![0x42, 0x00, 0x00, 0x00, 0x99, 0x00, 0x00, 0x00]);
    libb.tls_memsz = 32;
    libb.exports = vec![
        Export { name: "b_compute".into(), vaddr: 0x1100, sym_type: STT_FUNC },
        Export { name: "tls_counter".into(), vaddr: 0x08, sym_type: STT_TLS },
    ];
    libb.init_vals = vec![0x1020];
    libb.fini_vals = vec![0x1030];
    backend.insert_file("/sdk/lib/libb.so", libb.build());

    // 2. `/apps/firefox/liba.so`: depends on `libb.so`, has `DT_RELR`, `GLOB_DAT`, `JUMP_SLOT`, TLS relocs
    let mut liba = ElfSpec::new("liba.so", Elf64Machine::AArch64);
    liba.needed = vec!["libb.so".into()];
    liba.exports = vec![Export { name: "a_entry".into(), vaddr: 0x1200, sym_type: STT_FUNC }];
    liba.imports = vec![
        Import { name: "b_compute".into(), sym_type: STT_FUNC },
        Import { name: "tls_counter".into(), sym_type: STT_TLS },
    ];
    liba.init_vals = vec![0x1040];
    liba.relr_slots = vec![(RELRO_VADDR + 0x500, 0x1200)];
    liba.rela_entries = vec![
        RelaEnt {
            r_offset: RELRO_VADDR + 0x520,
            sym_name: Some("tls_counter".into()),
            r_type: R_AARCH64_TLS_DTPMOD,
            r_addend: 0,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x528,
            sym_name: Some("tls_counter".into()),
            r_type: R_AARCH64_TLS_DTPREL,
            r_addend: 0,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x530,
            sym_name: Some("tls_counter".into()),
            r_type: R_AARCH64_TLS_TPREL,
            r_addend: 0,
        },
    ];
    liba.jmprel_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x540,
        sym_name: Some("b_compute".into()),
        r_type: R_AARCH64_JUMP_SLOT,
        r_addend: 0,
    }];
    backend.insert_file("/apps/firefox/liba.so", liba.build());

    // 3. `/usr/lib/libplugin.so`: loaded later via `c_dlopen("libplugin.so", RTLD_NOW | RTLD_GLOBAL)`
    let mut plugin = ElfSpec::new("libplugin.so", Elf64Machine::AArch64);
    plugin.needed = vec!["liba.so".into()];
    plugin.exports = vec![Export { name: "plugin_run".into(), vaddr: 0x1500, sym_type: STT_FUNC }];
    plugin.imports = vec![Import { name: "a_entry".into(), sym_type: STT_FUNC }];
    plugin.rela_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x600,
        sym_name: Some("a_entry".into()),
        r_type: R_AARCH64_GLOB_DAT,
        r_addend: 0,
    }];
    backend.insert_file("/usr/lib/libplugin.so", plugin.build());

    // 4. Main executable mapped by kernel at `MAIN_BASE = 0x0040_0000`
    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("main", Elf64Machine::AArch64);
    main_spec.needed = vec!["liba.so".into()];
    main_spec.entry_vaddr = 0x1880;
    main_spec.imports = vec![
        Import { name: "a_entry".into(), sym_type: STT_FUNC },
        Import { name: "b_compute".into(), sym_type: STT_FUNC },
    ];
    main_spec.preinit_vals = vec![0x1010];
    main_spec.init_vals = vec![0x1060];
    main_spec.rela_entries = vec![
        RelaEnt {
            r_offset: RELRO_VADDR + 0x700,
            sym_name: None,
            r_type: R_AARCH64_RELATIVE,
            r_addend: 0x1777,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x708,
            sym_name: Some("a_entry".into()),
            r_type: R_AARCH64_ABS64,
            r_addend: 0,
        },
    ];
    main_spec.jmprel_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x710,
        sym_name: Some("b_compute".into()),
        r_type: R_AARCH64_JUMP_SLOT,
        r_addend: 0,
    }];
    let main_bytes = main_spec.build();
    backend.map_preloaded(main_base, &main_bytes, PROT_R | PROT_W);

    // 5. Build simulated SysV stack + `auxv`
    let exec_path = b"/bin/main\0";
    let arg0 = b"/bin/main\0";
    let env0 = b"PATH=/bin\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        env0.as_ptr() as u64,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1880,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_DINO_BOOT_CAP,
        99,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::new(backend);
    let boot = linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("bootstrap_from_stack");

    assert_eq!(boot.entry_va, main_base + 0x1880);
    assert_eq!(boot.stack_sp, stack_words.as_ptr() as u64);

    let libb_h = linker.handle_by_name("libb.so").unwrap();
    let liba_h = linker.handle_by_name("liba.so").unwrap();
    let libb_bias = linker.dso(libb_h).unwrap().load_bias;
    let liba_bias = linker.dso(liba_h).unwrap().load_bias;

    // Verify topological constructor order: main preinit, then libb -> liba -> main init!
    assert_eq!(boot.preinit_addrs, vec![main_base + 0x1010]);
    assert_eq!(
        boot.init_addrs,
        vec![libb_bias + 0x1020, liba_bias + 0x1040, main_base + 0x1060]
    );

    // Verify `DT_RELR`, `DT_RELA`, and `DT_JMPREL` values in live memory!
    assert_eq!(
        linker.backend().read_mem_u64(liba_bias + RELRO_VADDR + 0x500),
        Some(liba_bias + 0x1200)
    );
    assert_eq!(
        linker.backend().read_mem_u64(liba_bias + RELRO_VADDR + 0x540),
        Some(libb_bias + 0x1100)
    );
    assert_eq!(
        linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x700),
        Some(main_base + 0x1777)
    );
    assert_eq!(
        linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x708),
        Some(liba_bias + 0x1200)
    );
    assert_eq!(
        linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x710),
        Some(libb_bias + 0x1100)
    );

    // Verify TLS relocations + static TLS initialization + `__tls_get_addr`!
    let dtpmod = linker
        .backend()
        .read_mem_u64(liba_bias + RELRO_VADDR + 0x520)
        .unwrap();
    let dtprel = linker
        .backend()
        .read_mem_u64(liba_bias + RELRO_VADDR + 0x528)
        .unwrap();
    let tprel = linker
        .backend()
        .read_mem_u64(liba_bias + RELRO_VADDR + 0x530)
        .unwrap();
    assert_eq!(dtpmod, 1);
    assert_eq!(dtprel, 0x08);
    assert_eq!(tprel, 16 + 0x08);
    assert_eq!(linker.backend().tls_base_set, Some(boot.tls_tp));

    let tls_addr = linker.c_tls_get_addr(TlsIndex {
        ti_module: dtpmod as usize,
        ti_offset: dtprel as usize,
    });
    assert_ne!(tls_addr, 0);
    // Byte at offset 0x04 inside libb.so `.tdata` was 0x99; read u32 at offset 0x04 in live TLS block:
    let tls_bytes = linker.backend().read_mem_bytes(tls_addr - 0x08, 8).unwrap();
    assert_eq!(tls_bytes[0], 0x42);
    assert_eq!(tls_bytes[4], 0x99);

    // Verify `PT_GNU_RELRO` was protected strictly `PROT_R` (never RWX!) for all 3 modules.
    assert_eq!(linker.backend().protect_calls.len(), 3);
    for &(addr, len, prot) in &linker.backend().protect_calls {
        assert_eq!(prot, PROT_R);
        assert_eq!(len, PAGE_SIZE);
        assert_eq!(addr & 4095, 0);
    }

    // Verify `dlopen`, `dlsym`, `dladdr`, `dlerror`, and `dlclose`!
    let plugin_h = linker.c_dlopen(Some("libplugin.so"), RTLD_NOW | RTLD_GLOBAL);
    assert_ne!(plugin_h, 0);
    let plugin_sym = linker.c_dlsym(plugin_h, "plugin_run");
    let plugin_bias = linker
        .dso(ld_dino::DsoHandle(plugin_h as u32))
        .unwrap()
        .load_bias;
    assert_eq!(plugin_sym, plugin_bias + 0x1500);
    assert_eq!(
        linker.c_dlsym(RTLD_DEFAULT_ADDR, "plugin_run"),
        plugin_bias + 0x1500
    );

    // `dladdr` resolves symbol + DSO fname
    let dl_info = linker.c_dladdr(plugin_bias + 0x1510).expect("dladdr");
    assert_eq!(dl_info.dli_fbase as u64, plugin_bias);
    assert_eq!(dl_info.dli_saddr as u64, plugin_bias + 0x1500);

    // Missing `dlopen` populates `dlerror`
    assert_eq!(linker.c_dlopen(Some("libnonexistent.so"), RTLD_NOW), 0);
    assert!(!linker.c_dlerror().is_null());

    // `dlclose` unloads plugin cleanly
    assert_eq!(linker.c_dlclose(plugin_h), 0);
    assert!(linker.handle_by_name("libplugin.so").is_none());
}

#[test]
fn test_large_16mib_rodata_demand_paging_metadata_and_ro_sharing() {
    // Build a DSO with a 16 MiB (> 10 MiB!) read-only `.rodata` PT_LOAD segment
    // (`p_filesz = 4096`, `p_memsz = 16 MiB`), verifying O(1) demand-paging metadata
    // without allocating 16 MiB of heap per process and full cross-process RO sharing!
    let sixteen_mib = 16 * 1024 * 1024u64;
    let mut img = vec![0u8; 0x3000];

    let mut dynstr: Vec<u8> = vec![0];
    let soname_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libhuge.so\0");
    let sym_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"huge_ro_sym\0");

    let gh_builder = GnuHashBuilder::tuned(1, 1);
    let built_gh = gh_builder.build(&["huge_ro_sym"]);

    let mut dynsym = Vec::new();
    dynsym.extend_from_slice(&[0u8; ELF64_SYM_SIZE]);
    push_sym(&mut dynsym, sym_off, (STB_GLOBAL << 4) | STT_FUNC, 0, 1, 0x1100, 32);

    let mut c = 0x200usize;
    let place = |buf: &mut [u8], cur: &mut usize, data: &[u8]| -> u64 {
        *cur = (*cur + 7) & !7;
        let s = *cur;
        buf[s..s + data.len()].copy_from_slice(data);
        *cur += data.len();
        s as u64
    };
    let dynstr_va = place(&mut img, &mut c, &dynstr);
    let dynsym_va = place(&mut img, &mut c, &dynsym);
    let gh_va = place(&mut img, &mut c, &built_gh.section_bytes);

    // Stamp magic bytes at the start of the 16 MiB `.rodata` segment (file offset 0x1000, vaddr 0x1_0000)
    img[0x1000..0x1008].copy_from_slice(&0xCAFE_BABE_1234_5678u64.to_le_bytes());

    let dynamic_vaddr = 0x2000_0000u64;
    let dyn_entries = [
        (DT_SONAME, soname_off as u64),
        (DT_STRTAB, dynstr_va),
        (DT_STRSZ, dynstr.len() as u64),
        (DT_SYMTAB, dynsym_va),
        (DT_SYMENT, ELF64_SYM_SIZE as u64),
        (DT_GNU_HASH, gh_va),
        (DT_FLAGS, DF_BIND_NOW),
        (DT_NULL, 0),
    ];
    let mut dc = 0x2000usize;
    for (tag, val) in dyn_entries {
        img[dc..dc + 8].copy_from_slice(&tag.to_le_bytes());
        img[dc + 8..dc + 16].copy_from_slice(&val.to_le_bytes());
        dc += 16;
    }

    img[0..4].copy_from_slice(&ELFMAG);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = EV_CURRENT;
    write_u16(&mut img, 16, ET_DYN);
    write_u16(&mut img, 18, Elf64Machine::AArch64.to_raw());
    write_u32(&mut img, 20, EV_CURRENT as u32);
    write_u64(&mut img, 24, 0x1000);
    write_u64(&mut img, 32, ELF64_EHDR_SIZE as u64);
    write_u16(&mut img, 52, ELF64_EHDR_SIZE as u16);
    write_u16(&mut img, 54, ELF64_PHDR_SIZE as u16);
    write_u16(&mut img, 56, 4);

    // Phdr 0: RX metadata/code (0x0000..0x1000)
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE,
        PT_LOAD,
        PF_R | PF_X,
        0,
        0,
        0x1000,
        0x1000,
        PAGE_SIZE,
    );
    // Phdr 1: 16 MiB PF_R `.rodata` demand-paged segment (0x1_0000 .. 0x101_0000)
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE + ELF64_PHDR_SIZE,
        PT_LOAD,
        PF_R,
        0x1000,
        0x1_0000,
        0x1000,
        sixteen_mib,
        PAGE_SIZE,
    );
    // Phdr 2: RW dynamic segment at 0x2000_0000 (file offset 0x2000)
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE,
        PT_LOAD,
        PF_R | PF_W,
        0x2000,
        dynamic_vaddr,
        0x1000,
        0x1000,
        PAGE_SIZE,
    );
    // Phdr 3: PT_DYNAMIC
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE + 3 * ELF64_PHDR_SIZE,
        PT_DYNAMIC,
        PF_R | PF_W,
        0x2000,
        dynamic_vaddr,
        (dyn_entries.len() * 16) as u64,
        (dyn_entries.len() * 16) as u64,
        8,
    );

    let mut store = InMemoryDsoStore::new();
    store.insert("libhuge.so", img);

    let mut shared_vmos = SharedVmoRegistry::new();
    let mut proc_a = DynamicLinker::with_base_address(0x0000_7f10_0000_0000);
    let mut proc_b = DynamicLinker::with_base_address(0x0000_7f30_0000_0000);

    let h_a = proc_a
        .dlopen_with_vmo_registry("libhuge.so", &store, &mut shared_vmos)
        .expect("proc_a dlopen 16 MiB DSO");
    let h_b = proc_b
        .dlopen_with_vmo_registry("libhuge.so", &store, &mut shared_vmos)
        .expect("proc_b dlopen 16 MiB DSO");

    let ro_seg = &proc_a.dso(h_a).unwrap().segments[1];
    assert!(matches!(ro_seg.mapping_kind, VmoMappingKind::SharedReadOnlyVmo(_)));
    let info = ro_seg.demand_info.expect("demand metadata present");
    assert!(info.is_demand_deferred);
    assert!(info.is_shared_ro);
    assert_eq!(info.page_count, 4096);
    assert_eq!(info.mem_size, sixteen_mib);

    assert_eq!(proc_a.metrics().demand_ro_pages_reserved, 4096);
    assert_eq!(proc_a.metrics().shared_ro_pages_mapped, 4097); // 1 RX + 4096 RO
    assert_eq!(proc_b.metrics().shared_ro_pages_saved, 4097); // 100% deduplicated across processes!

    // File-backed prefix & demand-zero tail both read accurately!
    assert_eq!(
        proc_a.read_u64_with_registry(h_a, 0x1_0000, &shared_vmos),
        Some(0xCAFE_BABE_1234_5678)
    );
    assert_eq!(
        proc_b.read_u64_with_registry(h_b, 0x1_0000 + 8 * 1024 * 1024, &shared_vmos),
        Some(0)
    );
}

#[test]
fn test_at_base_interp_registration_init_split_and_c_dlopen_inits() {
    let mut backend = MockLiveBackend::new();

    // 1. Live `ld-dino.so` mapped by kernel at `AT_BASE` (intentionally NOT placed in VFS).
    let interp_base: u64 = 0x0000_7000_0000_0000;
    let mut interp_spec = ElfSpec::new("ld-dino.so", Elf64Machine::AArch64);
    interp_spec.exports = vec![
        Export { name: "dlopen".into(), vaddr: 0x1400, sym_type: STT_FUNC },
        Export { name: "dlsym".into(), vaddr: 0x1410, sym_type: STT_FUNC },
        Export { name: "dlclose".into(), vaddr: 0x1420, sym_type: STT_FUNC },
        Export { name: "dlerror".into(), vaddr: 0x1430, sym_type: STT_FUNC },
        Export { name: "dladdr".into(), vaddr: 0x1440, sym_type: STT_FUNC },
        Export { name: "__tls_get_addr".into(), vaddr: 0x1450, sym_type: STT_FUNC },
    ];
    backend.map_preloaded(interp_base, &interp_spec.build(), PROT_R | PROT_W);

    // 2. `/lib/libdep.so`: depends on `ld-dino.so` and imports `dlopen` + `dlsym`.
    let mut dep_spec = ElfSpec::new("libdep.so", Elf64Machine::AArch64);
    dep_spec.needed = vec!["ld-dino.so".into()];
    dep_spec.init_vals = vec![0x1110];
    dep_spec.exports = vec![Export { name: "dep_fn".into(), vaddr: 0x1200, sym_type: STT_FUNC }];
    dep_spec.imports = vec![
        Import { name: "dlopen".into(), sym_type: STT_FUNC },
        Import { name: "dlsym".into(), sym_type: STT_FUNC },
    ];
    dep_spec.rela_entries = vec![
        RelaEnt {
            r_offset: RELRO_VADDR + 0x500,
            sym_name: Some("dlopen".into()),
            r_type: R_AARCH64_GLOB_DAT,
            r_addend: 0,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x508,
            sym_name: Some("dlsym".into()),
            r_type: R_AARCH64_GLOB_DAT,
            r_addend: 0,
        },
    ];
    backend.insert_file("/lib/libdep.so", dep_spec.build());

    // 3. `/lib/liblate_sub.so` & `/lib/liblate.so` for `c_dlopen_with_inits` constructor order test.
    let mut late_sub = ElfSpec::new("liblate_sub.so", Elf64Machine::AArch64);
    late_sub.init_vals = vec![0x1210];
    late_sub.exports = vec![Export { name: "sub_fn".into(), vaddr: 0x1300, sym_type: STT_FUNC }];
    backend.insert_file("/lib/liblate_sub.so", late_sub.build());

    let mut late = ElfSpec::new("liblate.so", Elf64Machine::AArch64);
    late.needed = vec!["liblate_sub.so".into()];
    late.init_vals = vec![0x1220];
    late.imports = vec![Import { name: "sub_fn".into(), sym_type: STT_FUNC }];
    late.rela_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x510,
        sym_name: Some("sub_fn".into()),
        r_type: R_AARCH64_GLOB_DAT,
        r_addend: 0,
    }];
    backend.insert_file("/lib/liblate.so", late.build());

    // 4. Main executable referencing `ld-dino.so` + `libdep.so` + `__tls_get_addr`.
    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("main", Elf64Machine::AArch64);
    main_spec.needed = vec!["libdep.so".into(), "ld-dino.so".into()];
    main_spec.entry_vaddr = 0x1880;
    main_spec.preinit_vals = vec![0x1008];
    main_spec.init_vals = vec![0x1060];
    main_spec.imports = vec![
        Import { name: "dep_fn".into(), sym_type: STT_FUNC },
        Import { name: "__tls_get_addr".into(), sym_type: STT_FUNC },
    ];
    main_spec.rela_entries = vec![
        RelaEnt {
            r_offset: RELRO_VADDR + 0x700,
            sym_name: Some("dep_fn".into()),
            r_type: R_AARCH64_ABS64,
            r_addend: 0,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x708,
            sym_name: Some("__tls_get_addr".into()),
            r_type: R_AARCH64_GLOB_DAT,
            r_addend: 0,
        },
    ];
    backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/bin/main\0";
    let arg0 = b"/bin/main\0";
    let env0 = b"PATH=/bin\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        env0.as_ptr() as u64,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        interp_base,
        AT_ENTRY,
        main_base + 0x1880,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    let boot = linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("bootstrap with AT_BASE");

    let interp_h = linker.handle_by_name("ld-dino.so").expect("ld-dino.so registered");
    assert_eq!(linker.handle_by_name("/lib/ld-dino.so"), Some(interp_h));
    let dep_h = linker.handle_by_name("libdep.so").expect("libdep loaded");
    let dep_bias = linker.dso(dep_h).unwrap().load_bias;

    // `libdep.so` and `main` resolved `dlopen`/`dlsym`/`__tls_get_addr` to `AT_BASE` exports.
    assert_eq!(
        linker.backend().read_mem_u64(dep_bias + RELRO_VADDR + 0x500),
        Some(interp_base + 0x1400)
    );
    assert_eq!(
        linker.backend().read_mem_u64(dep_bias + RELRO_VADDR + 0x508),
        Some(interp_base + 0x1410)
    );
    assert_eq!(
        linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x708),
        Some(interp_base + 0x1450)
    );

    // `ld-dino.so` RELRO was locked `PROT_R`.
    assert!(linker
        .backend()
        .protect_calls
        .iter()
        .any(|&(addr, len, prot)| addr == interp_base + RELRO_VADDR && len == PAGE_SIZE && prot == PROT_R));

    // `dso_init_addrs` excludes `main`'s `.init_array` (handled by libc `__libc_start_main`).
    assert_eq!(boot.preinit_addrs, vec![main_base + 0x1008]);
    assert_eq!(boot.dso_init_addrs, vec![dep_bias + 0x1110]);
    assert_eq!(boot.main_init_addrs, vec![main_base + 0x1060]);
    assert_eq!(boot.init_addrs, vec![dep_bias + 0x1110, main_base + 0x1060]);

    // `c_dlopen_with_inits` returns newly loaded `.init_array` addrs once in topological order.
    let (late_h, late_inits) = linker.c_dlopen_with_inits(Some("liblate.so"), RTLD_NOW);
    assert_ne!(late_h, 0);
    let late_sub_bias = linker
        .dso(linker.handle_by_name("liblate_sub.so").unwrap())
        .unwrap()
        .load_bias;
    let late_bias = linker
        .dso(ld_dino::DsoHandle(late_h as u32))
        .unwrap()
        .load_bias;
    assert_eq!(late_inits, vec![late_sub_bias + 0x1210, late_bias + 0x1220]);

    let (late_h2, late_inits2) = linker.c_dlopen_with_inits(Some("liblate.so"), RTLD_NOW);
    assert_eq!(late_h2, late_h);
    assert!(late_inits2.is_empty());
}

#[test]
fn test_parse_dynamic_and_gnu_hash_respects_exact_strsz_at_segment_end() {
    // Construct a minimal mapped 2-page ELF where `.dynstr` sits at the exact end of page 1
    // (`0x1fc0..0x2000`), with NO page mapped at `0x2000..`, proving `parse_dynamic_in_memory`
    // and `parse_gnu_hash_in_memory` never over-read past `DT_STRSZ`.
    let base: u64 = 0x0040_0000;
    let mut mem = vec![0u8; 0x2000];

    // String table placed flush at `0x1fd0..0x2000` (48 bytes).
    let strtab_va = 0x1fd0u64;
    let mut dynstr = Vec::new();
    dynstr.push(0); // 0
    let sym_off = dynstr.len() as u64;
    dynstr.extend_from_slice(b"tiny_sym\0");
    assert!(dynstr.len() <= 48);
    let strsz = dynstr.len() as u64;
    mem[strtab_va as usize..strtab_va as usize + dynstr.len()].copy_from_slice(&dynstr);

    // Symtab at 0x1100: [0] STN_UNDEF, [1] tiny_sym
    let symtab_va = 0x1100u64;
    write_u32(&mut mem, symtab_va as usize + ELF64_SYM_SIZE, sym_off as u32);
    mem[symtab_va as usize + ELF64_SYM_SIZE + 4] = (STB_GLOBAL << 4) | STT_FUNC;
    write_u16(&mut mem, symtab_va as usize + ELF64_SYM_SIZE + 6, 1);
    write_u64(&mut mem, symtab_va as usize + ELF64_SYM_SIZE + 8, base + 0x1050);

    // GNU hash at 0x1200 (1 bucket, symoffset=1, bloom_size=1, shift=6, 1 chain word).
    let gh_va = 0x1200u64;
    let h = ld_dino::gnu_hash(b"tiny_sym");
    let mut gh = Vec::new();
    gh.extend_from_slice(&1u32.to_le_bytes());
    gh.extend_from_slice(&1u32.to_le_bytes());
    gh.extend_from_slice(&1u32.to_le_bytes());
    gh.extend_from_slice(&6u32.to_le_bytes());
    let bloom = (1u64 << (h % 64)) | (1u64 << ((h >> 6) % 64));
    gh.extend_from_slice(&bloom.to_le_bytes());
    gh.extend_from_slice(&1u32.to_le_bytes());
    gh.extend_from_slice(&((h & !1) | 1).to_le_bytes());
    mem[gh_va as usize..gh_va as usize + gh.len()].copy_from_slice(&gh);

    // Dynamic entries at 0x1300
    let dyn_va = 0x1300u64;
    let dyn_entries = [
        (DT_STRTAB, base + strtab_va),
        (DT_STRSZ, strsz),
        (DT_SYMTAB, base + symtab_va),
        (DT_SYMENT, ELF64_SYM_SIZE as u64),
        (DT_GNU_HASH, base + gh_va),
        (DT_NULL, 0),
    ];
    for (idx, (tag, val)) in dyn_entries.iter().enumerate() {
        let off = dyn_va as usize + idx * ld_dino::elf64::ELF64_DYN_SIZE;
        mem[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        mem[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // Ehdr + 2 Phdrs (PT_LOAD 0x0..0x2000, PT_DYNAMIC)
    mem[0..4].copy_from_slice(&ELFMAG);
    mem[4] = ELFCLASS64;
    mem[5] = ELFDATA2LSB;
    mem[6] = EV_CURRENT;
    write_u16(&mut mem, 16, ld_dino::elf64::ET_EXEC);
    write_u16(&mut mem, 18, Elf64Machine::AArch64.to_raw());
    write_u32(&mut mem, 20, EV_CURRENT as u32);
    write_u64(&mut mem, 24, base + 0x1050);
    write_u64(&mut mem, 32, ELF64_EHDR_SIZE as u64);
    write_u16(&mut mem, 52, ELF64_EHDR_SIZE as u16);
    write_u16(&mut mem, 54, ELF64_PHDR_SIZE as u16);
    write_u16(&mut mem, 56, 2);
    write_phdr(
        &mut mem,
        ELF64_EHDR_SIZE,
        PT_LOAD,
        PF_R | PF_W,
        0,
        base,
        0x2000,
        0x2000,
        PAGE_SIZE,
    );
    write_phdr(
        &mut mem,
        ELF64_EHDR_SIZE + ELF64_PHDR_SIZE,
        PT_DYNAMIC,
        PF_R | PF_W,
        dyn_va,
        base + dyn_va,
        (dyn_entries.len() * ld_dino::elf64::ELF64_DYN_SIZE) as u64,
        (dyn_entries.len() * ld_dino::elf64::ELF64_DYN_SIZE) as u64,
        8,
    );

    let mut backend = MockLiveBackend::new();
    backend.map_preloaded(base, &mem, PROT_R | PROT_W);

    let exec_path = b"/bin/tiny\0";
    let arg0 = b"/bin/tiny\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        2,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        base + 0x1050,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("bootstrap must not read past DT_STRSZ at segment end");
    assert_eq!(linker.c_dlsym(RTLD_DEFAULT_ADDR, "tiny_sym"), base + 0x1050);
}

#[test]
fn test_variant_ii_x86_64_tls_offset_vs_variant_i_aarch64_gap() {
    // Variant II (`Elf64Machine::X86_64`): `main` with `PT_TLS { memsz: 4, align: 4 }`
    // must place static TLS directly below `%fs:0` (`static_tp_offset == -4`, NOT `-20`).
    let mut x86_backend = MockLiveBackend::new();
    let main_base: u64 = 0x0040_0000;
    let mut x86_spec = ElfSpec::new("dyn_suite", Elf64Machine::X86_64);
    x86_spec.entry_vaddr = 0x1200;
    x86_spec.tls_init_bytes = Some(0x1122_3344u32.to_le_bytes().to_vec());
    x86_spec.tls_memsz = 4;
    x86_spec.exports = vec![Export {
        name: "tls_word".into(),
        vaddr: 0,
        sym_type: STT_TLS,
    }];
    x86_spec.rela_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x500,
        sym_name: Some("tls_word".into()),
        r_type: ld_dino::reloc::R_X86_64_TPOFF64,
        r_addend: 0,
    }];
    x86_backend.map_preloaded(main_base, &x86_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/bin/dyn_suite\0";
    let arg0 = b"/bin/dyn_suite\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        6, // ElfSpec with tls_memsz > 0 emits 6 phdrs (PHDR, LOAD RX, LOAD RW, DYNAMIC, RELRO, TLS)
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1200,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut x86_linker = LiveLinker::with_base_address(x86_backend, 0x0000_7f80_0000_0000);
    let x86_boot = x86_linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::X86_64)
        .expect("x86_64 bootstrap");

    let x86_main_h = x86_linker.handle_by_name("/bin/dyn_suite").unwrap();
    let x86_tls = x86_linker.dso(x86_main_h).unwrap().tls_module.unwrap();
    assert_eq!(x86_tls.static_tp_offset, -4);
    assert_eq!(
        x86_linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x500),
        Some((-4i64) as u64)
    );
    // Live TLS bytes sit directly at `%fs:0 - 4` (`tp - 4`), and `*tp == tp`.
    assert_eq!(
        x86_linker.backend().read_mem_u64(x86_boot.tls_tp),
        Some(x86_boot.tls_tp)
    );
    let live_tls_word = x86_linker
        .backend()
        .read_mem_bytes(x86_boot.tls_tp - 4, 4)
        .unwrap();
    assert_eq!(live_tls_word, 0x1122_3344u32.to_le_bytes());

    // Variant I (`Elf64Machine::AArch64`): keeps `GAP_ABOVE_TP == 16`.
    let mut arm_backend = MockLiveBackend::new();
    let mut arm_spec = ElfSpec::new("dyn_suite", Elf64Machine::AArch64);
    arm_spec.entry_vaddr = 0x1200;
    arm_spec.tls_init_bytes = Some(0x1122_3344u32.to_le_bytes().to_vec());
    arm_spec.tls_memsz = 4;
    arm_spec.exports = vec![Export {
        name: "tls_word".into(),
        vaddr: 0,
        sym_type: STT_TLS,
    }];
    arm_spec.rela_entries = vec![RelaEnt {
        r_offset: RELRO_VADDR + 0x500,
        sym_name: Some("tls_word".into()),
        r_type: R_AARCH64_TLS_TPREL,
        r_addend: 0,
    }];
    arm_backend.map_preloaded(main_base, &arm_spec.build(), PROT_R | PROT_W);

    let mut arm_linker = LiveLinker::with_base_address(arm_backend, 0x0000_7f80_0000_0000);
    let arm_boot = arm_linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("aarch64 bootstrap");

    let arm_main_h = arm_linker.handle_by_name("/bin/dyn_suite").unwrap();
    let arm_tls = arm_linker.dso(arm_main_h).unwrap().tls_module.unwrap();
    assert_eq!(arm_tls.static_tp_offset, 16);
    assert_eq!(
        arm_linker.backend().read_mem_u64(main_base + RELRO_VADDR + 0x500),
        Some(16)
    );
    let arm_live_tls_word = arm_linker
        .backend()
        .read_mem_bytes(arm_boot.tls_tp + 16, 4)
        .unwrap();
    assert_eq!(arm_live_tls_word, 0x1122_3344u32.to_le_bytes());
}

#[test]
fn test_multithread_c_tls_get_addr_uses_calling_thread_tp_for_x86_64_and_aarch64() {
    // Verify `-fPIC` DSO General Dynamic TLS (`__tls_get_addr`) resolves relative to
    // the calling thread's live hardware TP (`LiveBackend::tls_base()`), NOT the main
    // thread's `dtv_addrs[mod_id]`, for both Variant II (`X86_64`) and Variant I (`AArch64`).
    for machine in [Elf64Machine::X86_64, Elf64Machine::AArch64] {
        let mut backend = MockLiveBackend::new();

        // Shared DSO (`libpic.so`) with a 16-byte TLS block (`mod_id = 1` or `2`)
        let mut dso_spec = ElfSpec::new("libpic.so", machine);
        dso_spec.tls_init_bytes = Some(vec![0xAA; 8]);
        dso_spec.tls_memsz = 16;
        dso_spec.exports = vec![Export {
            name: "dso_tls_var".into(),
            vaddr: 0x08,
            sym_type: STT_TLS,
        }];
        backend.insert_file("/lib/libpic.so", dso_spec.build());

        // Main executable also has a 4-byte TLS block + `DT_NEEDED: libpic.so`
        let main_base: u64 = 0x0040_0000;
        let mut main_spec = ElfSpec::new("mt_app", machine);
        main_spec.needed = vec!["libpic.so".into()];
        main_spec.entry_vaddr = 0x1200;
        main_spec.tls_init_bytes = Some(vec![0x11, 0x22, 0x33, 0x44]);
        main_spec.tls_memsz = 4;
        backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

        let exec_path = b"/bin/mt_app\0";
        let arg0 = b"/bin/mt_app\0";
        let stack_words: Vec<u64> = vec![
            1,
            arg0.as_ptr() as u64,
            0,
            0,
            AT_PHDR,
            main_base + ELF64_EHDR_SIZE as u64,
            AT_PHENT,
            ELF64_PHDR_SIZE as u64,
            AT_PHNUM,
            6,
            AT_PAGESZ,
            4096,
            AT_BASE,
            0,
            AT_ENTRY,
            main_base + 0x1200,
            AT_EXECFN,
            exec_path.as_ptr() as u64,
            AT_NULL,
            0,
        ];
        let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
        let stack_view = unsafe { SysvStackView::from_raw(&raw) };

        let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
        let boot = linker
            .bootstrap_from_stack(&stack_view, machine)
            .expect("bootstrap");

        let dso_h = linker.handle_by_name("libpic.so").unwrap();
        let dso_tls = linker.dso(dso_h).unwrap().tls_module.unwrap();
        let main_h = linker.handle_by_name("/bin/mt_app").unwrap();
        let main_tls = linker.dso(main_h).unwrap().tls_module.unwrap();

        match machine {
            Elf64Machine::X86_64 => {
                // `main` allocated first (`mod_id = 1`): [-4..0), then DSO `libpic.so` (`mod_id = 2`) below it
                assert_eq!(main_tls.static_tp_offset, -4);
                assert!(dso_tls.static_tp_offset < main_tls.static_tp_offset);
            }
            Elf64Machine::AArch64 => {
                assert_eq!(main_tls.static_tp_offset, 16);
                assert!(dso_tls.static_tp_offset >= 20);
            }
        }

        let ti_dso = TlsIndex {
            ti_module: dso_tls.mod_id as usize,
            ti_offset: 8,
        };
        let tp1 = boot.tls_tp;
        assert_eq!(linker.backend().tls_base(), tp1);
        let addr_t1 = linker.c_tls_get_addr(ti_dso);
        assert_eq!(
            addr_t1,
            (tp1 as i64).wrapping_add(dso_tls.static_tp_offset).wrapping_add(8) as u64
        );

        // Simulate `pthread_create` worker thread with its own hardware TP (`tp2`).
        let tp2 = 0x0000_7000_1234_0000u64;
        linker.backend_mut().set_tls_base(tp2).unwrap();
        let addr_t2 = linker.c_tls_get_addr(ti_dso);
        assert_ne!(addr_t2, addr_t1);
        assert_eq!(
            addr_t2,
            (tp2 as i64).wrapping_add(dso_tls.static_tp_offset).wrapping_add(8) as u64
        );

        // Third thread `tp3` also resolves independently; fallback when `tls_base() == 0` still works.
        let tp3 = 0x0000_7000_5678_0000u64;
        linker.backend_mut().set_tls_base(tp3).unwrap();
        assert_eq!(
            linker.c_tls_get_addr(ti_dso),
            (tp3 as i64).wrapping_add(dso_tls.static_tp_offset).wrapping_add(8) as u64
        );
        linker.backend_mut().set_tls_base(0).unwrap();
        assert_eq!(linker.c_tls_get_addr(ti_dso), addr_t1);
    }
}

#[test]
fn test_dl_iterate_phdr_collect_iterate_short_circuit_and_adds_subs() {
    use core::ffi::CStr;
    use ld_dino::{DlPhdrInfo, runtime::cabi_dl_iterate_phdr};

    // Exact 64-bit musl / Linux `struct dl_phdr_info` ABI layout (64 bytes total).
    assert_eq!(core::mem::size_of::<DlPhdrInfo>(), 64);
    assert_eq!(core::mem::offset_of!(DlPhdrInfo, dlpi_phnum), 24);
    assert_eq!(core::mem::offset_of!(DlPhdrInfo, dlpi_adds), 32);
    assert_eq!(core::mem::offset_of!(DlPhdrInfo, dlpi_subs), 40);
    assert_eq!(core::mem::offset_of!(DlPhdrInfo, dlpi_tls_modid), 48);
    assert_eq!(core::mem::offset_of!(DlPhdrInfo, dlpi_tls_data), 56);

    let mut backend = MockLiveBackend::new();

    // `libb.so` (with PT_TLS)
    let mut libb = ElfSpec::new("libb.so", Elf64Machine::AArch64);
    libb.tls_init_bytes = Some(vec![0x11, 0x22, 0x33, 0x44]);
    libb.tls_memsz = 8;
    libb.exports = vec![Export { name: "b_fn".into(), vaddr: 0x1100, sym_type: STT_FUNC }];
    backend.insert_file("/lib/libb.so", libb.build());

    // `liba.so` -> `libb.so`
    let mut liba = ElfSpec::new("liba.so", Elf64Machine::AArch64);
    liba.needed = vec!["libb.so".into()];
    liba.exports = vec![Export { name: "a_fn".into(), vaddr: 0x1200, sym_type: STT_FUNC }];
    backend.insert_file("/lib/liba.so", liba.build());

    // `libopt.so` for dlopen/dlclose `dlpi_adds`/`dlpi_subs` verification
    let mut opt = ElfSpec::new("libopt.so", Elf64Machine::AArch64);
    opt.exports = vec![Export { name: "opt_fn".into(), vaddr: 0x1300, sym_type: STT_FUNC }];
    backend.insert_file("/lib/libopt.so", opt.build());

    // `main` -> `liba.so`
    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("app", Elf64Machine::AArch64);
    main_spec.needed = vec!["liba.so".into()];
    main_spec.entry_vaddr = 0x1500;
    backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/bin/app\0";
    let arg0 = b"/bin/app\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1500,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("bootstrap");

    let infos = linker.collect_phdr_infos();
    assert_eq!(infos.len(), 3);

    let main_h = linker.handle_by_name("/bin/app").unwrap();
    let liba_h = linker.handle_by_name("liba.so").unwrap();
    let libb_h = linker.handle_by_name("libb.so").unwrap();

    assert_eq!(infos[0].dlpi_addr, main_base);
    assert_eq!(infos[0].dlpi_phdr as u64, main_base + ELF64_EHDR_SIZE as u64);
    assert_eq!(infos[0].dlpi_phnum, 5);
    assert_eq!(infos[0].dlpi_adds, 3);
    assert_eq!(infos[0].dlpi_subs, 0);
    assert_eq!(infos[0].dlpi_tls_modid, 0);
    assert!(infos[0].dlpi_tls_data.is_null());
    assert_eq!(
        unsafe { CStr::from_ptr(infos[0].dlpi_name as *const _) }.to_str().unwrap(),
        "/bin/app"
    );

    let liba_dso = linker.dso(liba_h).unwrap();
    assert_eq!(infos[1].dlpi_addr, liba_dso.load_bias);
    assert_eq!(infos[1].dlpi_phdr as u64, liba_dso.load_bias + ELF64_EHDR_SIZE as u64);
    assert_eq!(infos[1].dlpi_phnum, 5);
    assert_eq!(
        unsafe { CStr::from_ptr(infos[1].dlpi_name as *const _) }.to_str().unwrap(),
        "/lib/liba.so"
    );

    let libb_dso = linker.dso(libb_h).unwrap();
    assert_eq!(infos[2].dlpi_addr, libb_dso.load_bias);
    assert_eq!(infos[2].dlpi_phdr as u64, libb_dso.load_bias + ELF64_EHDR_SIZE as u64);
    assert_eq!(infos[2].dlpi_phnum, 6);
    assert_eq!(infos[2].dlpi_tls_modid, 1);
    assert!(!infos[2].dlpi_tls_data.is_null());
    assert_eq!(
        infos[2].dlpi_tls_data as u64,
        linker.c_tls_get_addr(TlsIndex { ti_module: 1, ti_offset: 0 })
    );

    // `dlsym(RTLD_DEFAULT, "dl_iterate_phdr")` resolves cleanly.
    assert_ne!(linker.c_dlsym(RTLD_DEFAULT_ADDR, "dl_iterate_phdr"), 0);
    let _ = main_h;

    // Callback iteration & short-circuit when callback returns non-zero.
    #[repr(C)]
    struct IterState {
        visited: usize,
        stop_after: usize,
    }
    unsafe extern "C" fn visit_cb(
        _info: *const DlPhdrInfo,
        size: usize,
        data: *mut u8,
    ) -> i32 {
        assert_eq!(size, core::mem::size_of::<DlPhdrInfo>());
        let st = unsafe { &mut *(data as *mut IterState) };
        st.visited += 1;
        if st.visited >= st.stop_after { 42 } else { 0 }
    }

    let mut full_state = IterState { visited: 0, stop_after: 99 };
    let rc_full = unsafe {
        linker.iterate_phdr(visit_cb, (&raw mut full_state) as *mut u8)
    };
    assert_eq!(rc_full, 0);
    assert_eq!(full_state.visited, 3);

    let mut stop_state = IterState { visited: 0, stop_after: 2 };
    let rc_stop = unsafe {
        linker.iterate_phdr(visit_cb, (&raw mut stop_state) as *mut u8)
    };
    assert_eq!(rc_stop, 42);
    assert_eq!(stop_state.visited, 2);

    // `dlopen` increments `dlpi_adds`; `dlclose` increments `dlpi_subs`.
    let opt_h = linker.c_dlopen(Some("libopt.so"), RTLD_NOW);
    assert_ne!(opt_h, 0);
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_adds, 4);
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_subs, 0);
    assert_eq!(linker.c_dlclose(opt_h), 0);
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_adds, 4);
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_subs, 1);

    // `cabi_dl_iterate_phdr(None, null)` safely returns 0; `Some(cb)` invokes cleanly outside lock.
    assert_eq!(unsafe { cabi_dl_iterate_phdr(None, core::ptr::null_mut()) }, 0);
    let mut cabi_state = IterState { visited: 0, stop_after: 99 };
    assert_eq!(
        unsafe { cabi_dl_iterate_phdr(Some(visit_cb), (&raw mut cabi_state) as *mut u8) },
        0
    );
}

#[test]
fn test_dlopen_null_and_dlclose_preserves_main_and_startup_dsos() {
    let mut backend = MockLiveBackend::new();

    let mut startup = ElfSpec::new("libstartup.so", Elf64Machine::X86_64);
    startup.exports = vec![Export { name: "startup_fn".into(), vaddr: 0x1100, sym_type: STT_FUNC }];
    backend.insert_file("/lib/libstartup.so", startup.build());

    let mut sticky = ElfSpec::new("libsticky.so", Elf64Machine::X86_64);
    sticky.exports = vec![Export { name: "sticky_fn".into(), vaddr: 0x1200, sym_type: STT_FUNC }];
    backend.insert_file("/lib/libsticky.so", sticky.build());

    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("main_app", Elf64Machine::X86_64);
    main_spec.needed = vec!["libstartup.so".into()];
    main_spec.entry_vaddr = 0x1500;
    main_spec.exports = vec![Export { name: "main_fn".into(), vaddr: 0x1520, sym_type: STT_FUNC }];
    backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/bin/main_app\0";
    let arg0 = b"/bin/main_app\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1500,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::X86_64)
        .expect("bootstrap");

    let main_h = linker.handle_by_name("/bin/main_app").unwrap();
    let startup_h = linker.handle_by_name("libstartup.so").unwrap();
    assert_eq!(linker.dso(main_h).unwrap().external_refcount, 1);
    assert!(linker.dso(main_h).unwrap().rtld_nodelete);
    assert!(linker.dso(startup_h).unwrap().rtld_nodelete);

    // `dlopen(NULL, ...)` returns `main_handle` and increments its `external_refcount`.
    let null_h = linker.c_dlopen(None, RTLD_NOW);
    assert_eq!(null_h, main_h.0 as usize);
    assert_eq!(linker.dso(main_h).unwrap().external_refcount, 2);
    assert_eq!(linker.c_dlsym(null_h, "main_fn"), main_base + 0x1520);
    assert_ne!(linker.c_dlsym(null_h, "startup_fn"), 0);

    // Paired `dlclose(null_h)` drops refcount back to `1` and leaves everything intact.
    assert_eq!(linker.c_dlclose(null_h), 0);
    assert_eq!(linker.dso(main_h).unwrap().external_refcount, 1);
    assert!(linker.handle_by_name("/bin/main_app").is_some());
    assert!(linker.handle_by_name("libstartup.so").is_some());
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_subs, 0);
    assert_ne!(linker.c_dlsym(RTLD_DEFAULT_ADDR, "startup_fn"), 0);

    // Even an unpaired extra `dlclose(main_h)` cannot unload `main` or startup DSOs (`rtld_nodelete`).
    assert_eq!(linker.c_dlclose(null_h), 0);
    assert_eq!(linker.dso(main_h).unwrap().external_refcount, 0);
    assert!(linker.handle_by_name("/bin/main_app").is_some());
    assert!(linker.handle_by_name("libstartup.so").is_some());
    assert_eq!(linker.collect_phdr_infos()[0].dlpi_subs, 0);
    assert_eq!(linker.c_dlsym(RTLD_DEFAULT_ADDR, "main_fn"), main_base + 0x1520);
    assert_ne!(linker.c_dlsym(RTLD_DEFAULT_ADDR, "startup_fn"), 0);

    // `RTLD_NODELETE` passed to `dlopen` also pins dynamically loaded plugins across `dlclose`.
    let sticky_h = linker.c_dlopen(Some("libsticky.so"), RTLD_NOW | ld_dino::RTLD_NODELETE);
    assert_ne!(sticky_h, 0);
    assert_eq!(linker.c_dlclose(sticky_h), 0);
    assert!(linker.handle_by_name("libsticky.so").is_some());
    assert_ne!(linker.c_dlsym(sticky_h, "sticky_fn"), 0);
}

#[test]
fn test_take_main_inits_and_cabi_run_main_inits_runs_once_after_dso_inits() {
    use ld_dino::runtime::cabi_run_main_inits;

    let mut backend = MockLiveBackend::new();

    let mut libb = ElfSpec::new("libb.so", Elf64Machine::X86_64);
    libb.init_vals = vec![0x1010];
    libb.exports = vec![Export { name: "b_sym".into(), vaddr: 0x1100, sym_type: STT_FUNC }];
    backend.insert_file("/lib/libb.so", libb.build());

    let mut liba = ElfSpec::new("liba.so", Elf64Machine::X86_64);
    liba.needed = vec!["libb.so".into()];
    liba.init_vals = vec![0x1020];
    liba.exports = vec![Export { name: "a_sym".into(), vaddr: 0x1200, sym_type: STT_FUNC }];
    backend.insert_file("/lib/liba.so", liba.build());

    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("cpp_app", Elf64Machine::X86_64);
    main_spec.needed = vec!["liba.so".into()];
    main_spec.entry_vaddr = 0x1800;
    main_spec.preinit_vals = vec![0x1004];
    main_spec.init_vals = vec![0x1040, 0x1050];
    backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/bin/cpp_app\0";
    let arg0 = b"/bin/cpp_app\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1800,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    let boot = linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::X86_64)
        .expect("bootstrap");

    let libb_bias = linker.dso(linker.handle_by_name("libb.so").unwrap()).unwrap().load_bias;
    let liba_bias = linker.dso(linker.handle_by_name("liba.so").unwrap()).unwrap().load_bias;

    assert_eq!(boot.preinit_addrs, vec![main_base + 0x1004]);
    assert_eq!(boot.dso_init_addrs, vec![libb_bias + 0x1010, liba_bias + 0x1020]);
    assert_eq!(boot.main_init_addrs, vec![main_base + 0x1040, main_base + 0x1050]);

    // `take_main_inits()` drains `main`'s `.init_array` exactly once.
    assert_eq!(
        linker.take_main_inits(),
        vec![main_base + 0x1040, main_base + 0x1050]
    );
    assert!(linker.take_main_inits().is_empty());

    // `__ld_dino_run_main_inits` resolves via `dlsym(RTLD_DEFAULT, ...)` and is safe to invoke.
    assert_ne!(
        linker.c_dlsym(RTLD_DEFAULT_ADDR, "__ld_dino_run_main_inits"),
        0
    );
    cabi_run_main_inits();
}

#[test]
fn test_aarch64_tlsdesc_static_and_dlopen_dynamic_multithread() {
    use ld_dino::reloc::R_AARCH64_TLSDESC;
    use ld_dino::runtime::TlsDescDynamicArg;

    let mut backend = MockLiveBackend::new();

    // 1. Startup DSO (`libstartup_tls.so`) with static TLS and `R_AARCH64_TLSDESC`
    //    (both `sym_idx == 0` anonymous + `r_addend = 4` AND global `startup_tls_var`).
    let mut startup = ElfSpec::new("libstartup_tls.so", Elf64Machine::AArch64);
    startup.tls_init_bytes = Some(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    startup.tls_memsz = 16;
    startup.exports = vec![Export {
        name: "startup_tls_var".into(),
        vaddr: 0x08,
        sym_type: STT_TLS,
    }];
    startup.rela_entries = vec![
        RelaEnt {
            r_offset: RELRO_VADDR + 0x500,
            sym_name: None, // sym_idx == 0 -> local TLS block + r_addend
            r_type: R_AARCH64_TLSDESC,
            r_addend: 4,
        },
        RelaEnt {
            r_offset: RELRO_VADDR + 0x510,
            sym_name: Some("startup_tls_var".into()),
            r_type: R_AARCH64_TLSDESC,
            r_addend: 0,
        },
    ];
    backend.insert_file("/lib/libstartup_tls.so", startup.build());

    // 2. Post-startup `dlopen`ed DSO (`liblgpllibs.so`) with `PT_TLS` + `R_AARCH64_TLSDESC`!
    let mut lgpl = ElfSpec::new("liblgpllibs.so", Elf64Machine::AArch64);
    lgpl.tls_init_bytes = Some(vec![0xCA, 0xFE, 0xBA, 0xBE]);
    lgpl.tls_memsz = 16; // 4 bytes .tdata + 12 bytes zero .tbss
    lgpl.exports = vec![Export {
        name: "lgpl_tls".into(),
        vaddr: 0x08,
        sym_type: STT_TLS,
    }];
    lgpl.imports = vec![Import {
        name: "startup_tls_var".into(),
        sym_type: STT_TLS,
    }];
    lgpl.rela_entries = vec![
        // Dynamic local TLSDESC (`sym_idx == 0`, addend `0`) -> offset 0 inside liblgpllibs.so TLS
        RelaEnt {
            r_offset: RELRO_VADDR + 0x600,
            sym_name: None,
            r_type: R_AARCH64_TLSDESC,
            r_addend: 0,
        },
        // Dynamic symbol TLSDESC (`lgpl_tls` at offset 0x08 inside .tbss)
        RelaEnt {
            r_offset: RELRO_VADDR + 0x610,
            sym_name: Some("lgpl_tls".into()),
            r_type: R_AARCH64_TLSDESC,
            r_addend: 0,
        },
        // Cross-DSO TLSDESC referencing startup's `startup_tls_var` -> uses static trampoline!
        RelaEnt {
            r_offset: RELRO_VADDR + 0x620,
            sym_name: Some("startup_tls_var".into()),
            r_type: R_AARCH64_TLSDESC,
            r_addend: 0,
        },
    ];
    backend.insert_file("/apps/firefox/liblgpllibs.so", lgpl.build());

    // 3. Main executable depending on `libstartup_tls.so`
    let main_base: u64 = 0x0040_0000;
    let mut main_spec = ElfSpec::new("firefox", Elf64Machine::AArch64);
    main_spec.needed = vec!["libstartup_tls.so".into()];
    main_spec.entry_vaddr = 0x1800;
    backend.map_preloaded(main_base, &main_spec.build(), PROT_R | PROT_W);

    let exec_path = b"/apps/firefox/firefox\0";
    let arg0 = b"/apps/firefox/firefox\0";
    let stack_words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        5,
        AT_PAGESZ,
        4096,
        AT_BASE,
        0,
        AT_ENTRY,
        main_base + 0x1800,
        AT_EXECFN,
        exec_path.as_ptr() as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(stack_words.as_ptr()) }.unwrap();
    let stack_view = unsafe { SysvStackView::from_raw(&raw) };

    let mut linker = LiveLinker::with_base_address(backend, 0x0000_7f80_0000_0000);
    let boot = linker
        .bootstrap_from_stack(&stack_view, Elf64Machine::AArch64)
        .expect("bootstrap");

    let startup_h = linker.handle_by_name("libstartup_tls.so").unwrap();
    let startup_bias = linker.dso(startup_h).unwrap().load_bias;
    // Static TLSDESC slots contain `(static_trampoline, tp_offset)`.
    assert_eq!(
        linker.backend().read_mem_u64(startup_bias + RELRO_VADDR + 0x500),
        Some(0x0000_7000_0000_9000)
    );
    assert_eq!(
        linker.backend().read_mem_u64(startup_bias + RELRO_VADDR + 0x508),
        Some(16 + 4)
    );
    assert_eq!(
        linker.backend().read_mem_u64(startup_bias + RELRO_VADDR + 0x510),
        Some(0x0000_7000_0000_9000)
    );
    assert_eq!(
        linker.backend().read_mem_u64(startup_bias + RELRO_VADDR + 0x518),
        Some(16 + 8)
    );

    // Now `dlopen` `/apps/firefox/liblgpllibs.so` after startup!
    let lgpl_h = linker.c_dlopen(Some("/apps/firefox/liblgpllibs.so"), RTLD_NOW);
    assert_ne!(lgpl_h, 0);
    let lgpl_bias = linker
        .dso(ld_dino::DsoHandle(lgpl_h as u32))
        .unwrap()
        .load_bias;

    // Cross-DSO reference to startup's `startup_tls_var` still uses static trampoline!
    assert_eq!(
        linker.backend().read_mem_u64(lgpl_bias + RELRO_VADDR + 0x620),
        Some(0x0000_7000_0000_9000)
    );
    assert_eq!(
        linker.backend().read_mem_u64(lgpl_bias + RELRO_VADDR + 0x628),
        Some(16 + 8)
    );

    // Dynamic `liblgpllibs.so` TLSDESC slots use `dynamic_trampoline` + `TlsDescDynamicArg*`.
    assert_eq!(
        linker.backend().read_mem_u64(lgpl_bias + RELRO_VADDR + 0x600),
        Some(0x0000_7000_0000_9100)
    );
    let arg0_ptr = linker
        .backend()
        .read_mem_u64(lgpl_bias + RELRO_VADDR + 0x608)
        .unwrap() as usize as *const TlsDescDynamicArg;
    let arg1_ptr = linker
        .backend()
        .read_mem_u64(lgpl_bias + RELRO_VADDR + 0x618)
        .unwrap() as usize as *const TlsDescDynamicArg;
    let desc0 = unsafe { *arg0_ptr };
    let desc1 = unsafe { *arg1_ptr };
    assert_eq!(desc0.mod_id, 2);
    assert_eq!(desc0.offset, 0);
    assert_eq!(desc1.mod_id, 2);
    assert_eq!(desc1.offset, 8);

    // Simulate AArch64 `mrs xN, tpidr_el0; add xN, xN, x0` on Thread 1 (`boot.tls_tp`)
    let tp1 = boot.tls_tp;
    assert_eq!(linker.backend().tls_base(), tp1);
    let off0_t1 = linker.resolve_tlsdesc_dynamic(&desc0);
    let off1_t1 = linker.resolve_tlsdesc_dynamic(&desc1);
    let va0_t1 = (tp1 as i64).wrapping_add(off0_t1) as u64;
    let va1_t1 = (tp1 as i64).wrapping_add(off1_t1) as u64;
    assert_eq!(va1_t1 - va0_t1, 8);
    assert_eq!(
        linker.backend().read_mem_bytes(va0_t1, 4).unwrap(),
        vec![0xCA, 0xFE, 0xBA, 0xBE]
    );
    assert_eq!(linker.backend().read_mem_u64(va1_t1), Some(0));

    // Switch to Thread 2 (`tp2`) -> gets its own distinct TLS block with fresh `.tdata`!
    let tp2 = 0x0000_7000_ABCD_0000u64;
    linker.backend_mut().set_tls_base(tp2).unwrap();
    let off0_t2 = linker.resolve_tlsdesc_dynamic(&desc0);
    let va0_t2 = (tp2 as i64).wrapping_add(off0_t2) as u64;
    assert_ne!(va0_t2, va0_t1);
    assert_eq!(
        linker.backend().read_mem_bytes(va0_t2, 4).unwrap(),
        vec![0xCA, 0xFE, 0xBA, 0xBE]
    );
    // Repeated lookup on Thread 2 returns the cached same block!
    assert_eq!(linker.resolve_tlsdesc_dynamic(&desc0), off0_t2);
}

#[test]
fn test_lock_free_tlsdesc_cache_abi_layout_and_concurrent_threads() {
    use ld_dino::runtime::{
        TLSDESC_CACHE_LEN, TlsDescCache, TlsDescCacheEntry, tlsdesc_cache_hash,
    };

    // Exact ABI layout verified against AArch64 `__ld_dino_tlsdesc_dynamic` fast-path asm.
    assert_eq!(core::mem::size_of::<TlsDescCacheEntry>(), 32);
    assert_eq!(core::mem::align_of::<TlsDescCacheEntry>(), 32);
    assert_eq!(core::mem::offset_of!(TlsDescCacheEntry, ready), 0);
    assert_eq!(core::mem::offset_of!(TlsDescCacheEntry, tp), 8);
    assert_eq!(core::mem::offset_of!(TlsDescCacheEntry, mod_id), 16);
    assert_eq!(core::mem::offset_of!(TlsDescCacheEntry, block_va), 24);
    assert_eq!(TLSDESC_CACHE_LEN, 2048);

    let cache = TlsDescCache::new();
    assert_eq!(cache.lookup(0x7000_1000, 1), None);

    // Verify collision-chain probing & wrap-around beyond 8 probes.
    let tp_base = 0x0000_7000_1000_0000u64;
    let base_idx = tlsdesc_cache_hash(tp_base, 1);
    let mut collided = Vec::new();
    for m in 1u64..100_000u64 {
        if tlsdesc_cache_hash(tp_base, m) == base_idx {
            collided.push((tp_base, m, 0x8000_0000 + m * 0x1000));
            if collided.len() == 12 {
                break;
            }
        }
    }
    assert_eq!(collided.len(), 12);
    for &(tp, mid, blk) in &collided {
        assert!(cache.insert(tp, mid, blk));
    }
    for &(tp, mid, blk) in &collided {
        assert_eq!(cache.lookup(tp, mid), Some(blk));
    }
    assert_eq!(cache.lookup(tp_base, 999_999), None);

    // Concurrent multi-thread insert & lock-free lookup verification.
    let shared_cache = TlsDescCache::new();
    std::thread::scope(|s| {
        for tid in 0u64..8 {
            let cache_ref = &shared_cache;
            s.spawn(move || {
                let tp = 0x0000_7001_0000_0000 + tid * 0x10_0000;
                for m in 1u64..=16 {
                    let blk = 0x0000_7100_0000_0000 + tid * 0x10_0000 + m * 0x1000;
                    assert!(cache_ref.insert(tp, m, blk));
                }
                for _ in 0..500 {
                    for m in 1u64..=16 {
                        let expected = 0x0000_7100_0000_0000 + tid * 0x10_0000 + m * 0x1000;
                        assert_eq!(cache_ref.lookup(tp, m), Some(expected));
                    }
                }
            });
        }
    });
}
