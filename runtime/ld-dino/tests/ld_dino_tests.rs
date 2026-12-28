//! Comprehensive integration tests for `ld-dino` building real binary ELF64 DSOs
//! in memory for BOTH `EM_AARCH64` (183) and `EM_X86_64` (62).

use ld_dino::bloom::{GnuHashBuilder, GnuHashLookup};
use ld_dino::elf64::{
    DF_BIND_NOW, DT_BIND_NOW, DT_FINI_ARRAY, DT_FINI_ARRAYSZ, DT_FLAGS, DT_GNU_HASH,
    DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL, DT_NEEDED, DT_NULL, DT_PLTREL, DT_PLTRELSZ,
    DT_RELA, DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT, DT_RELRSZ, DT_SONAME, DT_STRSZ,
    DT_STRTAB, DT_SYMENT, DT_SYMTAB, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELF64_RELA_SIZE,
    ELF64_RELR_SIZE, ELF64_SYM_SIZE, ELFCLASS64, ELFDATA2LSB, ELFMAG, ET_DYN, EV_CURRENT,
    Elf64Image, Elf64Machine, PAGE_SIZE, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_RELRO, PT_LOAD,
    SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_FUNC,
};
use ld_dino::loader::{
    DsoStore, DynamicLinker, InMemoryDsoStore, LoadError, MemoryProtection, SharedVmoRegistry,
    VmoMappingKind,
};
use ld_dino::reloc::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE, R_X86_64_64,
    R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE, RelocError, RelrEncoder,
};

// Fixed virtual memory layout for synthetic ELF64 DSOs:
// - Page 0 (0x0000..0x2000): RX `PT_LOAD` segment containing ELF header, Phdrs,
//   `.dynstr`, `.dynsym`, `.gnu.hash`, `.relr.dyn`, `.rela.dyn`, `.rela.plt`, and `.text`.
// - Page 2 (0x2000..0x3000): RW `PT_LOAD` RELRO page (`PT_GNU_RELRO` covers 0x2000..0x3000),
//   holding `.dynamic`, `.init_array`, `.fini_array`, `.got`, and RELR pointer slots.
// - Page 3 (0x3000..0x4000): RW `PT_LOAD` mutable `.data` page (remains RW after RELRO lock).
const RX_VADDR: u64 = 0x0000;
const RX_SIZE: u64 = 0x2000;
const RELRO_VADDR: u64 = 0x2000;
const RELRO_SIZE: u64 = 0x1000;
const DATA_VADDR: u64 = 0x3000;
const DATA_SIZE: u64 = 0x1000;
const RW_TOTAL_SIZE: u64 = RELRO_SIZE + DATA_SIZE;
const TOTAL_IMAGE_SIZE: usize = (RX_SIZE + RW_TOTAL_SIZE) as usize;

struct ExportSpec<'a> {
    name: &'a str,
    vaddr: u64,
}

struct ImportSpec<'a> {
    name: &'a str,
    weak: bool,
}

struct RelaSpec {
    r_offset: u64,
    sym_name: Option<String>,
    r_type: u32,
    r_addend: i64,
}

struct RelrSlotSpec {
    slot_vaddr: u64,
    initial_link_val: u64,
}

struct SyntheticDsoSpec<'a> {
    soname: &'a str,
    machine: Elf64Machine,
    needed: Vec<&'a str>,
    exports: Vec<ExportSpec<'a>>,
    imports: Vec<ImportSpec<'a>>,
    relr_slots: Vec<RelrSlotSpec>,
    rela_entries: Vec<RelaSpec>,
    jmprel_entries: Vec<RelaSpec>,
    init_array_vals: Vec<u64>,
    fini_array_vals: Vec<u64>,
    text_fingerprint: u64,
    violate_wx: bool,
}

impl<'a> SyntheticDsoSpec<'a> {
    fn new(soname: &'a str, machine: Elf64Machine) -> Self {
        Self {
            soname,
            machine,
            needed: Vec::new(),
            exports: Vec::new(),
            imports: Vec::new(),
            relr_slots: Vec::new(),
            rela_entries: Vec::new(),
            jmprel_entries: Vec::new(),
            init_array_vals: Vec::new(),
            fini_array_vals: Vec::new(),
            text_fingerprint: 0x1122_3344_5566_7788,
            violate_wx: false,
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut img = vec![0u8; TOTAL_IMAGE_SIZE];

        // 1. Build `.dynstr` string table (starts with NUL byte).
        let mut dynstr: Vec<u8> = vec![0];
        let mut str_offsets: std::collections::BTreeMap<String, u32> =
            std::collections::BTreeMap::new();
        let mut intern = |s: &str| -> u32 {
            if let Some(&off) = str_offsets.get(s) {
                return off;
            }
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            str_offsets.insert(s.to_string(), off);
            off
        };

        let soname_off = intern(self.soname);
        let needed_offs: Vec<u32> = self.needed.iter().map(|n| intern(n)).collect();
        for imp in &self.imports {
            intern(imp.name);
        }
        for exp in &self.exports {
            intern(exp.name);
        }

        // 2. Build `.dynsym` + `DT_GNU_HASH`:
        //    - index 0: STN_UNDEF
        //    - indices 1..symoffset: undefined imports
        //    - indices symoffset..: bucket-sorted exported definitions
        let symoffset = (1 + self.imports.len()) as u32;
        let export_names: Vec<&str> = self.exports.iter().map(|e| e.name).collect();
        let gh_builder = GnuHashBuilder::tuned(symoffset, export_names.len());
        let built_gh = gh_builder.build(&export_names);

        let mut dynsym: Vec<u8> = Vec::new();
        let mut sym_index_by_name: std::collections::BTreeMap<String, u32> =
            std::collections::BTreeMap::new();

        // Symbol 0: STN_UNDEF
        dynsym.extend_from_slice(&[0u8; ELF64_SYM_SIZE]);

        // Unhashed imported symbols (1..symoffset)
        for (i, imp) in self.imports.iter().enumerate() {
            let sym_idx = 1 + i as u32;
            sym_index_by_name.insert(imp.name.to_string(), sym_idx);
            let bind = if imp.weak { STB_WEAK } else { STB_GLOBAL };
            let st_info = (bind << 4) | STT_FUNC;
            push_sym(&mut dynsym, str_offsets[imp.name], st_info, 0, SHN_UNDEF, 0, 0);
        }

        // Hashed exported symbols in exact `DT_GNU_HASH` bucket order
        for (pos, &orig_idx) in built_gh.ordered_indices.iter().enumerate() {
            let exp = &self.exports[orig_idx];
            let sym_idx = symoffset + pos as u32;
            sym_index_by_name.insert(exp.name.to_string(), sym_idx);
            let st_info = (STB_GLOBAL << 4) | STT_FUNC;
            push_sym(&mut dynsym, str_offsets[exp.name], st_info, 0, 1, exp.vaddr, 64);
        }

        // 3. Build `DT_RELR` packed bitmap bytes (includes explicit `relr_slots` + init/fini arrays).
        let init_array_vaddr = RELRO_VADDR + 0x200;
        let fini_array_vaddr = RELRO_VADDR + 0x280;

        let mut all_relr_offsets: Vec<u64> = Vec::new();
        for (i, &val) in self.init_array_vals.iter().enumerate() {
            let slot = init_array_vaddr + (i as u64) * 8;
            write_u64(&mut img, slot as usize, val);
            all_relr_offsets.push(slot);
        }
        for (i, &val) in self.fini_array_vals.iter().enumerate() {
            let slot = fini_array_vaddr + (i as u64) * 8;
            write_u64(&mut img, slot as usize, val);
            all_relr_offsets.push(slot);
        }
        for slot in &self.relr_slots {
            write_u64(&mut img, slot.slot_vaddr as usize, slot.initial_link_val);
            all_relr_offsets.push(slot.slot_vaddr);
        }
        let relr_bytes = RelrEncoder::encode_bytes(&all_relr_offsets).expect("encode DT_RELR");

        // 4. Build `DT_RELA` and `DT_JMPREL` tables.
        let mut rela_bytes = Vec::with_capacity(self.rela_entries.len() * ELF64_RELA_SIZE);
        for r in &self.rela_entries {
            let sym_idx = r
                .sym_name
                .as_ref()
                .map_or(0u32, |n| sym_index_by_name[n]);
            push_rela(&mut rela_bytes, r.r_offset, sym_idx, r.r_type, r.r_addend);
        }

        let mut jmprel_bytes = Vec::with_capacity(self.jmprel_entries.len() * ELF64_RELA_SIZE);
        for r in &self.jmprel_entries {
            let sym_idx = r
                .sym_name
                .as_ref()
                .map_or(0u32, |n| sym_index_by_name[n]);
            push_rela(&mut jmprel_bytes, r.r_offset, sym_idx, r.r_type, r.r_addend);
        }

        // 5. Place read-only metadata tables inside RX segment starting at 0x0200.
        let mut cursor: usize = 0x0200;
        let place = |buf: &mut [u8], cursor: &mut usize, data: &[u8]| -> u64 {
            *cursor = (*cursor + 7) & !7;
            let start = *cursor;
            buf[start..start + data.len()].copy_from_slice(data);
            *cursor += data.len();
            start as u64
        };

        let dynstr_vaddr = place(&mut img, &mut cursor, &dynstr);
        let dynsym_vaddr = place(&mut img, &mut cursor, &dynsym);
        let gnu_hash_vaddr = place(&mut img, &mut cursor, &built_gh.section_bytes);
        let relr_vaddr = place(&mut img, &mut cursor, &relr_bytes);
        let rela_vaddr = place(&mut img, &mut cursor, &rela_bytes);
        let jmprel_vaddr = place(&mut img, &mut cursor, &jmprel_bytes);

        // Stamp deterministic `.text` payload near the end of RX segment so different DSOs
        // have distinct SHA-256 digests unless they deliberately share identical `.text`.
        write_u64(&mut img, 0x1f00, self.text_fingerprint);

        assert!(
            cursor <= 0x1f00,
            "synthetic RX metadata overflowed 0x1f00 (cursor={cursor:#x})"
        );

        // 6. Emit `PT_DYNAMIC` at the start of the RELRO page (`RELRO_VADDR`).
        let dynamic_vaddr = RELRO_VADDR;
        let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
        for off in needed_offs {
            dyn_entries.push((DT_NEEDED, off as u64));
        }
        dyn_entries.push((DT_SONAME, soname_off as u64));
        dyn_entries.push((DT_STRTAB, dynstr_vaddr));
        dyn_entries.push((DT_STRSZ, dynstr.len() as u64));
        dyn_entries.push((DT_SYMTAB, dynsym_vaddr));
        dyn_entries.push((DT_SYMENT, ELF64_SYM_SIZE as u64));
        dyn_entries.push((DT_GNU_HASH, gnu_hash_vaddr));
        if !relr_bytes.is_empty() {
            dyn_entries.push((DT_RELR, relr_vaddr));
            dyn_entries.push((DT_RELRSZ, relr_bytes.len() as u64));
            dyn_entries.push((DT_RELRENT, ELF64_RELR_SIZE as u64));
        }
        if !rela_bytes.is_empty() {
            dyn_entries.push((DT_RELA, rela_vaddr));
            dyn_entries.push((DT_RELASZ, rela_bytes.len() as u64));
            dyn_entries.push((DT_RELAENT, ELF64_RELA_SIZE as u64));
        }
        if !jmprel_bytes.is_empty() {
            dyn_entries.push((DT_JMPREL, jmprel_vaddr));
            dyn_entries.push((DT_PLTRELSZ, jmprel_bytes.len() as u64));
            dyn_entries.push((DT_PLTREL, DT_RELA as u64));
        }
        if !self.init_array_vals.is_empty() {
            dyn_entries.push((DT_INIT_ARRAY, init_array_vaddr));
            dyn_entries.push((DT_INIT_ARRAYSZ, (self.init_array_vals.len() * 8) as u64));
        }
        if !self.fini_array_vals.is_empty() {
            dyn_entries.push((DT_FINI_ARRAY, fini_array_vaddr));
            dyn_entries.push((DT_FINI_ARRAYSZ, (self.fini_array_vals.len() * 8) as u64));
        }
        dyn_entries.push((DT_FLAGS, DF_BIND_NOW));
        dyn_entries.push((DT_BIND_NOW, 0));
        dyn_entries.push((DT_NULL, 0));

        let mut dyn_cursor = dynamic_vaddr as usize;
        for (tag, val) in &dyn_entries {
            img[dyn_cursor..dyn_cursor + 8].copy_from_slice(&tag.to_le_bytes());
            img[dyn_cursor + 8..dyn_cursor + 16].copy_from_slice(&val.to_le_bytes());
            dyn_cursor += 16;
        }
        let dynamic_bytes_len = (dyn_entries.len() * 16) as u64;

        // 7. Write ELF64 Header (64 bytes) and 4 Program Headers starting at 0x40.
        let phnum: u16 = 4;
        img[0..4].copy_from_slice(&ELFMAG);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = EV_CURRENT;
        write_u16(&mut img, 16, ET_DYN);
        write_u16(&mut img, 18, self.machine.to_raw());
        write_u32(&mut img, 20, EV_CURRENT as u32);
        write_u64(&mut img, 24, 0x1000); // e_entry
        write_u64(&mut img, 32, ELF64_EHDR_SIZE as u64); // e_phoff
        write_u16(&mut img, 52, ELF64_EHDR_SIZE as u16); // e_ehsize
        write_u16(&mut img, 54, ELF64_PHDR_SIZE as u16); // e_phentsize
        write_u16(&mut img, 56, phnum); // e_phnum

        let rx_flags = if self.violate_wx {
            PF_R | PF_W | PF_X
        } else {
            PF_R | PF_X
        };

        // Phdr 0: PT_LOAD RX (.text + metadata)
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE,
            PT_LOAD,
            rx_flags,
            RX_VADDR,
            RX_VADDR,
            RX_SIZE,
            RX_SIZE,
            PAGE_SIZE,
        );
        // Phdr 1: PT_LOAD RW (RELRO page + mutable .data page)
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + ELF64_PHDR_SIZE,
            PT_LOAD,
            PF_R | PF_W,
            RELRO_VADDR,
            RELRO_VADDR,
            RW_TOTAL_SIZE,
            RW_TOTAL_SIZE,
            PAGE_SIZE,
        );
        // Phdr 2: PT_DYNAMIC
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE,
            PT_DYNAMIC,
            PF_R | PF_W,
            dynamic_vaddr,
            dynamic_vaddr,
            dynamic_bytes_len,
            dynamic_bytes_len,
            8,
        );
        // Phdr 3: PT_GNU_RELRO (locks 0x2000..0x3000 read-only after eager relocation)
        write_phdr(
            &mut img,
            ELF64_EHDR_SIZE + 3 * ELF64_PHDR_SIZE,
            PT_GNU_RELRO,
            PF_R,
            RELRO_VADDR,
            RELRO_VADDR,
            RELRO_SIZE,
            RELRO_SIZE,
            PAGE_SIZE,
        );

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

fn build_firefox_aarch64_store() -> InMemoryDsoStore {
    let mut store = InMemoryDsoStore::new();

    // 1. Leaf DSO: `libc.so`
    let mut libc = SyntheticDsoSpec::new("libc.so", Elf64Machine::AArch64);
    libc.text_fingerprint = 0xA100_0001;
    libc.exports = vec![
        ExportSpec { name: "malloc", vaddr: 0x1100 },
        ExportSpec { name: "free", vaddr: 0x1140 },
        ExportSpec { name: "memcpy", vaddr: 0x1180 },
    ];
    libc.init_array_vals = vec![0x1010];
    libc.fini_array_vals = vec![0x1020];
    store.insert("libc.so", libc.build());

    // 2. Middle DSO: `libnss3.so` -> depends on `libc.so`
    let mut nss = SyntheticDsoSpec::new("libnss3.so", Elf64Machine::AArch64);
    nss.text_fingerprint = 0xA100_0002;
    nss.needed = vec!["libc.so"];
    nss.exports = vec![
        ExportSpec { name: "NSS_Init", vaddr: 0x1200 },
        ExportSpec { name: "PK11_HashBuf", vaddr: 0x1280 },
    ];
    nss.imports = vec![
        ImportSpec { name: "malloc", weak: false },
        ImportSpec { name: "memcpy", weak: false },
    ];
    nss.init_array_vals = vec![0x1040];
    nss.relr_slots = vec![
        RelrSlotSpec { slot_vaddr: RELRO_VADDR + 0x400, initial_link_val: 0x1200 },
        RelrSlotSpec { slot_vaddr: RELRO_VADDR + 0x408, initial_link_val: 0x1280 },
    ];
    nss.rela_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x480,
        sym_name: Some("memcpy".to_string()),
        r_type: R_AARCH64_GLOB_DAT,
        r_addend: 0,
    }];
    nss.jmprel_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x500,
        sym_name: Some("malloc".to_string()),
        r_type: R_AARCH64_JUMP_SLOT,
        r_addend: 0,
    }];
    store.insert("libnss3.so", nss.build());

    // 3. Top-level DSO: `libxul.so` -> depends on `libnss3.so` and `libc.so`
    let mut xul = SyntheticDsoSpec::new("libxul.so", Elf64Machine::AArch64);
    xul.text_fingerprint = 0xA100_0003;
    xul.needed = vec!["libnss3.so", "libc.so"];
    xul.exports = vec![
        ExportSpec { name: "XRE_Main", vaddr: 0x1300 },
        ExportSpec { name: "JS_Init", vaddr: 0x1380 },
    ];
    xul.imports = vec![
        ImportSpec { name: "NSS_Init", weak: false },
        ImportSpec { name: "PK11_HashBuf", weak: false },
        ImportSpec { name: "free", weak: false },
    ];
    xul.init_array_vals = vec![0x1060, 0x1080];
    xul.fini_array_vals = vec![0x10a0, 0x10c0];

    // 70 consecutive RELR slots starting at RELRO_VADDR + 0x600 (forces >1 63-bit bitmap word!).
    for i in 0..70u64 {
        xul.relr_slots.push(RelrSlotSpec {
            slot_vaddr: RELRO_VADDR + 0x600 + i * 8,
            initial_link_val: 0x1400 + i * 4,
        });
    }
    xul.rela_entries = vec![
        RelaSpec {
            r_offset: RELRO_VADDR + 0x900,
            sym_name: None,
            r_type: R_AARCH64_RELATIVE,
            r_addend: 0x1555,
        },
        RelaSpec {
            r_offset: RELRO_VADDR + 0x908,
            sym_name: Some("PK11_HashBuf".to_string()),
            r_type: R_AARCH64_ABS64,
            r_addend: 0x18,
        },
        RelaSpec {
            r_offset: RELRO_VADDR + 0x910,
            sym_name: Some("free".to_string()),
            r_type: R_AARCH64_GLOB_DAT,
            r_addend: 0,
        },
    ];
    xul.jmprel_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x980,
        sym_name: Some("NSS_Init".to_string()),
        r_type: R_AARCH64_JUMP_SLOT,
        r_addend: 0,
    }];
    store.insert("libxul.so", xul.build());

    store
}

#[test]
fn test_aarch64_dso_chain_relr_rela_jmprel_and_relro() {
    let store = build_firefox_aarch64_store();
    let mut linker = DynamicLinker::with_base_address(0x0000_7f10_0000_0000);

    let xul_h = linker.dlopen("libxul.so", &store).expect("dlopen libxul.so");
    let nss_h = linker.handle_by_name("libnss3.so").expect("libnss3 loaded");
    let libc_h = linker.handle_by_name("libc.so").expect("libc loaded");

    // Verify strict topological init order: dependencies before dependents.
    assert_eq!(linker.init_order(), &[libc_h, nss_h, xul_h]);
    assert_eq!(linker.loaded_count(), 3);

    let libc_bias = linker.dso(libc_h).unwrap().load_bias;
    let nss_bias = linker.dso(nss_h).unwrap().load_bias;
    let xul_bias = linker.dso(xul_h).unwrap().load_bias;

    // Verify exact patched values in `libnss3.so`.
    assert_eq!(
        linker.read_u64(nss_h, RELRO_VADDR + 0x400),
        Some(nss_bias + 0x1200)
    );
    assert_eq!(
        linker.read_u64(nss_h, RELRO_VADDR + 0x408),
        Some(nss_bias + 0x1280)
    );
    // R_AARCH64_GLOB_DAT -> libc::memcpy
    assert_eq!(
        linker.read_u64(nss_h, RELRO_VADDR + 0x480),
        Some(libc_bias + 0x1180)
    );
    // R_AARCH64_JUMP_SLOT (eager DF_BIND_NOW) -> libc::malloc
    assert_eq!(
        linker.read_u64(nss_h, RELRO_VADDR + 0x500),
        Some(libc_bias + 0x1100)
    );

    // Verify all 70 multi-bitmap `DT_RELR` slots in `libxul.so`.
    for i in 0..70u64 {
        assert_eq!(
            linker.read_u64(xul_h, RELRO_VADDR + 0x600 + i * 8),
            Some(xul_bias + 0x1400 + i * 4),
            "DT_RELR slot {i} mismatch"
        );
    }

    // Verify `R_AARCH64_RELATIVE`, `R_AARCH64_ABS64` (S + A), `R_AARCH64_GLOB_DAT`, `R_AARCH64_JUMP_SLOT`.
    assert_eq!(
        linker.read_u64(xul_h, RELRO_VADDR + 0x900),
        Some(xul_bias + 0x1555)
    );
    assert_eq!(
        linker.read_u64(xul_h, RELRO_VADDR + 0x908),
        Some(nss_bias + 0x1280 + 0x18)
    );
    assert_eq!(
        linker.read_u64(xul_h, RELRO_VADDR + 0x910),
        Some(libc_bias + 0x1140)
    );
    assert_eq!(
        linker.read_u64(xul_h, RELRO_VADDR + 0x980),
        Some(nss_bias + 0x1200)
    );

    // Verify relocated `DT_INIT_ARRAY` (forward) and `DT_FINI_ARRAY` (reversed per ELF spec).
    let xul_dso = linker.dso(xul_h).unwrap();
    assert_eq!(xul_dso.machine, Elf64Machine::AArch64);
    assert_eq!(xul_dso.init_addrs, vec![xul_bias + 0x1060, xul_bias + 0x1080]);
    assert_eq!(xul_dso.fini_addrs, vec![xul_bias + 0x10c0, xul_bias + 0x10a0]);
    assert!(xul_dso.relro_locked);
    assert_eq!(xul_dso.relro_range.unwrap().page_count(), 1);

    // Verify W^X and post-relocation `PT_GNU_RELRO` protection enforcement.
    assert!(matches!(
        linker.write_u64_checked(xul_h, RELRO_VADDR + 0x980, 0xdead_beef),
        Err(LoadError::WriteToReadOnlyMemory(_))
    ));
    assert!(matches!(
        linker.write_u64_checked(xul_h, RX_VADDR + 0x1000, 0xdead_beef),
        Err(LoadError::WriteToReadOnlyMemory(_))
    ));
    // Writes to mutable `.data` (0x3000..0x4000) outside RELRO must succeed.
    linker
        .write_u64_checked(xul_h, DATA_VADDR + 0x40, 0xcafe_babe)
        .expect("mutable .data write must succeed");
    assert_eq!(linker.read_u64(xul_h, DATA_VADDR + 0x40), Some(0xcafe_babe));

    // Verify telemetry counters.
    let m = linker.metrics();
    assert_eq!(m.dsos_loaded, 3);
    assert_eq!(m.relr_relocations, 2 + 3 + 74); // libc(2) + nss(1 init + 2 slots) + xul(4 init/fini + 70 slots)
    assert_eq!(m.rela_relocations, 1 + 3);
    assert_eq!(m.jmprel_relocations, 1 + 1);
    assert_eq!(m.relro_pages_locked, 3);
}

#[test]
fn test_x86_64_dso_chain_relr_rela_jmprel_and_relro() {
    let mut store = InMemoryDsoStore::new();

    let mut py = SyntheticDsoSpec::new("libpython3.13.so", Elf64Machine::X86_64);
    py.text_fingerprint = 0x8664_0001;
    py.exports = vec![
        ExportSpec { name: "PyMem_Malloc", vaddr: 0x1100 },
        ExportSpec { name: "Py_IncRef", vaddr: 0x1180 },
        ExportSpec { name: "PyObject_Call", vaddr: 0x1200 },
    ];
    py.init_array_vals = vec![0x1010];
    store.insert("libpython3.13.so", py.build());

    let mut numpy = SyntheticDsoSpec::new("numpy_umath.so", Elf64Machine::X86_64);
    numpy.text_fingerprint = 0x8664_0002;
    numpy.needed = vec!["libpython3.13.so"];
    numpy.exports = vec![
        ExportSpec { name: "PyInit__multiarray_umath", vaddr: 0x1300 },
        ExportSpec { name: "umath_simd_dot", vaddr: 0x1380 },
    ];
    numpy.imports = vec![
        ImportSpec { name: "PyMem_Malloc", weak: false },
        ImportSpec { name: "Py_IncRef", weak: false },
        ImportSpec { name: "PyObject_Call", weak: false },
    ];
    numpy.init_array_vals = vec![0x1050];
    numpy.relr_slots = vec![
        RelrSlotSpec { slot_vaddr: RELRO_VADDR + 0x400, initial_link_val: 0x1300 },
        RelrSlotSpec { slot_vaddr: RELRO_VADDR + 0x410, initial_link_val: 0x1380 }, // sparse gap inside bitmap
        RelrSlotSpec { slot_vaddr: RELRO_VADDR + 0x5f8, initial_link_val: 0x13c0 }, // bit 62 edge of 63-bit bitmap!
    ];
    numpy.rela_entries = vec![
        RelaSpec {
            r_offset: RELRO_VADDR + 0x700,
            sym_name: None,
            r_type: R_X86_64_RELATIVE,
            r_addend: 0x1777,
        },
        RelaSpec {
            r_offset: RELRO_VADDR + 0x708,
            sym_name: Some("PyObject_Call".to_string()),
            r_type: R_X86_64_64,
            r_addend: 0x20,
        },
        RelaSpec {
            r_offset: RELRO_VADDR + 0x710,
            sym_name: Some("Py_IncRef".to_string()),
            r_type: R_X86_64_GLOB_DAT,
            r_addend: 0,
        },
    ];
    numpy.jmprel_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x780,
        sym_name: Some("PyMem_Malloc".to_string()),
        r_type: R_X86_64_JUMP_SLOT,
        r_addend: 0,
    }];
    store.insert("numpy_umath.so", numpy.build());

    let mut linker = DynamicLinker::with_base_address(0x0000_7f40_0000_0000);
    let numpy_h = linker.dlopen("numpy_umath.so", &store).expect("dlopen numpy");
    let py_h = linker.handle_by_name("libpython3.13.so").expect("libpython loaded");

    assert_eq!(linker.init_order(), &[py_h, numpy_h]);

    let py_bias = linker.dso(py_h).unwrap().load_bias;
    let np_bias = linker.dso(numpy_h).unwrap().load_bias;

    // Check sparse + bit-62 edge `DT_RELR` slots.
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x400), Some(np_bias + 0x1300));
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x410), Some(np_bias + 0x1380));
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x5f8), Some(np_bias + 0x13c0));

    // Check x86_64 RELA & JMPREL relocations.
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x700), Some(np_bias + 0x1777));
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x708), Some(py_bias + 0x1200 + 0x20));
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x710), Some(py_bias + 0x1180));
    assert_eq!(linker.read_u64(numpy_h, RELRO_VADDR + 0x780), Some(py_bias + 0x1100));

    // Verify `dlsym` works for both direct and transitive symbols.
    assert_eq!(
        linker.dlsym(numpy_h, "PyInit__multiarray_umath"),
        Some(np_bias + 0x1300)
    );
    assert_eq!(linker.dlsym(numpy_h, "PyMem_Malloc"), Some(py_bias + 0x1100));

    // Verify RELRO lock on x86_64 as well.
    assert!(matches!(
        linker.write_u64_checked(numpy_h, RELRO_VADDR + 0x780, 0),
        Err(LoadError::WriteToReadOnlyMemory(_))
    ));
}

#[test]
fn test_bloom_filter_o1_rejection_for_missing_symbols() {
    let mut store = InMemoryDsoStore::new();
    let names: Vec<String> = (0..32).map(|i| format!("dino_fast_export_sym_{i}")).collect();
    let mut dso = SyntheticDsoSpec::new("libfast.so", Elf64Machine::AArch64);
    dso.exports = names
        .iter()
        .enumerate()
        .map(|(i, n)| ExportSpec {
            name: n.as_str(),
            vaddr: 0x1000 + (i as u64) * 16,
        })
        .collect();
    store.insert("libfast.so", dso.build());

    let mut linker = DynamicLinker::new();
    let h = linker.dlopen("libfast.so", &store).expect("dlopen libfast.so");
    let bias = linker.dso(h).unwrap().load_bias;

    // 1. Every exported symbol must resolve accurately.
    for (i, name) in names.iter().enumerate() {
        assert_eq!(linker.dlsym(h, name), Some(bias + 0x1000 + (i as u64) * 16));
    }

    // 2. Query 200 missing symbols and verify O(1) 64-bit Bloom filter rejections!
    let before_rejections = linker.metrics().bloom_rejections;
    let before_checks = linker.metrics().bloom_checks;
    for i in 0..200 {
        let missing = format!("nonexistent_missing_symbol_{i}_xyz");
        assert_eq!(linker.dlsym(h, &missing), None);
    }
    let checks_delta = linker.metrics().bloom_checks - before_checks;
    let rejections_delta = linker.metrics().bloom_rejections - before_rejections;
    assert_eq!(checks_delta, 200);
    // With a tuned 64-bit Bloom filter (~16 bits/symbol), > 85% of misses reject in O(1).
    assert!(
        rejections_delta >= 170,
        "expected >= 170 O(1) Bloom rejections out of 200 misses, got {rejections_delta}"
    );

    // Direct table check confirms `GnuHashLookup::BloomRejected` variant.
    let gh = linker.dso(h).unwrap().gnu_hash.as_ref().unwrap();
    let direct_rejects = (0..200)
        .filter(|i| {
            matches!(
                gh.lookup(&format!("definitely_not_exported_{i}")),
                GnuHashLookup::BloomRejected
            )
        })
        .count();
    assert!(direct_rejects >= 170);
}

#[test]
fn test_dt_relr_achieves_over_90_percent_size_reduction_vs_rela() {
    let offsets: Vec<u64> = (0..128u64).map(|i| 0x2000 + i * 8).collect();
    let relr_bytes = RelrEncoder::encode_bytes(&offsets).expect("encode DT_RELR");
    let equivalent_rela_bytes = offsets.len() * ELF64_RELA_SIZE; // 128 * 24 = 3072 bytes

    // 128 consecutive pointers = 1 address word + 3 bitmap words = 32 bytes vs 3072 bytes (98.96% smaller!).
    assert!(
        relr_bytes.len() * 10 < equivalent_rela_bytes,
        "expected >90% reduction: RELR={} bytes vs RELA={} bytes",
        relr_bytes.len(),
        equivalent_rela_bytes
    );
    assert_eq!(relr_bytes.len(), 4 * ELF64_RELR_SIZE);
}

#[test]
fn test_shared_vmo_text_deduplication_across_processes() {
    let store = build_firefox_aarch64_store();
    let mut shared_vmos = SharedVmoRegistry::new();

    let mut proc_a = DynamicLinker::with_base_address(0x0000_7f10_0000_0000);
    let mut proc_b = DynamicLinker::with_base_address(0x0000_7f20_0000_0000);

    let xul_a = proc_a
        .dlopen_with_vmo_registry("libxul.so", &store, &mut shared_vmos)
        .expect("proc_a dlopen");
    let xul_b = proc_b
        .dlopen_with_vmo_registry("libxul.so", &store, &mut shared_vmos)
        .expect("proc_b dlopen");

    // Process A mapped 3 DSOs * 2 RX pages = 6 shared read-only pages (0 saved yet).
    assert_eq!(proc_a.metrics().shared_ro_pages_mapped, 6);
    assert_eq!(proc_a.metrics().shared_ro_pages_saved, 0);
    assert_eq!(shared_vmos.active_vmo_count(), 3);

    // Process B reused 100% of `.text`/`.rodata` shared VMOs with ZERO page copies!
    assert_eq!(proc_b.metrics().shared_ro_pages_mapped, 6);
    assert_eq!(proc_b.metrics().shared_ro_pages_saved, 6);
    assert_eq!(shared_vmos.active_vmo_count(), 3);

    // Exact same `SharedVmoId`s attached to both processes' RX segments.
    let vmos_a = proc_a.dso(xul_a).unwrap().shared_vmo_ids();
    let vmos_b = proc_b.dso(xul_b).unwrap().shared_vmo_ids();
    assert_eq!(vmos_a, vmos_b);
    assert_eq!(vmos_a.len(), 1);
    assert_eq!(shared_vmos.refcount(vmos_a[0]), 2);

    // Verify RX segment is backed by `SharedReadOnlyVmo` with `ReadExecute` protection.
    let rx_seg = &proc_a.dso(xul_a).unwrap().segments[0];
    assert_eq!(rx_seg.protection, MemoryProtection::ReadExecute);
    assert!(matches!(rx_seg.mapping_kind, VmoMappingKind::SharedReadOnlyVmo(_)));

    // Verify private writable GOT/RELR slots are independently relocated per process!
    let bias_a = proc_a.dso(xul_a).unwrap().load_bias;
    let bias_b = proc_b.dso(xul_b).unwrap().load_bias;
    assert_ne!(bias_a, bias_b);
    assert_eq!(
        proc_a.read_u64_with_registry(xul_a, RELRO_VADDR + 0x600, &shared_vmos),
        Some(bias_a + 0x1400)
    );
    assert_eq!(
        proc_b.read_u64_with_registry(xul_b, RELRO_VADDR + 0x600, &shared_vmos),
        Some(bias_b + 0x1400)
    );

    // Closing process A drops shared VMO refcounts from 2 -> 1 (still live for process B).
    assert_eq!(
        proc_a.dlclose_with_vmo_registry(xul_a, &mut shared_vmos),
        Ok(true)
    );
    assert_eq!(shared_vmos.refcount(vmos_a[0]), 1);
    assert_eq!(shared_vmos.active_vmo_count(), 3);

    // Closing process B frees all shared VMOs cleanly.
    assert_eq!(
        proc_b.dlclose_with_vmo_registry(xul_b, &mut shared_vmos),
        Ok(true)
    );
    assert_eq!(shared_vmos.active_vmo_count(), 0);
}

#[test]
fn test_dlopen_dlsym_dlclose_refcounting_and_cascading_unload() {
    let store = build_firefox_aarch64_store();
    let mut linker = DynamicLinker::new();

    // Open `libc.so` explicitly first so it has external_refcount == 1.
    let libc_pinned = linker.dlopen("libc.so", &store).expect("dlopen libc");
    assert_eq!(linker.dso(libc_pinned).unwrap().external_refcount, 1);

    // Open `libxul.so` twice -> returns same handle, refcount == 2.
    let xul_1 = linker.dlopen("libxul.so", &store).expect("dlopen libxul 1");
    let xul_2 = linker.dlopen("libxul.so", &store).expect("dlopen libxul 2");
    assert_eq!(xul_1, xul_2);
    assert_eq!(linker.dso(xul_1).unwrap().external_refcount, 2);
    assert_eq!(linker.loaded_count(), 3);
    assert_eq!(linker.metrics().dsos_loaded, 3);

    // Transitive `dlsym` finds `malloc` from `libxul.so`'s dependency closure.
    let libc_bias = linker.dso(libc_pinned).unwrap().load_bias;
    assert_eq!(linker.dlsym(xul_1, "malloc"), Some(libc_bias + 0x1100));

    // First `dlclose(xul)` decrements refcount 2 -> 1, keeps everything loaded.
    assert_eq!(linker.dlclose(xul_1), Ok(false));
    assert!(linker.is_loaded(xul_1));
    assert_eq!(linker.loaded_count(), 3);

    // Second `dlclose(xul)` unloads `libxul.so` and cascades to `libnss3.so`,
    // while keeping explicitly-opened `libc.so` alive!
    assert_eq!(linker.dlclose(xul_2), Ok(true));
    assert!(!linker.is_loaded(xul_1));
    assert!(linker.handle_by_name("libnss3.so").is_none());
    assert!(linker.is_loaded(libc_pinned));
    assert_eq!(linker.loaded_count(), 1);
    assert_eq!(linker.metrics().dsos_unloaded, 2);

    // Closing already-unloaded handle returns `InvalidHandle`.
    assert_eq!(linker.dlclose(xul_1), Err(LoadError::InvalidHandle(xul_1)));

    // Finally closing `libc.so` unloads it and releases its internal shared VMO.
    assert_eq!(linker.dlclose(libc_pinned), Ok(true));
    assert_eq!(linker.loaded_count(), 0);
    assert_eq!(linker.vmo_registry().active_vmo_count(), 0);
}

#[test]
fn test_security_wx_machine_mismatch_and_weak_vs_global_symbols() {
    // 1. W^X violation must be rejected.
    let mut store = InMemoryDsoStore::new();
    let mut bad_wx = SyntheticDsoSpec::new("libbadwx.so", Elf64Machine::X86_64);
    bad_wx.violate_wx = true;
    store.insert("libbadwx.so", bad_wx.build());

    let mut linker = DynamicLinker::new();
    assert_eq!(
        linker.dlopen("libbadwx.so", &store),
        Err(LoadError::WxViolation("libbadwx.so".to_string()))
    );
    assert_eq!(linker.loaded_count(), 0);

    // 2. Machine mismatch across `DT_NEEDED` must be rejected and rolled back cleanly.
    let mut mixed_store = InMemoryDsoStore::new();
    let x86_dep = SyntheticDsoSpec::new("libx86.so", Elf64Machine::X86_64);
    let mut arm_app = SyntheticDsoSpec::new("libarm.so", Elf64Machine::AArch64);
    arm_app.needed = vec!["libx86.so"];
    mixed_store.insert("libx86.so", x86_dep.build());
    mixed_store.insert("libarm.so", arm_app.build());

    let mut mixed_linker = DynamicLinker::new();
    assert_eq!(
        mixed_linker.dlopen("libarm.so", &mixed_store),
        Err(LoadError::MachineMismatch {
            expected: Elf64Machine::AArch64,
            found: Elf64Machine::X86_64,
        })
    );
    assert_eq!(mixed_linker.loaded_count(), 0);
    assert_eq!(mixed_linker.vmo_registry().active_vmo_count(), 0);

    // 3. Unresolved `STB_WEAK` symbol binds to 0; unresolved `STB_GLOBAL` fails & rolls back.
    let mut weak_store = InMemoryDsoStore::new();
    let mut weak_dso = SyntheticDsoSpec::new("libweak.so", Elf64Machine::AArch64);
    weak_dso.imports = vec![ImportSpec {
        name: "optional_telemetry_hook",
        weak: true,
    }];
    weak_dso.rela_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x400,
        sym_name: Some("optional_telemetry_hook".to_string()),
        r_type: R_AARCH64_GLOB_DAT,
        r_addend: 0,
    }];
    weak_store.insert("libweak.so", weak_dso.build());

    let mut strong_dso = SyntheticDsoSpec::new("libmissing.so", Elf64Machine::AArch64);
    strong_dso.imports = vec![ImportSpec {
        name: "required_missing_fn",
        weak: false,
    }];
    strong_dso.rela_entries = vec![RelaSpec {
        r_offset: RELRO_VADDR + 0x400,
        sym_name: Some("required_missing_fn".to_string()),
        r_type: R_AARCH64_GLOB_DAT,
        r_addend: 0,
    }];
    weak_store.insert("libmissing.so", strong_dso.build());

    let mut sym_linker = DynamicLinker::new();
    let weak_h = sym_linker.dlopen("libweak.so", &weak_store).expect("weak symbol ok");
    assert_eq!(sym_linker.read_u64(weak_h, RELRO_VADDR + 0x400), Some(0));

    assert_eq!(
        sym_linker.dlopen("libmissing.so", &weak_store),
        Err(LoadError::Reloc(RelocError::UnresolvedSymbol(
            "required_missing_fn".to_string()
        )))
    );
    // `libweak.so` stays loaded while `libmissing.so` was cleanly rolled back.
    assert_eq!(sym_linker.loaded_count(), 1);

    // Quick sanity check on zero-copy `Elf64Image::parse`.
    let raw = weak_store.fetch("libweak.so").unwrap();
    let parsed = Elf64Image::parse(raw).expect("parse ELF64");
    assert_eq!(parsed.header().machine, Elf64Machine::AArch64);
    assert_eq!(parsed.load_segments().count(), 2);
}
