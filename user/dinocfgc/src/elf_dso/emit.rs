use anyhow::Result;
use runtime_abi::sysconfig::SysConfigBlob;

use super::{
    DT_GNU_HASH, DT_NULL, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMTAB, ELFCLASS64, ELFDATA2LSB,
    ELFMAG, ET_DYN, EV_CURRENT, ElfTargetArch, PF_R, PF_W, PT_DYNAMIC, PT_GNU_STACK, PT_LOAD,
    SYSCONFIG_DSO_BLOB_LEN_SYMBOL, SYSCONFIG_DSO_BLOB_SYMBOL, SYSCONFIG_DSO_PKI_LEN_SYMBOL,
    SYSCONFIG_DSO_PKI_SYMBOL, SYSCONFIG_DSO_SONAME, gnu_hash, read_u32,
};

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_HASH: u32 = 5;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_HASH: u32 = 0x6fff_fff6;

const SHF_ALLOC: u64 = 1 << 1;

const DT_HASH: i64 = 4;
const DT_SYMENT: i64 = 11;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;

const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

const STB_GLOBAL: u8 = 1;
const STT_OBJECT: u8 = 1;

struct ExportSym<'a> {
    name: &'a str,
    str_off: u32,
    vaddr: u64,
    size: u64,
    gnu_hash: u32,
    bucket: usize,
}

const fn sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < name.len() {
        h = (h << 4).wrapping_add(name[i] as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
        i += 1;
    }
    h
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn pad_to(buf: &mut Vec<u8>, align: usize) -> usize {
    let target = align_up(buf.len(), align);
    buf.resize(target, 0);
    target
}

/// Emits a valid, zero-relocation, strictly read-only (`R--`) ELF64 `ET_DYN` shared object
/// (`libsysconfig.so`) whose 64-byte-aligned `.rodata` embeds `blob` at `dinoforge_sysconfig_blob`.
pub fn emit_libsysconfig_so(blob: &SysConfigBlob, arch: ElfTargetArch) -> Result<Vec<u8>> {
    emit_libsysconfig_so_with_pki(blob, None, arch)
}

/// Emits `libsysconfig.so` embedding `blob` plus an optional Tier-1 P-384 X.509 signature bundle
/// (`dinoforge_sysconfig_pki_bundle` / `dinoforge_sysconfig_pki_bundle_len`) in `.rodata` (`PF_R` only).
pub fn emit_libsysconfig_so_with_pki(
    blob: &SysConfigBlob,
    pki_bundle_json: Option<&[u8]>,
    arch: ElfTargetArch,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2048 + pki_bundle_json.map_or(0, <[u8]>::len));

    let ehdr_size = 64usize;
    let phdr_size = 56usize;
    let phnum = 3usize;
    out.resize(ehdr_size + phnum * phdr_size, 0);

    let mut dynstr = Vec::new();
    dynstr.push(0);
    let soname_off = dynstr.len() as u32;
    dynstr.extend_from_slice(SYSCONFIG_DSO_SONAME.as_bytes());
    dynstr.push(0);
    let sym_blob_off = dynstr.len() as u32;
    dynstr.extend_from_slice(SYSCONFIG_DSO_BLOB_SYMBOL.as_bytes());
    dynstr.push(0);
    let sym_len_off = dynstr.len() as u32;
    dynstr.extend_from_slice(SYSCONFIG_DSO_BLOB_LEN_SYMBOL.as_bytes());
    dynstr.push(0);
    let pki_syms = if pki_bundle_json.is_some() {
        let pki_off = dynstr.len() as u32;
        dynstr.extend_from_slice(SYSCONFIG_DSO_PKI_SYMBOL.as_bytes());
        dynstr.push(0);
        let pki_len_off = dynstr.len() as u32;
        dynstr.extend_from_slice(SYSCONFIG_DSO_PKI_LEN_SYMBOL.as_bytes());
        dynstr.push(0);
        Some((pki_off, pki_len_off))
    } else {
        None
    };

    let nbuckets = if pki_syms.is_some() { 4usize } else { 2usize };
    let symoffset = 1u32;
    let bloom_size = 1usize;
    let bloom_shift = 6u32;
    let n_exported = if pki_syms.is_some() { 4usize } else { 2usize };
    let n_syms = 1 + n_exported;

    let gnu_hash_off = pad_to(&mut out, 8);
    let gnu_hash_size = 16 + bloom_size * 8 + nbuckets * 4 + n_exported * 4;
    out.resize(gnu_hash_off + gnu_hash_size, 0);

    let sysv_hash_off = pad_to(&mut out, 4);
    let sysv_hash_size = 8 + nbuckets * 4 + n_syms * 4;
    out.resize(sysv_hash_off + sysv_hash_size, 0);

    let dynsym_off = pad_to(&mut out, 8);
    let dynsym_size = n_syms * 24;
    out.resize(dynsym_off + dynsym_size, 0);

    let dynstr_off = out.len();
    out.extend_from_slice(&dynstr);
    let dynstr_size = dynstr.len();

    let dynamic_off = pad_to(&mut out, 8);
    let dyn_entries = 10usize;
    let dynamic_size = dyn_entries * 16;
    out.resize(dynamic_off + dynamic_size, 0);

    let rodata_off = pad_to(&mut out, 64);
    let blob_vaddr = rodata_off as u64;
    let blob_size = core::mem::size_of::<SysConfigBlob>() as u64;
    out.extend_from_slice(blob.as_bytes());
    let blob_len_vaddr = out.len() as u64;
    out.extend_from_slice(&blob_size.to_le_bytes());

    let pki_addrs = if let Some(pki_bytes) = pki_bundle_json {
        let pki_vaddr = out.len() as u64;
        let pki_size = pki_bytes.len() as u64;
        out.extend_from_slice(pki_bytes);
        let pki_len_off = pad_to(&mut out, 8);
        let pki_len_vaddr = pki_len_off as u64;
        out.extend_from_slice(&pki_size.to_le_bytes());
        Some((pki_vaddr, pki_size, pki_len_vaddr))
    } else {
        None
    };

    let rodata_size = out.len() - rodata_off;
    let pt_load_end = out.len();

    let mut exports = vec![
        ExportSym {
            name: SYSCONFIG_DSO_BLOB_SYMBOL,
            str_off: sym_blob_off,
            vaddr: blob_vaddr,
            size: blob_size,
            gnu_hash: gnu_hash(SYSCONFIG_DSO_BLOB_SYMBOL.as_bytes()),
            bucket: (gnu_hash(SYSCONFIG_DSO_BLOB_SYMBOL.as_bytes()) as usize) % nbuckets,
        },
        ExportSym {
            name: SYSCONFIG_DSO_BLOB_LEN_SYMBOL,
            str_off: sym_len_off,
            vaddr: blob_len_vaddr,
            size: 8,
            gnu_hash: gnu_hash(SYSCONFIG_DSO_BLOB_LEN_SYMBOL.as_bytes()),
            bucket: (gnu_hash(SYSCONFIG_DSO_BLOB_LEN_SYMBOL.as_bytes()) as usize) % nbuckets,
        },
    ];
    if let (Some((pki_str_off, pki_len_str_off)), Some((pki_vaddr, pki_size, pki_len_vaddr))) =
        (pki_syms, pki_addrs)
    {
        exports.push(ExportSym {
            name: SYSCONFIG_DSO_PKI_SYMBOL,
            str_off: pki_str_off,
            vaddr: pki_vaddr,
            size: pki_size,
            gnu_hash: gnu_hash(SYSCONFIG_DSO_PKI_SYMBOL.as_bytes()),
            bucket: (gnu_hash(SYSCONFIG_DSO_PKI_SYMBOL.as_bytes()) as usize) % nbuckets,
        });
        exports.push(ExportSym {
            name: SYSCONFIG_DSO_PKI_LEN_SYMBOL,
            str_off: pki_len_str_off,
            vaddr: pki_len_vaddr,
            size: 8,
            gnu_hash: gnu_hash(SYSCONFIG_DSO_PKI_LEN_SYMBOL.as_bytes()),
            bucket: (gnu_hash(SYSCONFIG_DSO_PKI_LEN_SYMBOL.as_bytes()) as usize) % nbuckets,
        });
    }
    exports.sort_by_key(|s| s.bucket);

    let mut bloom_word = 0u64;
    for sym in &exports {
        bloom_word |= (1u64 << (sym.gnu_hash & 63)) | (1u64 << ((sym.gnu_hash >> bloom_shift) & 63));
    }
    write_u32_at(&mut out, gnu_hash_off, nbuckets as u32);
    write_u32_at(&mut out, gnu_hash_off + 4, symoffset);
    write_u32_at(&mut out, gnu_hash_off + 8, bloom_size as u32);
    write_u32_at(&mut out, gnu_hash_off + 12, bloom_shift);
    write_u64_at(&mut out, gnu_hash_off + 16, bloom_word);

    let buckets_base = gnu_hash_off + 16 + bloom_size * 8;
    let chains_base = buckets_base + nbuckets * 4;
    for (i, sym) in exports.iter().enumerate() {
        let sym_idx = symoffset + i as u32;
        let bucket_slot = buckets_base + sym.bucket * 4;
        if read_u32(&out, bucket_slot) == 0 {
            write_u32_at(&mut out, bucket_slot, sym_idx);
        }
        let is_last_in_bucket = i + 1 == exports.len() || exports[i + 1].bucket != sym.bucket;
        write_u32_at(&mut out, chains_base + i * 4, (sym.gnu_hash & !1) | u32::from(is_last_in_bucket));
    }

    write_u32_at(&mut out, sysv_hash_off, nbuckets as u32);
    write_u32_at(&mut out, sysv_hash_off + 4, n_syms as u32);
    let sysv_buckets_base = sysv_hash_off + 8;
    let sysv_chains_base = sysv_buckets_base + nbuckets * 4;
    for (i, sym) in exports.iter().enumerate() {
        let sym_idx = (1 + i) as u32;
        let b = (sysv_hash(sym.name.as_bytes()) as usize) % nbuckets;
        let prev = read_u32(&out, sysv_buckets_base + b * 4);
        write_u32_at(&mut out, sysv_buckets_base + b * 4, sym_idx);
        write_u32_at(&mut out, sysv_chains_base + (sym_idx as usize) * 4, prev);
    }

    for (i, sym) in exports.iter().enumerate() {
        let off = dynsym_off + (1 + i) * 24;
        write_u32_at(&mut out, off, sym.str_off);
        out[off + 4] = (STB_GLOBAL << 4) | STT_OBJECT;
        out[off + 5] = 0;
        write_u16_at(&mut out, off + 6, 6);
        write_u64_at(&mut out, off + 8, sym.vaddr);
        write_u64_at(&mut out, off + 16, sym.size);
    }

    let dyn_pairs: [(i64, u64); 10] = [
        (DT_SONAME, u64::from(soname_off)),
        (DT_GNU_HASH, gnu_hash_off as u64),
        (DT_HASH, sysv_hash_off as u64),
        (DT_STRTAB, dynstr_off as u64),
        (DT_SYMTAB, dynsym_off as u64),
        (DT_STRSZ, dynstr_size as u64),
        (DT_SYMENT, 24),
        (DT_FLAGS, DF_BIND_NOW),
        (DT_FLAGS_1, DF_1_NOW),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in dyn_pairs.iter().enumerate() {
        let off = dynamic_off + i * 16;
        write_u64_at(&mut out, off, tag as u64);
        write_u64_at(&mut out, off + 8, val);
    }

    let shstrtab_off = out.len();
    let mut shstrtab = vec![0u8];
    let sh_gnu_hash = add_cstr(&mut shstrtab, ".gnu.hash");
    let sh_hash = add_cstr(&mut shstrtab, ".hash");
    let sh_dynsym = add_cstr(&mut shstrtab, ".dynsym");
    let sh_dynstr = add_cstr(&mut shstrtab, ".dynstr");
    let sh_dynamic = add_cstr(&mut shstrtab, ".dynamic");
    let sh_rodata = add_cstr(&mut shstrtab, ".rodata");
    let sh_shstrtab = add_cstr(&mut shstrtab, ".shstrtab");
    out.extend_from_slice(&shstrtab);
    let shstrtab_size = shstrtab.len();

    let shoff = pad_to(&mut out, 8);
    let shdrs = [
        ShdrSpec::null(),
        ShdrSpec::new(sh_gnu_hash, SHT_GNU_HASH, SHF_ALLOC, gnu_hash_off, gnu_hash_size, 3, 0, 8, 4),
        ShdrSpec::new(sh_hash, SHT_HASH, SHF_ALLOC, sysv_hash_off, sysv_hash_size, 3, 0, 4, 4),
        ShdrSpec::new(sh_dynsym, SHT_DYNSYM, SHF_ALLOC, dynsym_off, dynsym_size, 4, 1, 8, 24),
        ShdrSpec::new(sh_dynstr, SHT_STRTAB, SHF_ALLOC, dynstr_off, dynstr_size, 0, 0, 1, 0),
        ShdrSpec::new(sh_dynamic, SHT_DYNAMIC, SHF_ALLOC, dynamic_off, dynamic_size, 4, 0, 8, 16),
        ShdrSpec::new(sh_rodata, SHT_PROGBITS, SHF_ALLOC, rodata_off, rodata_size, 0, 0, 64, 0),
        ShdrSpec::new(sh_shstrtab, SHT_STRTAB, 0, shstrtab_off, shstrtab_size, 0, 0, 1, 0),
    ];
    for sh in &shdrs {
        sh.write_to(&mut out);
    }

    out[0..4].copy_from_slice(&ELFMAG);
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = EV_CURRENT;
    write_u16_at(&mut out, 16, ET_DYN);
    write_u16_at(&mut out, 18, arch.e_machine());
    write_u32_at(&mut out, 20, 1);
    write_u64_at(&mut out, 24, 0);
    write_u64_at(&mut out, 32, ehdr_size as u64);
    write_u64_at(&mut out, 40, shoff as u64);
    write_u32_at(&mut out, 48, 0);
    write_u16_at(&mut out, 52, ehdr_size as u16);
    write_u16_at(&mut out, 54, phdr_size as u16);
    write_u16_at(&mut out, 56, phnum as u16);
    write_u16_at(&mut out, 58, 64);
    write_u16_at(&mut out, 60, shdrs.len() as u16);
    write_u16_at(&mut out, 62, 7);

    write_phdr(&mut out, ehdr_size, PT_LOAD, PF_R, 0, 0, pt_load_end as u64, pt_load_end as u64, 4096);
    write_phdr(
        &mut out,
        ehdr_size + phdr_size,
        PT_DYNAMIC,
        PF_R,
        dynamic_off as u64,
        dynamic_off as u64,
        dynamic_size as u64,
        dynamic_size as u64,
        8,
    );
    write_phdr(&mut out, ehdr_size + 2 * phdr_size, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 16);

    Ok(out)
}

struct ShdrSpec {
    name: u32,
    sh_type: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

impl ShdrSpec {
    const fn null() -> Self {
        Self { name: 0, sh_type: SHT_NULL, flags: 0, offset: 0, size: 0, link: 0, info: 0, addralign: 0, entsize: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    const fn new(name: u32, sh_type: u32, flags: u64, offset: usize, size: usize, link: u32, info: u32, addralign: u64, entsize: u64) -> Self {
        Self { name, sh_type, flags, offset, size, link, info, addralign, entsize }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let addr = if (self.flags & SHF_ALLOC) != 0 { self.offset as u64 } else { 0 };
        out.extend_from_slice(&self.name.to_le_bytes());
        out.extend_from_slice(&self.sh_type.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&(self.offset as u64).to_le_bytes());
        out.extend_from_slice(&(self.size as u64).to_le_bytes());
        out.extend_from_slice(&self.link.to_le_bytes());
        out.extend_from_slice(&self.info.to_le_bytes());
        out.extend_from_slice(&self.addralign.to_le_bytes());
        out.extend_from_slice(&self.entsize.to_le_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(out: &mut [u8], off: usize, p_type: u32, p_flags: u32, p_offset: u64, p_vaddr: u64, p_filesz: u64, p_memsz: u64, p_align: u64) {
    write_u32_at(out, off, p_type);
    write_u32_at(out, off + 4, p_flags);
    write_u64_at(out, off + 8, p_offset);
    write_u64_at(out, off + 16, p_vaddr);
    write_u64_at(out, off + 24, p_vaddr);
    write_u64_at(out, off + 32, p_filesz);
    write_u64_at(out, off + 40, p_memsz);
    write_u64_at(out, off + 48, p_align);
}

fn add_cstr(buf: &mut Vec<u8>, s: &str) -> u32 {
    let off = buf.len() as u32;
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    off
}

fn write_u16_at(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32_at(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64_at(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
