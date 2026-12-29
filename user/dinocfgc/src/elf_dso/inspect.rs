use anyhow::{Context, Result, bail};
use runtime_abi::sysconfig::SysConfigBlob;

use super::{
    DT_GNU_HASH, DT_NULL, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMTAB, DsoInspection, ELFCLASS64,
    ELFDATA2LSB, ELFMAG, ET_DYN, PF_W, PF_X, PT_DYNAMIC, PT_LOAD, SYSCONFIG_DSO_BLOB_LEN_SYMBOL,
    SYSCONFIG_DSO_BLOB_SYMBOL, SYSCONFIG_DSO_PKI_SYMBOL, gnu_hash, read_u16, read_u32, read_u64,
};

/// Parses and verifies an emitted `libsysconfig.so` ELF64 DSO, resolving
/// `dinoforge_sysconfig_blob` via `DT_GNU_HASH` and extracting the embedded [`SysConfigBlob`].
pub fn inspect_libsysconfig_so(bytes: &[u8]) -> Result<DsoInspection> {
    if bytes.len() < 64 {
        bail!("ELF64 DSO truncated (< 64B)");
    }
    if bytes[0..4] != ELFMAG || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        bail!("not a little-endian ELF64 image");
    }
    let e_type = read_u16(bytes, 16);
    if e_type != ET_DYN {
        bail!("expected ET_DYN (3), got {e_type}");
    }
    let e_machine = read_u16(bytes, 18);
    let e_phoff = read_u64(bytes, 32) as usize;
    let e_phentsize = read_u16(bytes, 54) as usize;
    let e_phnum = read_u16(bytes, 56) as usize;
    if e_phentsize < 56 || e_phoff + e_phnum * e_phentsize > bytes.len() {
        bail!("invalid ELF64 program header table");
    }

    let mut load_segment_count = 0usize;
    let mut has_writable_segment = false;
    let mut has_executable_segment = false;
    let mut dynamic_range: Option<(usize, usize)> = None;

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = read_u32(bytes, off);
        let p_flags = read_u32(bytes, off + 4);
        let p_offset = read_u64(bytes, off + 8) as usize;
        let p_filesz = read_u64(bytes, off + 32) as usize;
        if p_offset.checked_add(p_filesz).is_none_or(|e| e > bytes.len()) {
            bail!("program header {i} out of file bounds");
        }
        if p_type == PT_LOAD {
            load_segment_count += 1;
            if (p_flags & PF_W) != 0 {
                has_writable_segment = true;
            }
            if (p_flags & PF_X) != 0 {
                has_executable_segment = true;
            }
        } else if p_type == PT_DYNAMIC {
            dynamic_range = Some((p_offset, p_filesz));
        }
    }

    let (dyn_off, dyn_len) = dynamic_range.context("missing PT_DYNAMIC segment")?;
    let mut soname_off = None;
    let mut gnu_hash_off = None;
    let mut strtab_off = None;
    let mut strsz = None;
    let mut symtab_off = None;

    for pos in (dyn_off..dyn_off + dyn_len).step_by(16) {
        let tag = read_u64(bytes, pos) as i64;
        let val = read_u64(bytes, pos + 8) as usize;
        match tag {
            DT_NULL => break,
            DT_SONAME => soname_off = Some(val),
            DT_GNU_HASH => gnu_hash_off = Some(val),
            DT_STRTAB => strtab_off = Some(val),
            DT_STRSZ => strsz = Some(val),
            DT_SYMTAB => symtab_off = Some(val),
            _ => {}
        }
    }

    let strtab = strtab_off.context("missing DT_STRTAB")?;
    let strtab_len = strsz.context("missing DT_STRSZ")?;
    let str_slice = bytes
        .get(strtab..strtab + strtab_len)
        .context("DT_STRTAB out of bounds")?;
    let soname = read_cstr(str_slice, soname_off.context("missing DT_SONAME")?)?;

    let gh = gnu_hash_off.context("missing DT_GNU_HASH")?;
    let symtab = symtab_off.context("missing DT_SYMTAB")?;

    let (blob_vaddr, blob_size) = gnu_hash_lookup_sym(
        &bytes[gh..],
        &bytes[symtab..],
        str_slice,
        SYSCONFIG_DSO_BLOB_SYMBOL,
    )
    .context("symbol dinoforge_sysconfig_blob not found via DT_GNU_HASH")?;
    let (blob_len_vaddr, _) = gnu_hash_lookup_sym(
        &bytes[gh..],
        &bytes[symtab..],
        str_slice,
        SYSCONFIG_DSO_BLOB_LEN_SYMBOL,
    )
    .context("symbol dinoforge_sysconfig_blob_len not found via DT_GNU_HASH")?;

    let blob_off = usize::try_from(blob_vaddr)?;
    let blob_len = usize::try_from(blob_size)?;
    if blob_len != core::mem::size_of::<SysConfigBlob>() || blob_off + blob_len > bytes.len() {
        bail!("dinoforge_sysconfig_blob size/offset mismatch");
    }
    if blob_off % 64 != 0 {
        bail!("dinoforge_sysconfig_blob is not 64-byte aligned in .rodata");
    }

    // SAFETY: SysConfigBlob is #[repr(C, align(64))] POD; copy unaligned from slice into aligned struct.
    let blob = unsafe {
        let mut dst = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
        core::ptr::copy_nonoverlapping(
            bytes[blob_off..blob_off + blob_len].as_ptr(),
            dst.as_mut_ptr() as *mut u8,
            blob_len,
        );
        dst.assume_init()
    };

    let pki_bundle_json = if let Some((pki_vaddr, pki_size)) = gnu_hash_lookup_sym(
        &bytes[gh..],
        &bytes[symtab..],
        str_slice,
        SYSCONFIG_DSO_PKI_SYMBOL,
    ) {
        let pki_off = usize::try_from(pki_vaddr)?;
        let pki_len = usize::try_from(pki_size)?;
        let slice = bytes
            .get(pki_off..pki_off + pki_len)
            .context("dinoforge_sysconfig_pki_bundle out of bounds")?;
        Some(slice.to_vec())
    } else {
        None
    };

    Ok(DsoInspection {
        e_machine,
        soname,
        load_segment_count,
        has_writable_segment,
        has_executable_segment,
        blob_vaddr,
        blob_size,
        blob_len_vaddr,
        blob,
        pki_bundle_json,
    })
}

fn gnu_hash_lookup_sym(
    gh: &[u8],
    symtab: &[u8],
    strtab: &[u8],
    target: &str,
) -> Option<(u64, u64)> {
    if gh.len() < 16 {
        return None;
    }
    let nbuckets = read_u32(gh, 0) as usize;
    let symoffset = read_u32(gh, 4) as usize;
    let bloom_size = read_u32(gh, 8) as usize;
    let bloom_shift = read_u32(gh, 12);
    let h = gnu_hash(target.as_bytes());

    let bloom_off = 16;
    let buckets_off = bloom_off + bloom_size * 8;
    let chains_off = buckets_off + nbuckets * 4;
    if chains_off > gh.len() {
        return None;
    }

    let word = read_u64(gh, bloom_off + (((h as usize) / 64) % bloom_size) * 8);
    let mask = (1u64 << (h & 63)) | (1u64 << ((h >> bloom_shift) & 63));
    if (word & mask) != mask {
        return None;
    }

    let mut sym_idx = read_u32(gh, buckets_off + ((h as usize) % nbuckets) * 4) as usize;
    if sym_idx < symoffset {
        return None;
    }

    loop {
        let chain_idx = sym_idx - symoffset;
        let cword = read_u32(gh, chains_off + chain_idx * 4);
        if (cword & !1) == (h & !1) {
            let soff = sym_idx * 24;
            let st_name = read_u32(symtab, soff) as usize;
            if read_cstr(strtab, st_name).ok().as_deref() == Some(target) {
                let st_value = read_u64(symtab, soff + 8);
                let st_size = read_u64(symtab, soff + 16);
                return Some((st_value, st_size));
            }
        }
        if (cword & 1) != 0 {
            return None;
        }
        sym_idx += 1;
    }
}

fn read_cstr(table: &[u8], off: usize) -> Result<String> {
    let tail = table.get(off..).context("string offset out of bounds")?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .context("unterminated string in ELF string table")?;
    Ok(String::from_utf8(tail[..end].to_vec())?)
}
