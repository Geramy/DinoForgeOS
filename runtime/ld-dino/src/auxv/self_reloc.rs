use alloc::string::String;
use alloc::vec::Vec;

use crate::elf64::{
    DT_NULL, DT_RELA, DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT, DT_RELRSZ, ELF64_DYN_SIZE,
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELF64_RELA_SIZE, ELF64_RELR_SIZE, ELFCLASS64, ELFDATA2LSB,
    ELFMAG, ET_DYN, EV_CURRENT, Elf64Machine, PT_DYNAMIC, PT_LOAD, read_i64_le, read_u16_le,
    read_u32_le, read_u64_le,
};
use crate::reloc::{R_AARCH64_RELATIVE, R_X86_64_RELATIVE, RelocError};

/// Default DSO search directories for `/lib/ld-dino.so`.
pub const DEFAULT_LIB_DIRS: [&str; 5] = [
    "/lib",
    "/usr/lib",
    "/sdk/lib",
    "/apps/firefox",
    "/apps/vscode",
];

/// Self-relocates `/lib/ld-dino.so` in place relative to `at_base` (`AT_BASE`) with ZERO heap
/// allocations and ZERO global variable accesses.
///
/// # Safety
/// `at_base` must point to the mapped, writable ELF64 `ET_DYN` image of `ld-dino.so`.
pub unsafe fn self_relocate_at_base(at_base: u64) -> Result<usize, RelocError> {
    if at_base == 0 {
        return Ok(0);
    }
    let base_ptr = at_base as *const u8;
    let ehdr_bytes = unsafe { core::slice::from_raw_parts(base_ptr, ELF64_EHDR_SIZE) };
    if ehdr_bytes[0..4] != ELFMAG
        || ehdr_bytes[4] != ELFCLASS64
        || ehdr_bytes[5] != ELFDATA2LSB
        || ehdr_bytes[6] != EV_CURRENT
    {
        return Err(RelocError::Elf(crate::elf64::Elf64Error::InvalidMagic));
    }
    let e_type = read_u16_le(ehdr_bytes, 16).unwrap_or(0);
    if e_type != ET_DYN {
        return Err(RelocError::Elf(crate::elf64::Elf64Error::UnsupportedType(
            e_type,
        )));
    }
    let raw_machine = read_u16_le(ehdr_bytes, 18).unwrap_or(0);
    let machine = Elf64Machine::from_raw(raw_machine).ok_or(RelocError::Elf(
        crate::elf64::Elf64Error::UnsupportedMachine(raw_machine),
    ))?;
    let e_phoff = read_u64_le(ehdr_bytes, 32).unwrap_or(0);
    let e_phentsize = read_u16_le(ehdr_bytes, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(ehdr_bytes, 56).unwrap_or(0) as usize;
    if e_phnum == 0 || e_phentsize < ELF64_PHDR_SIZE {
        return Err(RelocError::Elf(
            crate::elf64::Elf64Error::InvalidProgramHeaderTable,
        ));
    }

    let ph_base = unsafe { base_ptr.add(e_phoff as usize) };
    let mut min_vaddr = u64::MAX;
    let mut dyn_vaddr = 0u64;
    let mut dyn_memsz = 0u64;

    for i in 0..e_phnum {
        let ph =
            unsafe { core::slice::from_raw_parts(ph_base.add(i * e_phentsize), ELF64_PHDR_SIZE) };
        let p_type = read_u32_le(ph, 0).unwrap_or(0);
        let p_vaddr = read_u64_le(ph, 16).unwrap_or(0);
        let p_memsz = read_u64_le(ph, 40).unwrap_or(0);
        if p_type == PT_LOAD && p_memsz > 0 && p_vaddr < min_vaddr {
            min_vaddr = p_vaddr;
        } else if p_type == PT_DYNAMIC {
            dyn_vaddr = p_vaddr;
            dyn_memsz = p_memsz;
        }
    }

    if min_vaddr == u64::MAX || dyn_vaddr == 0 {
        return Ok(0);
    }
    let load_bias = at_base.wrapping_sub(min_vaddr);
    let dyn_ptr = load_bias.wrapping_add(dyn_vaddr) as *const u8;
    let dyn_bytes = unsafe { core::slice::from_raw_parts(dyn_ptr, dyn_memsz as usize) };

    let mut relr_vaddr = 0u64;
    let mut relrsz = 0u64;
    let mut relrent = ELF64_RELR_SIZE as u64;
    let mut rela_vaddr = 0u64;
    let mut relasz = 0u64;
    let mut relaent = ELF64_RELA_SIZE as u64;

    let mut off = 0usize;
    while off + ELF64_DYN_SIZE <= dyn_bytes.len() {
        let d_tag = read_i64_le(dyn_bytes, off).unwrap_or(DT_NULL);
        let d_val = read_u64_le(dyn_bytes, off + 8).unwrap_or(0);
        off += ELF64_DYN_SIZE;
        if d_tag == DT_NULL {
            break;
        }
        match d_tag {
            DT_RELR => relr_vaddr = d_val,
            DT_RELRSZ => relrsz = d_val,
            DT_RELRENT => relrent = d_val,
            DT_RELA => rela_vaddr = d_val,
            DT_RELASZ => relasz = d_val,
            DT_RELAENT => relaent = d_val,
            _ => {}
        }
    }

    let mut count = 0usize;
    if relr_vaddr != 0 && relrsz > 0 {
        if relrent != ELF64_RELR_SIZE as u64 || !relrsz.is_multiple_of(ELF64_RELR_SIZE as u64) {
            return Err(RelocError::InvalidRelrTable);
        }
        let relr_ptr = load_bias.wrapping_add(relr_vaddr) as *const u8;
        let relr_bytes = unsafe { core::slice::from_raw_parts(relr_ptr, relrsz as usize) };
        let (chunks, _) = relr_bytes.as_chunks::<ELF64_RELR_SIZE>();
        let mut where_addr: Option<u64> = None;
        for chunk in chunks {
            let entry = u64::from_le_bytes(*chunk);
            if (entry & 1) == 0 {
                let slot = load_bias.wrapping_add(entry) as *mut u64;
                let cur = unsafe { core::ptr::read_unaligned(slot) };
                unsafe { core::ptr::write_unaligned(slot, cur.wrapping_add(load_bias)) };
                count += 1;
                where_addr = Some(entry.wrapping_add(8));
            } else {
                let base = where_addr.ok_or(RelocError::InvalidRelrTable)?;
                let mut bitmap = entry >> 1;
                while bitmap != 0 {
                    let bit = bitmap.trailing_zeros() as u64;
                    let slot = load_bias.wrapping_add(base + bit * 8) as *mut u64;
                    let cur = unsafe { core::ptr::read_unaligned(slot) };
                    unsafe { core::ptr::write_unaligned(slot, cur.wrapping_add(load_bias)) };
                    count += 1;
                    bitmap &= bitmap - 1;
                }
                where_addr = Some(base.wrapping_add(63 * 8));
            }
        }
    }

    if rela_vaddr != 0 && relasz > 0 {
        if relaent < ELF64_RELA_SIZE as u64 || !relasz.is_multiple_of(relaent) {
            return Err(RelocError::InvalidRelaTable);
        }
        let rela_ptr = load_bias.wrapping_add(rela_vaddr) as *const u8;
        let rela_bytes = unsafe { core::slice::from_raw_parts(rela_ptr, relasz as usize) };
        let stride = relaent as usize;
        let mut cursor = 0usize;
        while cursor < rela_bytes.len() {
            let r_offset = read_u64_le(rela_bytes, cursor).unwrap_or(0);
            let r_info = read_u64_le(rela_bytes, cursor + 8).unwrap_or(0);
            let r_addend = read_i64_le(rela_bytes, cursor + 16).unwrap_or(0);
            cursor += stride;
            let r_type = (r_info & 0xffff_ffff) as u32;
            let is_relative = matches!(
                (machine, r_type),
                (Elf64Machine::AArch64, R_AARCH64_RELATIVE)
                    | (Elf64Machine::X86_64, R_X86_64_RELATIVE)
            );
            if is_relative {
                let slot = load_bias.wrapping_add(r_offset) as *mut u64;
                let val = load_bias.wrapping_add_signed(r_addend);
                unsafe { core::ptr::write_unaligned(slot, val) };
                count += 1;
            }
        }
    }

    Ok(count)
}

/// Builds the ordered list of search directories for resolving `DT_NEEDED` and `dlopen` sonames.
pub fn build_search_paths(
    runpath: Option<&str>,
    rpath: Option<&str>,
    ld_library_path: Option<&str>,
) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut push_colon_list = |spec: &str| {
        for part in spec.split(':') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !dirs.iter().any(|d: &String| d == trimmed) {
                dirs.push(String::from(trimmed));
            }
        }
    };

    if runpath.is_none()
        && let Some(rp) = rpath
    {
        push_colon_list(rp);
    }
    if let Some(ldp) = ld_library_path {
        push_colon_list(ldp);
    }
    if let Some(rp) = runpath {
        push_colon_list(rp);
    }
    for def in DEFAULT_LIB_DIRS {
        if !dirs.iter().any(|d| d == def) {
            dirs.push(String::from(def));
        }
    }
    dirs
}

/// Resolves `soname` into candidate filesystem paths given search directories.
pub fn candidate_dso_paths(soname: &str, search_dirs: &[String]) -> Vec<String> {
    if soname.contains('/') {
        return alloc::vec![String::from(soname)];
    }
    let mut out = Vec::with_capacity(search_dirs.len());
    for dir in search_dirs {
        let base = dir.trim_end_matches('/');
        let mut path = String::with_capacity(base.len() + 1 + soname.len());
        path.push_str(base);
        path.push('/');
        path.push_str(soname);
        out.push(path);
    }
    out
}
