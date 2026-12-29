use alloc::string::String;
use alloc::vec::Vec;

use super::constants::{
    ELF64_PHDR_SIZE, ELF64_RELA_SIZE, ELF64_SYM_SIZE, Elf64Machine, PF_R, PF_W, PF_X, PT_LOAD,
    SHN_UNDEF, STB_GLOBAL, STB_WEAK, STV_HIDDEN, STV_INTERNAL,
};

/// Parsed 64-bit ELF file header (`Elf64_Ehdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Header {
    pub e_type: u16,
    pub machine: Elf64Machine,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// Parsed 64-bit ELF program header (`Elf64_Phdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl Elf64Phdr {
    #[inline]
    pub const fn is_readable(&self) -> bool {
        (self.p_flags & PF_R) != 0
    }

    #[inline]
    pub const fn is_writable(&self) -> bool {
        (self.p_flags & PF_W) != 0
    }

    #[inline]
    pub const fn is_executable(&self) -> bool {
        (self.p_flags & PF_X) != 0
    }

    /// Returns `true` when this segment is read-only and eligible for zero-copy VMO sharing.
    #[inline]
    pub const fn is_read_only_shareable(&self) -> bool {
        self.p_type == PT_LOAD && self.is_readable() && !self.is_writable()
    }

    /// Returns `true` if this segment violates W^X (both writable and executable).
    #[inline]
    pub const fn violates_wx(&self) -> bool {
        self.is_writable() && self.is_executable()
    }

    #[inline]
    pub const fn vaddr_end(&self) -> Option<u64> {
        self.p_vaddr.checked_add(self.p_memsz)
    }

    #[inline]
    pub const fn file_end(&self) -> Option<u64> {
        self.p_offset.checked_add(self.p_filesz)
    }
}

/// Raw dynamic section entry (`Elf64_Dyn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Dyn {
    pub d_tag: i64,
    pub d_val: u64,
}

/// Parsed ELF64 symbol table entry (`Elf64_Sym`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Elf64Sym {
    #[inline]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ELF64_SYM_SIZE {
            return None;
        }
        Some(Self {
            st_name: read_u32_le(bytes, 0)?,
            st_info: bytes[4],
            st_other: bytes[5],
            st_shndx: read_u16_le(bytes, 6)?,
            st_value: read_u64_le(bytes, 8)?,
            st_size: read_u64_le(bytes, 16)?,
        })
    }

    #[inline]
    pub const fn bind(&self) -> u8 {
        self.st_info >> 4
    }

    #[inline]
    pub const fn sym_type(&self) -> u8 {
        self.st_info & 0x0f
    }

    #[inline]
    pub const fn visibility(&self) -> u8 {
        self.st_other & 0x03
    }

    #[inline]
    pub const fn is_defined(&self) -> bool {
        self.st_shndx != SHN_UNDEF
    }

    #[inline]
    pub const fn is_weak(&self) -> bool {
        self.bind() == STB_WEAK
    }

    #[inline]
    pub const fn is_exported(&self) -> bool {
        self.is_defined()
            && (self.bind() == STB_GLOBAL || self.bind() == STB_WEAK)
            && self.visibility() != STV_HIDDEN
            && self.visibility() != STV_INTERNAL
    }
}

/// Parsed ELF64 relocation entry with explicit addend (`Elf64_Rela`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Elf64Rela {
    #[inline]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ELF64_RELA_SIZE {
            return None;
        }
        Some(Self {
            r_offset: read_u64_le(bytes, 0)?,
            r_info: read_u64_le(bytes, 8)?,
            r_addend: read_i64_le(bytes, 16)?,
        })
    }

    #[inline]
    pub const fn sym_index(&self) -> u32 {
        (self.r_info >> 32) as u32
    }

    #[inline]
    pub const fn reloc_type(&self) -> u32 {
        (self.r_info & 0xffff_ffff) as u32
    }
}

/// Parsed `PT_TLS` thread-local storage template from an ELF64 image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64TlsTemplate {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// Parsed metadata from an ELF64 `PT_DYNAMIC` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicSection {
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub symtab: Option<u64>,
    pub syment: u64,
    pub strtab: Option<u64>,
    pub strsz: u64,
    pub gnu_hash: Option<u64>,
    pub rela: Option<u64>,
    pub relasz: u64,
    pub relaent: u64,
    pub jmprel: Option<u64>,
    pub pltrelsz: u64,
    pub pltrel: Option<i64>,
    pub relr: Option<u64>,
    pub relrsz: u64,
    pub relrent: u64,
    pub init: Option<u64>,
    pub fini: Option<u64>,
    pub preinit_array: Option<u64>,
    pub preinit_arraysz: u64,
    pub init_array: Option<u64>,
    pub init_arraysz: u64,
    pub fini_array: Option<u64>,
    pub fini_arraysz: u64,
    pub flags: u64,
    pub flags_1: u64,
    pub bind_now: bool,
    pub symbolic: bool,
}

/// Zero-allocation iterator over an ELF64 program header table.
pub struct ProgramHeaderIter<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) offset: usize,
    pub(crate) entry_size: usize,
    pub(crate) remaining: usize,
}

impl<'a> Iterator for ProgramHeaderIter<'a> {
    type Item = Elf64Phdr;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let off = self.offset;
        let slice = self.bytes.get(off..off + ELF64_PHDR_SIZE)?;
        let phdr = Elf64Phdr {
            p_type: read_u32_le(slice, 0)?,
            p_flags: read_u32_le(slice, 4)?,
            p_offset: read_u64_le(slice, 8)?,
            p_vaddr: read_u64_le(slice, 16)?,
            p_paddr: read_u64_le(slice, 24)?,
            p_filesz: read_u64_le(slice, 32)?,
            p_memsz: read_u64_le(slice, 40)?,
            p_align: read_u64_le(slice, 48)?,
        };
        self.offset += self.entry_size;
        self.remaining -= 1;
        Some(phdr)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for ProgramHeaderIter<'_> {}

/// Reads a NUL-terminated UTF-8 string from a raw `.dynstr` slice at `offset`.
#[inline]
pub fn cstr_from_table(table: &[u8], offset: usize) -> Option<&str> {
    let tail = table.get(offset..)?;
    let nul_pos = tail.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&tail[..nul_pos]).ok()
}

/// Aligns `addr` down to a power-of-two `align` boundary.
#[inline]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

/// Aligns `addr` up to a power-of-two `align` boundary.
#[inline]
pub const fn align_up(addr: u64, align: u64) -> Option<u64> {
    let mask = align - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let s = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let s = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let s = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
pub(crate) fn read_i64_le(bytes: &[u8], offset: usize) -> Option<i64> {
    let s = bytes.get(offset..offset + 8)?;
    Some(i64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
