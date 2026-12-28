//! Zero-copy ELF64 header, program header, symbol table, and `PT_DYNAMIC` parser.
//!
//! All multi-byte reads use explicit little-endian decoding directly from the
//! input byte slice with strict bounds validation and zero `#[cfg(target_arch)]`
//! conditionals.

use alloc::string::String;
use alloc::vec::Vec;

/// ELF identification magic bytes (`\x7fELF`).
pub const ELFMAG: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// 64-bit ELF class.
pub const ELFCLASS64: u8 = 2;
/// Little-endian 2's complement data encoding.
pub const ELFDATA2LSB: u8 = 1;
/// Current ELF specification version.
pub const EV_CURRENT: u8 = 1;

/// Executable file type.
pub const ET_EXEC: u16 = 2;
/// Shared object (DSO / PIE) file type.
pub const ET_DYN: u16 = 3;

/// AMD x86-64 architecture (`e_machine`).
pub const EM_X86_64: u16 = 62;
/// ARM AArch64 architecture (`e_machine`).
pub const EM_AARCH64: u16 = 183;

/// ELF64 header size in bytes.
pub const ELF64_EHDR_SIZE: usize = 64;
/// ELF64 program header size in bytes.
pub const ELF64_PHDR_SIZE: usize = 56;
/// ELF64 dynamic entry size in bytes.
pub const ELF64_DYN_SIZE: usize = 16;
/// ELF64 symbol table entry size in bytes.
pub const ELF64_SYM_SIZE: usize = 24;
/// ELF64 RELA entry size in bytes.
pub const ELF64_RELA_SIZE: usize = 24;
/// ELF64 RELR entry size in bytes.
pub const ELF64_RELR_SIZE: usize = 8;

/// Default hardware page size for segment & RELRO alignment (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

// Program header types (`p_type`).
pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

// Program header permission flags (`p_flags`).
pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

// Dynamic section tags (`d_tag`).
pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_INIT: i64 = 12;
pub const DT_FINI: i64 = 13;
pub const DT_SONAME: i64 = 14;
pub const DT_RPATH: i64 = 15;
pub const DT_SYMBOLIC: i64 = 16;
pub const DT_PLTREL: i64 = 20;
pub const DT_JMPREL: i64 = 23;
pub const DT_BIND_NOW: i64 = 24;
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_INIT_ARRAYSZ: i64 = 27;
pub const DT_FINI_ARRAYSZ: i64 = 28;
pub const DT_RUNPATH: i64 = 29;
pub const DT_FLAGS: i64 = 30;
pub const DT_RELRSZ: i64 = 35;
pub const DT_RELR: i64 = 36;
pub const DT_RELRENT: i64 = 37;
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;

// `DT_FLAGS` and `DT_FLAGS_1` bits.
pub const DF_SYMBOLIC: u64 = 0x0000_0002;
pub const DF_BIND_NOW: u64 = 0x0000_0008;
pub const DF_1_NOW: u64 = 0x0000_0001;

// Symbol binding (`ELF64_ST_BIND`).
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

// Symbol types (`ELF64_ST_TYPE`).
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;
pub const STT_COMMON: u8 = 5;
pub const STT_TLS: u8 = 6;

// Symbol visibility (`ELF64_ST_VISIBILITY`).
pub const STV_DEFAULT: u8 = 0;
pub const STV_INTERNAL: u8 = 1;
pub const STV_HIDDEN: u8 = 2;
pub const STV_PROTECTED: u8 = 3;

/// Undefined section header index.
pub const SHN_UNDEF: u16 = 0;

/// Supported ELF64 target ISAs (dispatched dynamically on `e_machine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Elf64Machine {
    /// AMD x86-64 (`EM_X86_64 = 62`).
    X86_64,
    /// ARM AArch64 (`EM_AARCH64 = 183`).
    AArch64,
}

impl Elf64Machine {
    /// Converts a raw ELF `e_machine` value into a supported machine enum.
    #[inline]
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            EM_X86_64 => Some(Self::X86_64),
            EM_AARCH64 => Some(Self::AArch64),
            _ => None,
        }
    }

    /// Returns the raw ELF `e_machine` constant.
    #[inline]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::AArch64 => EM_AARCH64,
        }
    }
}

/// Errors produced while validating or parsing an ELF64 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Elf64Error {
    /// Input buffer is shorter than the required ELF structure.
    Truncated,
    /// ELF magic bytes (`\x7fELF`) do not match.
    InvalidMagic,
    /// Binary is not 64-bit little-endian ELF v1.
    UnsupportedFormat,
    /// Binary is neither `ET_DYN` nor `ET_EXEC`.
    UnsupportedType(u16),
    /// Binary targets an unsupported `e_machine`.
    UnsupportedMachine(u16),
    /// Program header table size or offset is out of bounds.
    InvalidProgramHeaderTable,
    /// A `PT_LOAD` segment has invalid file or memory bounds.
    InvalidLoadSegment,
    /// Image has zero `PT_LOAD` segments.
    NoLoadSegments,
    /// `PT_DYNAMIC` segment is missing or out of bounds.
    MissingDynamicSegment,
    /// `DT_STRTAB` / `DT_STRSZ` or a string offset is invalid or non-UTF8.
    InvalidStringTable,
    /// `DT_SYMTAB` or requested symbol index is out of bounds.
    InvalidSymbolTable,
    /// Virtual address cannot be mapped to a file offset.
    UnmappedVaddr(u64),
    /// Arithmetic overflow while computing segment or table bounds.
    Overflow,
}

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

    /// Returns `true` when this segment is read-only and eligible for zero-copy
    /// cross-process VMO sharing (e.g., `.text` / `.rodata`).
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
    /// Parses a single `Elf64_Sym` from a 24-byte slice.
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

    /// Returns `true` if this symbol is defined and externally linkable.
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
    /// Parses a single `Elf64_Rela` from a 24-byte slice.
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

    /// Symbol table index encoded in the upper 32 bits of `r_info`.
    #[inline]
    pub const fn sym_index(&self) -> u32 {
        (self.r_info >> 32) as u32
    }

    /// Architecture-specific relocation type encoded in the lower 32 bits of `r_info`.
    #[inline]
    pub const fn reloc_type(&self) -> u32 {
        (self.r_info & 0xffff_ffff) as u32
    }
}

/// Parsed metadata from an ELF64 `PT_DYNAMIC` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicSection {
    /// `DT_NEEDED` shared object names in declared order.
    pub needed: Vec<String>,
    /// Optional `DT_SONAME` identifier.
    pub soname: Option<String>,
    /// Virtual address of `.dynsym` (`DT_SYMTAB`).
    pub symtab: Option<u64>,
    /// Size of each `.dynsym` entry (`DT_SYMENT`, defaults to 24).
    pub syment: u64,
    /// Virtual address of `.dynstr` (`DT_STRTAB`).
    pub strtab: Option<u64>,
    /// Byte length of `.dynstr` (`DT_STRSZ`).
    pub strsz: u64,
    /// Virtual address of `.gnu.hash` (`DT_GNU_HASH`).
    pub gnu_hash: Option<u64>,
    /// Virtual address of `.rela.dyn` (`DT_RELA`).
    pub rela: Option<u64>,
    /// Byte length of `.rela.dyn` (`DT_RELASZ`).
    pub relasz: u64,
    /// Entry size of `.rela.dyn` (`DT_RELAENT`, defaults to 24).
    pub relaent: u64,
    /// Virtual address of `.rela.plt` (`DT_JMPREL`).
    pub jmprel: Option<u64>,
    /// Byte length of `.rela.plt` (`DT_PLTRELSZ`).
    pub pltrelsz: u64,
    /// Relocation format of `DT_JMPREL` (`DT_PLTREL`, expected `DT_RELA`).
    pub pltrel: Option<i64>,
    /// Virtual address of `.relr.dyn` (`DT_RELR`).
    pub relr: Option<u64>,
    /// Byte length of `.relr.dyn` (`DT_RELRSZ`).
    pub relrsz: u64,
    /// Entry size of `.relr.dyn` (`DT_RELRENT`, defaults to 8).
    pub relrent: u64,
    /// Virtual address of legacy `DT_INIT` function.
    pub init: Option<u64>,
    /// Virtual address of legacy `DT_FINI` function.
    pub fini: Option<u64>,
    /// Virtual address of `DT_INIT_ARRAY`.
    pub init_array: Option<u64>,
    /// Byte length of `DT_INIT_ARRAY` (`DT_INIT_ARRAYSZ`).
    pub init_arraysz: u64,
    /// Virtual address of `DT_FINI_ARRAY`.
    pub fini_array: Option<u64>,
    /// Byte length of `DT_FINI_ARRAY` (`DT_FINI_ARRAYSZ`).
    pub fini_arraysz: u64,
    /// Raw `DT_FLAGS` bitmask.
    pub flags: u64,
    /// Raw `DT_FLAGS_1` bitmask.
    pub flags_1: u64,
    /// True if `DT_BIND_NOW`, `DF_BIND_NOW`, or `DF_1_NOW` is present.
    pub bind_now: bool,
    /// True if `DT_SYMBOLIC` or `DF_SYMBOLIC` is present.
    pub symbolic: bool,
}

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

        // Validate every `PT_LOAD` segment upfront.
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

    /// Returns the raw underlying ELF64 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the parsed ELF64 header.
    #[inline]
    pub const fn header(&self) -> &Elf64Header {
        &self.header
    }

    /// Returns a zero-allocation iterator over all program headers.
    #[inline]
    pub fn program_headers(&self) -> ProgramHeaderIter<'a> {
        ProgramHeaderIter {
            bytes: self.bytes,
            offset: self.header.e_phoff as usize,
            entry_size: self.header.e_phentsize as usize,
            remaining: self.header.e_phnum as usize,
        }
    }

    /// Returns a zero-allocation iterator over `PT_LOAD` program headers.
    #[inline]
    pub fn load_segments(&self) -> impl Iterator<Item = Elf64Phdr> + 'a {
        self.program_headers().filter(|ph| ph.p_type == PT_LOAD)
    }

    /// Returns the `PT_DYNAMIC` program header, if present.
    #[inline]
    pub fn dynamic_phdr(&self) -> Option<Elf64Phdr> {
        self.program_headers().find(|ph| ph.p_type == PT_DYNAMIC)
    }

    /// Returns the `PT_GNU_RELRO` program header, if present.
    #[inline]
    pub fn relro_phdr(&self) -> Option<Elf64Phdr> {
        self.program_headers().find(|ph| ph.p_type == PT_GNU_RELRO)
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

    /// Translates an image virtual address into a file offset via `PT_LOAD` segments.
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

    /// Returns the contiguous file slice starting at `vaddr` up to the end of its `PT_LOAD` segment.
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

    /// Returns an exact-length file slice mapped at `[vaddr, vaddr + len)`.
    #[inline]
    pub fn slice_at_vaddr(&self, vaddr: u64, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let tail = self.tail_slice_at_vaddr(vaddr)?;
        tail.get(..len)
    }

    /// Reads a NUL-terminated UTF-8 string from `.dynstr` at byte offset `str_offset`.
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

    /// Reads a dynamic symbol table entry at `sym_index` with strict bounds validation.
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

        let mut needed = Vec::with_capacity(needed_offsets.len());
        if !needed_offsets.is_empty() || soname_offset.is_some() {
            let st_vaddr = strtab.ok_or(Elf64Error::InvalidStringTable)?;
            for off in needed_offsets {
                let off_u32 = u32::try_from(off).map_err(|_| Elf64Error::InvalidStringTable)?;
                let name = self.dynstr_at(st_vaddr, strsz, off_u32)?;
                needed.push(String::from(name));
            }
        }

        let soname = match soname_offset {
            Some(off) => {
                let st_vaddr = strtab.ok_or(Elf64Error::InvalidStringTable)?;
                let off_u32 = u32::try_from(off).map_err(|_| Elf64Error::InvalidStringTable)?;
                Some(String::from(self.dynstr_at(st_vaddr, strsz, off_u32)?))
            }
            None => None,
        };

        let bind_now =
            explicit_bind_now || (flags & DF_BIND_NOW) != 0 || (flags_1 & DF_1_NOW) != 0;
        let symbolic = explicit_symbolic || (flags & DF_SYMBOLIC) != 0;

        Ok(DynamicSection {
            needed,
            soname,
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

/// Zero-allocation iterator over an ELF64 program header table.
pub struct ProgramHeaderIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    entry_size: usize,
    remaining: usize,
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
