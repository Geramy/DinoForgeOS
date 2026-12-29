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
pub const DT_PREINIT_ARRAY: i64 = 32;
pub const DT_PREINIT_ARRAYSZ: i64 = 33;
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
    X86_64,
    AArch64,
}

impl Elf64Machine {
    #[inline]
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            EM_X86_64 => Some(Self::X86_64),
            EM_AARCH64 => Some(Self::AArch64),
            _ => None,
        }
    }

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
    Truncated,
    InvalidMagic,
    UnsupportedFormat,
    UnsupportedType(u16),
    UnsupportedMachine(u16),
    InvalidProgramHeaderTable,
    InvalidLoadSegment,
    NoLoadSegments,
    MissingDynamicSegment,
    InvalidStringTable,
    InvalidSymbolTable,
    UnmappedVaddr(u64),
    Overflow,
}
