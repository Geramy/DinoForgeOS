#![no_std]

//! DinoForgeOS high-performance `#![no_std]` + `alloc` ELF64 dynamic linker.
//!
//! Engineered for sub-millisecond dynamic loading of large DSO graphs (e.g.
//! `libxul.so`, `libnss3.so`, `libpython3.13.so`, and native Clang binaries):
//! - Compact `DT_RELR` packed-bitmap relative relocations
//! - O(1) 64-bit Bloom filter + `DT_GNU_HASH` symbol resolution
//! - Zero-copy shared read-only VMO `.text`/`.rodata` segment deduplication
//! - Eager `DF_BIND_NOW` relocation with W^X `PT_GNU_RELRO` protection
//! - ISA-neutral `EM_AARCH64` and `EM_X86_64` support with zero `dyn` dispatch

extern crate alloc;

pub mod bloom;
pub mod elf64;
pub mod loader;
pub mod reloc;

pub use bloom::{
    GnuHashBuilder, GnuHashError, GnuHashHeader, GnuHashLookup, GnuHashTable, SymbolMatch,
    gnu_hash,
};
pub use elf64::{
    DynamicSection, Elf64Dyn, Elf64Error, Elf64Header, Elf64Image, Elf64Machine, Elf64Phdr,
    Elf64Rela, Elf64Sym,
};
pub use loader::{
    DsoHandle, DsoStore, InMemoryDsoStore, LoadError, LoadMetrics, LoadedDso, MappedSegment,
    MemoryProtection, SharedVmoId, SharedVmoRegistry, VmoMappingKind, DynamicLinker,
};
pub use reloc::{
    RelocEngine, RelocError, RelocReport, RelrEncoder, RelroRange, SymbolResolver,
};
