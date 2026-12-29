#![no_std]

//! DinoForgeOS high-performance `#![no_std]` + `alloc` ELF64 dynamic linker.
//!
//! Engineered for sub-millisecond dynamic loading of large DSO graphs (e.g.
//! `libxul.so`, `libnss3.so`, `libpython3.13.so`, and native Clang binaries):
//! - Compact `DT_RELR` packed-bitmap relative relocations & self-relocation
//! - O(1) 64-bit Bloom filter + `DT_GNU_HASH` symbol resolution
//! - Zero-copy shared read-only VMO `.text`/`.rodata` segment deduplication
//! - Eager `DF_BIND_NOW` relocation with W^X `PT_GNU_RELRO` protection
//! - ISA-neutral `EM_AARCH64` and `EM_X86_64` support with zero `dyn` dispatch

extern crate alloc;

pub mod auxv;
pub mod bloom;
pub mod elf64;
pub mod loader;
pub mod reloc;
pub mod runtime;
pub mod sig_verify;

pub use auxv::{
    AT_BASE, AT_DINO_BOOT_CAP, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL,
    AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM, AT_UID, AuxvError, AuxvInfo,
    DEFAULT_LIB_DIRS, RawSysvStack, SysvStackView, build_search_paths, candidate_dso_paths,
    parse_sysv_stack_raw, self_relocate_at_base,
};
pub use bloom::{
    GnuHashBuilder, GnuHashError, GnuHashHeader, GnuHashLookup, GnuHashTable, SymbolMatch,
    gnu_hash,
};
pub use elf64::{
    DynamicSection, Elf64Dyn, Elf64Error, Elf64Header, Elf64Image, Elf64Machine, Elf64Phdr,
    Elf64Rela, Elf64Sym, Elf64TlsTemplate,
};
pub use loader::{
    DemandSegmentInfo, DlInfo, DsoHandle, DsoStore, DynamicLinker, InMemoryDsoStore, LoadError,
    LoadMetrics, LoadedDso, MappedSegment, MemoryProtection, SharedVmoId, SharedVmoRegistry,
    TlsModuleMeta, VmoMappingKind,
};
pub use reloc::{
    RelocEngine, RelocError, RelocReport, RelrEncoder, RelroRange, SymbolResolver, TlsRelocBinding,
};
pub use runtime::{
    BootstrapResult, DlInfoC, DlIteratePhdrCallback, DlPhdrInfo, LiveBackend, LiveDso, LiveLinker,
    LiveLoadError, PhdrSnapshotEntry, RTLD_DEFAULT_ADDR, RTLD_GLOBAL, RTLD_LAZY, RTLD_LOCAL,
    RTLD_NEXT_ADDR, RTLD_NODELETE, RTLD_NOW, SyslibBackend, TlsIndex, ld_dino_bootstrap_entry,
};
pub use runtime_abi::elf_sig::{ElfVerifyPolicy, TrustTier};
pub use sig_verify::{
    DsoAttestation, DsoSigError, DsoVerifyConfig, pinned_user_pki_verifier,
    verify_elf64_dso_bytes, verify_elf64_dso_stream,
};
