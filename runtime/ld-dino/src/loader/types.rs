use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::bloom::GnuHashError;
use crate::elf64::{Elf64Error, Elf64Machine, PAGE_SIZE};
use crate::reloc::RelocError;
use crate::sig_verify::DsoSigError;

/// Default base virtual address where the linker begins placing relocatable DSOs.
pub const DEFAULT_LOAD_BASE: u64 = 0x0000_7f00_0000_0000;
/// Guard gap left between mapped DSO address spaces (64 KiB).
pub const DSO_GUARD_GAP: u64 = 0x1_0000;

/// Opaque handle identifying a loaded DSO within a [`super::DynamicLinker`] instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DsoHandle(pub u32);

/// Opaque identifier for a content-addressed shared read-only VMO segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedVmoId(pub u64);

/// Hardware memory protection level assigned to a mapped ELF segment or RELRO region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryProtection {
    ReadOnly,
    ReadExecute,
    ReadWrite,
}

/// Backing storage classification for a mapped `PT_LOAD` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmoMappingKind {
    SharedReadOnlyVmo(SharedVmoId),
    PrivateWritable,
}

/// Metadata describing demand-paged virtual backing for a [`MappedSegment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandSegmentInfo {
    pub vaddr_start: u64,
    pub vaddr_end: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub page_count: u64,
    pub is_shared_ro: bool,
    pub is_demand_deferred: bool,
}

/// Thread-Local Storage module descriptor assigned by `ld-dino` to a DSO with `PT_TLS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsModuleMeta {
    pub mod_id: u64,
    pub template_vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
    pub static_tp_offset: i64,
}

/// Symbol metadata returned by [`super::DynamicLinker::dladdr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlInfo {
    pub dli_fname: String,
    pub dli_fbase: u64,
    pub dli_sname: Option<String>,
    pub dli_saddr: u64,
}

/// A single mapped `PT_LOAD` segment inside a [`super::LoadedDso`].
#[derive(Debug, Clone)]
pub struct MappedSegment {
    pub vaddr_start: u64,
    pub vaddr_end: u64,
    pub elf_flags: u32,
    pub protection: MemoryProtection,
    pub mapping_kind: VmoMappingKind,
    pub demand_info: Option<DemandSegmentInfo>,
    pub(crate) private_bytes: Vec<u8>,
}

impl MappedSegment {
    #[inline]
    pub const fn page_count(&self) -> u64 {
        (self.vaddr_end - self.vaddr_start) / PAGE_SIZE
    }

    #[inline]
    pub(crate) const fn contains_link_vaddr(&self, vaddr: u64) -> bool {
        vaddr >= self.vaddr_start && vaddr < self.vaddr_end
    }
}

/// Static-dispatch provider of raw ELF64 DSO bytes by soname (zero `dyn` overhead).
pub trait DsoStore {
    fn fetch(&self, soname: &str) -> Option<&[u8]>;
}

/// Simple in-memory [`DsoStore`] keyed by soname.
#[derive(Debug, Default, Clone)]
pub struct InMemoryDsoStore {
    files: BTreeMap<String, Vec<u8>>,
}

impl InMemoryDsoStore {
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, soname: impl Into<String>, elf_bytes: Vec<u8>) {
        self.files.insert(soname.into(), elf_bytes);
    }
}

impl DsoStore for InMemoryDsoStore {
    #[inline]
    fn fetch(&self, soname: &str) -> Option<&[u8]> {
        self.files.get(soname).map(Vec::as_slice)
    }
}

/// Telemetry counters recorded during loading and symbol resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadMetrics {
    pub dsos_loaded: u64,
    pub dsos_unloaded: u64,
    pub relr_relocations: u64,
    pub rela_relocations: u64,
    pub jmprel_relocations: u64,
    pub symbol_lookups: u64,
    pub bloom_checks: u64,
    pub bloom_rejections: u64,
    pub shared_ro_pages_mapped: u64,
    pub shared_ro_pages_saved: u64,
    pub demand_ro_pages_reserved: u64,
    pub relro_pages_locked: u64,
    pub tls_relocations: u64,
}

impl LoadMetrics {
    #[inline]
    pub const fn total_relocations(&self) -> u64 {
        self.relr_relocations + self.rela_relocations + self.jmprel_relocations
    }
}

/// Errors produced by [`super::DynamicLinker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    NotFound(String),
    Elf(Elf64Error),
    GnuHash(GnuHashError),
    Reloc(RelocError),
    WxViolation(String),
    MachineMismatch {
        expected: Elf64Machine,
        found: Elf64Machine,
    },
    InvalidHandle(DsoHandle),
    WriteToReadOnlyMemory(u64),
    AddressSpaceExhausted,
    Signature(DsoSigError),
}

impl From<Elf64Error> for LoadError {
    #[inline]
    fn from(err: Elf64Error) -> Self {
        Self::Elf(err)
    }
}

impl From<GnuHashError> for LoadError {
    #[inline]
    fn from(err: GnuHashError) -> Self {
        Self::GnuHash(err)
    }
}

impl From<RelocError> for LoadError {
    #[inline]
    fn from(err: RelocError) -> Self {
        Self::Reloc(err)
    }
}

impl From<DsoSigError> for LoadError {
    #[inline]
    fn from(err: DsoSigError) -> Self {
        Self::Signature(err)
    }
}
