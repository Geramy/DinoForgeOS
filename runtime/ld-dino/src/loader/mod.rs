//! `DynamicLinker` — DSO dependency graph loader, shared read-only VMO deduplicator,
//! eager W^X RELRO enforcer, `dlopen`/`dlsym`/`dlclose` lifecycle, and `LoadMetrics`.

mod dlops;
mod dso;
mod linker;
mod mapping;
mod shared_vmo;
mod types;

pub use dso::LoadedDso;
pub use linker::DynamicLinker;
pub use shared_vmo::SharedVmoRegistry;
pub use types::{
    DEFAULT_LOAD_BASE, DSO_GUARD_GAP, DemandSegmentInfo, DlInfo, DsoHandle, DsoStore,
    InMemoryDsoStore, LoadError, LoadMetrics, MappedSegment, MemoryProtection, SharedVmoId,
    TlsModuleMeta, VmoMappingKind,
};
