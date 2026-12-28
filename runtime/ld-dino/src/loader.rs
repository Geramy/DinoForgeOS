//! `DynamicLinker` — DSO dependency graph loader, shared read-only VMO deduplicator,
//! eager W^X RELRO enforcer, `dlopen`/`dlsym`/`dlclose` lifecycle, and `LoadMetrics`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::bloom::{GnuHashError, GnuHashLookup, GnuHashTable, gnu_hash};
use crate::elf64::{
    DynamicSection, Elf64Error, Elf64Image, Elf64Machine, Elf64Phdr, PAGE_SIZE, align_down,
    align_up, read_u64_le,
};
use crate::reloc::{RelocEngine, RelocError, RelocTarget, RelroRange, SymbolResolver};

/// Default base virtual address where the linker begins placing relocatable DSOs.
pub const DEFAULT_LOAD_BASE: u64 = 0x0000_7f00_0000_0000;
/// Guard gap left between mapped DSO address spaces (64 KiB).
pub const DSO_GUARD_GAP: u64 = 0x1_0000;

/// Opaque handle identifying a loaded DSO within a [`DynamicLinker`] instance.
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
    /// Zero-copy shared read-only VMO mapped across processes/namespaces.
    SharedReadOnlyVmo(SharedVmoId),
    /// Private copy-on-write writable mapping owned exclusively by this DSO instance.
    PrivateWritable,
}

/// A single mapped `PT_LOAD` segment inside a [`LoadedDso`].
#[derive(Debug, Clone)]
pub struct MappedSegment {
    /// Link-time page-aligned start vaddr.
    pub vaddr_start: u64,
    /// Link-time page-aligned end vaddr.
    pub vaddr_end: u64,
    /// Original ELF `p_flags`.
    pub elf_flags: u32,
    /// Active hardware protection (`W^X` enforced).
    pub protection: MemoryProtection,
    /// Shared VMO reference or private writable allocation.
    pub mapping_kind: VmoMappingKind,
    /// Private backing bytes (present for `PrivateWritable`; empty for `SharedReadOnlyVmo`).
    private_bytes: Vec<u8>,
}

impl MappedSegment {
    /// Returns the number of 4 KiB pages spanned by this segment.
    #[inline]
    pub const fn page_count(&self) -> u64 {
        (self.vaddr_end - self.vaddr_start) / PAGE_SIZE
    }

    #[inline]
    const fn contains_link_vaddr(&self, vaddr: u64) -> bool {
        vaddr >= self.vaddr_start && vaddr < self.vaddr_end
    }
}

/// Static-dispatch provider of raw ELF64 DSO bytes by soname (zero `dyn` overhead).
pub trait DsoStore {
    /// Returns the ELF64 binary slice for `soname`, if available.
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

    /// Registers an ELF64 DSO binary under `soname`.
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

/// Content-addressed registry of zero-copy shared read-only VMO segments (`.text`/`.rodata`).
///
/// Can be owned by a single [`DynamicLinker`] or shared across multiple processes'
/// [`DynamicLinker`] instances to deduplicate read-only code/data pages system-wide.
#[derive(Debug, Default, Clone)]
pub struct SharedVmoRegistry {
    next_id: u64,
    by_key: BTreeMap<([u8; 32], u64, u32), SharedVmoId>,
    entries: BTreeMap<SharedVmoId, SharedVmoEntry>,
}

#[derive(Debug, Clone)]
struct SharedVmoEntry {
    key: ([u8; 32], u64, u32),
    page_count: u64,
    refcount: usize,
    bytes: Vec<u8>,
}

impl SharedVmoRegistry {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            by_key: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    /// Acquires or creates a shared read-only VMO for the given page-aligned segment image.
    ///
    /// Returns `(vmo_id, was_reused, page_count)`.
    pub fn acquire_or_insert(
        &mut self,
        segment_bytes: Vec<u8>,
        elf_flags: u32,
    ) -> (SharedVmoId, bool, u64) {
        let digest = sha256(&segment_bytes);
        let page_count = (segment_bytes.len() as u64) / PAGE_SIZE;
        let key = (digest, segment_bytes.len() as u64, elf_flags);

        if let Some(&existing_id) = self.by_key.get(&key)
            && let Some(entry) = self.entries.get_mut(&existing_id)
            && entry.bytes == segment_bytes
        {
            // Verify exact byte equality to guarantee zero hash-collision aliasing.
            entry.refcount += 1;
            return (existing_id, true, entry.page_count);
        }

        let id = SharedVmoId(self.next_id);
        self.next_id += 1;
        self.by_key.insert(key, id);
        self.entries.insert(
            id,
            SharedVmoEntry {
                key,
                page_count,
                refcount: 1,
                bytes: segment_bytes,
            },
        );
        (id, false, page_count)
    }

    /// Decrements a shared VMO's refcount and frees it when no mappings remain.
    pub fn release(&mut self, id: SharedVmoId) {
        let should_remove = if let Some(entry) = self.entries.get_mut(&id) {
            entry.refcount = entry.refcount.saturating_sub(1);
            entry.refcount == 0
        } else {
            false
        };
        if should_remove
            && let Some(removed) = self.entries.remove(&id)
        {
            self.by_key.remove(&removed.key);
        }
    }

    /// Returns the read-only byte backing for a live shared VMO.
    #[inline]
    pub fn bytes(&self, id: SharedVmoId) -> Option<&[u8]> {
        self.entries.get(&id).map(|e| e.bytes.as_slice())
    }

    /// Returns the current reference count for `id`.
    #[inline]
    pub fn refcount(&self, id: SharedVmoId) -> usize {
        self.entries.get(&id).map_or(0, |e| e.refcount)
    }

    /// Total number of distinct shared read-only VMOs currently resident.
    #[inline]
    pub fn active_vmo_count(&self) -> usize {
        self.entries.len()
    }
}

/// Telemetry counters recorded by [`DynamicLinker`] during loading and symbol resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadMetrics {
    /// Total DSOs loaded (unique mappings created).
    pub dsos_loaded: u64,
    /// Total DSOs unloaded via `dlclose`.
    pub dsos_unloaded: u64,
    /// Total `DT_RELR` relative relocations applied.
    pub relr_relocations: u64,
    /// Total `DT_RELA` relocations applied.
    pub rela_relocations: u64,
    /// Total `DT_JMPREL` relocations eagerly applied (`DF_BIND_NOW`).
    pub jmprel_relocations: u64,
    /// Total `dlsym` + relocation symbol lookup requests.
    pub symbol_lookups: u64,
    /// Total 64-bit Bloom filter probes performed.
    pub bloom_checks: u64,
    /// Total symbol probes rejected in O(1) by the 64-bit Bloom filter.
    pub bloom_rejections: u64,
    /// Total read-only 4 KiB pages mapped via shared VMOs.
    pub shared_ro_pages_mapped: u64,
    /// Total read-only 4 KiB pages deduplicated (zero-copy VMO hits saved).
    pub shared_ro_pages_saved: u64,
    /// Total 4 KiB RELRO pages locked read-only after eager relocation.
    pub relro_pages_locked: u64,
}

impl LoadMetrics {
    /// Total relocations applied across all relocation tables.
    #[inline]
    pub const fn total_relocations(&self) -> u64 {
        self.relr_relocations + self.rela_relocations + self.jmprel_relocations
    }
}

/// Errors produced by [`DynamicLinker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Requested DSO soname was not found in the [`DsoStore`].
    NotFound(String),
    /// ELF64 parsing failed.
    Elf(Elf64Error),
    /// `DT_GNU_HASH` table parsing failed.
    GnuHash(GnuHashError),
    /// Relocation failed.
    Reloc(RelocError),
    /// A `PT_LOAD` segment requested both `PF_W` and `PF_X` (W^X violation).
    WxViolation(String),
    /// A dependency targeted a different ISA than the active process DSO graph.
    MachineMismatch {
        expected: Elf64Machine,
        found: Elf64Machine,
    },
    /// Invalid or already-unloaded [`DsoHandle`].
    InvalidHandle(DsoHandle),
    /// Attempted write to a read-only segment or locked `PT_GNU_RELRO` page.
    WriteToReadOnlyMemory(u64),
    /// Virtual address overflow while allocating load addresses.
    AddressSpaceExhausted,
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

/// Complete runtime descriptor for a loaded DSO.
#[derive(Debug, Clone)]
pub struct LoadedDso {
    pub handle: DsoHandle,
    pub soname: String,
    pub machine: Elf64Machine,
    /// Runtime virtual base address of the lowest mapped page.
    pub load_base: u64,
    /// Runtime load bias (`load_base - min_vaddr`).
    pub load_bias: u64,
    /// Lowest link-time page-aligned vaddr.
    pub min_vaddr: u64,
    /// Total page-aligned virtual span.
    pub mapped_size: u64,
    /// Relocated entry point address, if non-zero in ELF header.
    pub entry_point: Option<u64>,
    /// Explicit `dlopen` external reference count.
    pub external_refcount: usize,
    /// Number of other loaded DSOs listing this DSO in `DT_NEEDED`.
    pub dependent_refcount: usize,
    /// Direct `DT_NEEDED` dependency handles in declared order.
    pub dependencies: Vec<DsoHandle>,
    /// Parsed `DT_GNU_HASH` lookup table (if present).
    pub gnu_hash: Option<GnuHashTable>,
    /// Mapped `PT_LOAD` segments.
    pub segments: Vec<MappedSegment>,
    /// Computed `PT_GNU_RELRO` range (if present).
    pub relro_range: Option<RelroRange>,
    /// True once eager relocations finished and `PT_GNU_RELRO` was locked read-only.
    pub relro_locked: bool,
    /// Relocated constructor addresses (`DT_INIT` + `DT_INIT_ARRAY`) ready to execute.
    pub init_addrs: Vec<u64>,
    /// Relocated destructor addresses (`DT_FINI_ARRAY` reversed + `DT_FINI`).
    pub fini_addrs: Vec<u64>,
    /// Whether `DT_SYMBOLIC` / `DF_SYMBOLIC` was set on this DSO.
    symbolic: bool,
}

impl LoadedDso {
    /// Total reference count (external `dlopen` handles + dependent DSO edges).
    #[inline]
    pub const fn total_refcount(&self) -> usize {
        self.external_refcount + self.dependent_refcount
    }

    /// Returns all [`SharedVmoId`]s attached to this DSO's read-only segments.
    pub fn shared_vmo_ids(&self) -> Vec<SharedVmoId> {
        self.segments
            .iter()
            .filter_map(|seg| match seg.mapping_kind {
                VmoMappingKind::SharedReadOnlyVmo(id) => Some(id),
                VmoMappingKind::PrivateWritable => None,
            })
            .collect()
    }

    /// Reads a little-endian `u64` at a link-time virtual address within this DSO.
    pub fn read_u64_link_vaddr(
        &self,
        link_vaddr: u64,
        vmo_registry: &SharedVmoRegistry,
    ) -> Option<u64> {
        let seg = self
            .segments
            .iter()
            .find(|s| s.contains_link_vaddr(link_vaddr))?;
        let off = usize::try_from(link_vaddr - seg.vaddr_start).ok()?;
        let bytes = match seg.mapping_kind {
            VmoMappingKind::PrivateWritable => seg.private_bytes.as_slice(),
            VmoMappingKind::SharedReadOnlyVmo(id) => vmo_registry.bytes(id)?,
        };
        read_u64_le(bytes, off)
    }

    /// Writes a little-endian `u64` at a link-time virtual address while enforcing
    /// W^X and post-relocation `PT_GNU_RELRO` read-only locks.
    pub fn write_u64_link_vaddr_checked(&mut self, link_vaddr: u64, value: u64) -> Result<(), LoadError> {
        let runtime_vaddr = self
            .load_bias
            .checked_add(link_vaddr)
            .ok_or(LoadError::AddressSpaceExhausted)?;
        if self.relro_locked
            && let Some(relro) = self.relro_range
            && relro.contains_runtime_vaddr(runtime_vaddr)
        {
            return Err(LoadError::WriteToReadOnlyMemory(runtime_vaddr));
        }
        let seg = self
            .segments
            .iter_mut()
            .find(|s| s.contains_link_vaddr(link_vaddr))
            .ok_or(LoadError::Reloc(RelocError::OutOfBoundsTarget(link_vaddr)))?;

        match seg.mapping_kind {
            VmoMappingKind::SharedReadOnlyVmo(_) => {
                Err(LoadError::WriteToReadOnlyMemory(runtime_vaddr))
            }
            VmoMappingKind::PrivateWritable => {
                if seg.protection != MemoryProtection::ReadWrite {
                    return Err(LoadError::WriteToReadOnlyMemory(runtime_vaddr));
                }
                let off = usize::try_from(link_vaddr - seg.vaddr_start)
                    .map_err(|_| LoadError::Reloc(RelocError::OutOfBoundsTarget(link_vaddr)))?;
                let end = off
                    .checked_add(8)
                    .ok_or(LoadError::Reloc(RelocError::OutOfBoundsTarget(link_vaddr)))?;
                let dst = seg
                    .private_bytes
                    .get_mut(off..end)
                    .ok_or(LoadError::Reloc(RelocError::OutOfBoundsTarget(link_vaddr)))?;
                dst.copy_from_slice(&value.to_le_bytes());
                Ok(())
            }
        }
    }
}

/// Relocation patch target directly mutating a DSO's private writable segments
/// prior to locking `PT_GNU_RELRO`.
struct SegmentRelocTarget<'a> {
    segments: &'a mut [MappedSegment],
    vmo_registry: &'a SharedVmoRegistry,
}

impl RelocTarget for SegmentRelocTarget<'_> {
    #[inline]
    fn read_u64_vaddr(&self, vaddr: u64) -> Result<u64, RelocError> {
        let seg = self
            .segments
            .iter()
            .find(|s| s.contains_link_vaddr(vaddr))
            .ok_or(RelocError::OutOfBoundsTarget(vaddr))?;
        let off =
            usize::try_from(vaddr - seg.vaddr_start).map_err(|_| RelocError::OutOfBoundsTarget(vaddr))?;
        let bytes = match seg.mapping_kind {
            VmoMappingKind::PrivateWritable => seg.private_bytes.as_slice(),
            VmoMappingKind::SharedReadOnlyVmo(id) => self
                .vmo_registry
                .bytes(id)
                .ok_or(RelocError::OutOfBoundsTarget(vaddr))?,
        };
        read_u64_le(bytes, off).ok_or(RelocError::OutOfBoundsTarget(vaddr))
    }

    #[inline]
    fn write_u64_vaddr(&mut self, vaddr: u64, value: u64) -> Result<(), RelocError> {
        let seg = self
            .segments
            .iter_mut()
            .find(|s| s.contains_link_vaddr(vaddr))
            .ok_or(RelocError::OutOfBoundsTarget(vaddr))?;
        match seg.mapping_kind {
            VmoMappingKind::SharedReadOnlyVmo(_) => Err(RelocError::WriteToReadOnlyTarget(vaddr)),
            VmoMappingKind::PrivateWritable => {
                let off = usize::try_from(vaddr - seg.vaddr_start)
                    .map_err(|_| RelocError::OutOfBoundsTarget(vaddr))?;
                let end = off
                    .checked_add(8)
                    .ok_or(RelocError::OutOfBoundsTarget(vaddr))?;
                let dst = seg
                    .private_bytes
                    .get_mut(off..end)
                    .ok_or(RelocError::OutOfBoundsTarget(vaddr))?;
                dst.copy_from_slice(&value.to_le_bytes());
                Ok(())
            }
        }
    }
}

/// Static-dispatch symbol resolver over the linker's active DSO search scope.
struct ScopeSymbolResolver<'a> {
    dsos: &'a BTreeMap<DsoHandle, LoadedDso>,
    search_order: &'a [DsoHandle],
    metrics: &'a mut LoadMetrics,
}

impl SymbolResolver for ScopeSymbolResolver<'_> {
    #[inline]
    fn resolve(&mut self, name: &str) -> Option<u64> {
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(name.as_bytes());
        for &handle in self.search_order {
            if let Some(dso) = self.dsos.get(&handle)
                && let Some(table) = &dso.gnu_hash
            {
                self.metrics.bloom_checks += 1;
                match table.lookup_with_hash(name, hash) {
                    GnuHashLookup::Found(m) => {
                        return Some(dso.load_bias.wrapping_add(m.sym.st_value));
                    }
                    GnuHashLookup::BloomRejected => {
                        self.metrics.bloom_rejections += 1;
                    }
                    GnuHashLookup::ChainMiss => {}
                }
            }
        }
        None
    }
}

/// Intermediate record for a newly mapped DSO awaiting Phase-2 relocation.
struct PendingDso {
    handle: DsoHandle,
    elf_bytes: Vec<u8>,
    dyn_sec: DynamicSection,
}

/// DinoForgeOS Dynamic ELF64 Linker.
///
/// Manages loaded DSO graphs, `DT_NEEDED` topological loading and initialization,
/// O(1) Bloom-filtered symbol resolution, zero-copy shared read-only VMO segment
/// deduplication, eager W^X RELRO locking, and `dlopen`/`dlsym`/`dlclose` refcounting.
#[derive(Debug)]
pub struct DynamicLinker {
    next_handle: u32,
    next_load_addr: u64,
    machine: Option<Elf64Machine>,
    by_name: BTreeMap<String, DsoHandle>,
    dsos: BTreeMap<DsoHandle, LoadedDso>,
    /// Global symbol search order (load order).
    global_scope: Vec<DsoHandle>,
    /// Topological initialization order (dependencies before dependents).
    init_order: Vec<DsoHandle>,
    /// Internal shared read-only VMO registry (used by [`Self::dlopen`]).
    vmo_registry: SharedVmoRegistry,
    /// Linker performance and deduplication metrics.
    metrics: LoadMetrics,
}

impl Default for DynamicLinker {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicLinker {
    /// Creates a new [`DynamicLinker`] starting at [`DEFAULT_LOAD_BASE`].
    pub fn new() -> Self {
        Self::with_base_address(DEFAULT_LOAD_BASE)
    }

    /// Creates a new [`DynamicLinker`] allocating DSOs starting from `base_address`.
    pub fn with_base_address(base_address: u64) -> Self {
        Self {
            next_handle: 1,
            next_load_addr: align_down(base_address, PAGE_SIZE),
            machine: None,
            by_name: BTreeMap::new(),
            dsos: BTreeMap::new(),
            global_scope: Vec::new(),
            init_order: Vec::new(),
            vmo_registry: SharedVmoRegistry::new(),
            metrics: LoadMetrics::default(),
        }
    }

    /// Loads `soname` and its transitive `DT_NEEDED` dependencies using the linker's
    /// internal [`SharedVmoRegistry`].
    pub fn dlopen<S: DsoStore>(&mut self, soname: &str, store: &S) -> Result<DsoHandle, LoadError> {
        let mut owned_registry = core::mem::take(&mut self.vmo_registry);
        let result = self.dlopen_inner(soname, store, &mut owned_registry);
        self.vmo_registry = owned_registry;
        result
    }

    /// Loads `soname` and its transitive `DT_NEEDED` dependencies using an external,
    /// cross-process [`SharedVmoRegistry`] for zero-copy `.text`/`.rodata` sharing.
    pub fn dlopen_with_vmo_registry<S: DsoStore>(
        &mut self,
        soname: &str,
        store: &S,
        external_registry: &mut SharedVmoRegistry,
    ) -> Result<DsoHandle, LoadError> {
        self.dlopen_inner(soname, store, external_registry)
    }

    fn dlopen_inner<S: DsoStore>(
        &mut self,
        soname: &str,
        store: &S,
        vmo_registry: &mut SharedVmoRegistry,
    ) -> Result<DsoHandle, LoadError> {
        // Fast path: already loaded in this address space.
        if let Some(&existing) = self.by_name.get(soname)
            && let Some(dso) = self.dsos.get_mut(&existing)
        {
            dso.external_refcount += 1;
            return Ok(existing);
        }

        // Phase 1: Depth-first map target DSO and all transitive `DT_NEEDED` dependencies
        // in topological post-order (dependencies before dependents).
        let mut pending: Vec<PendingDso> = Vec::new();
        let mut mapped_handles: Vec<DsoHandle> = Vec::new();
        let mut visiting: Vec<String> = Vec::new();

        let root_handle = match self.map_recursive(
            soname,
            store,
            vmo_registry,
            &mut visiting,
            &mut mapped_handles,
            &mut pending,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.rollback_handles(&mapped_handles, vmo_registry);
                return Err(err);
            }
        };

        // Phase 2: Eagerly relocate every newly mapped DSO in topological order
        // (`DT_RELR`, `DT_RELA`, `DT_JMPREL`), lock `PT_GNU_RELRO`, and harvest init/fini arrays.
        if let Err(err) = self.relocate_pending(&pending, vmo_registry) {
            self.rollback_handles(&mapped_handles, vmo_registry);
            return Err(err);
        }

        // Increment external `dlopen` refcount on the requested root DSO.
        if let Some(root_dso) = self.dsos.get_mut(&root_handle) {
            root_dso.external_refcount += 1;
        }

        // Append newly mapped DSOs in topological initialization order.
        for item in &pending {
            self.init_order.push(item.handle);
        }

        Ok(root_handle)
    }

    fn map_recursive<S: DsoStore>(
        &mut self,
        soname: &str,
        store: &S,
        vmo_registry: &mut SharedVmoRegistry,
        visiting: &mut Vec<String>,
        mapped_handles: &mut Vec<DsoHandle>,
        pending: &mut Vec<PendingDso>,
    ) -> Result<DsoHandle, LoadError> {
        if let Some(&existing) = self.by_name.get(soname) {
            return Ok(existing);
        }

        let elf_slice = store
            .fetch(soname)
            .ok_or_else(|| LoadError::NotFound(String::from(soname)))?;
        let image = Elf64Image::parse(elf_slice)?;
        let dso_machine = image.header().machine;

        if let Some(expected) = self.machine {
            if expected != dso_machine {
                return Err(LoadError::MachineMismatch {
                    expected,
                    found: dso_machine,
                });
            }
        } else {
            self.machine = Some(dso_machine);
        }

        let dyn_sec = image.parse_dynamic()?;

        // Check W^X invariants before mapping any segments.
        for ph in image.load_segments() {
            if ph.violates_wx() {
                return Err(LoadError::WxViolation(String::from(soname)));
            }
        }

        // Allocate handle and address space slot immediately so cyclic `DT_NEEDED`
        // graphs resolve cleanly to this handle without infinite recursion.
        let (min_vaddr, mapped_size) = image.address_span()?;
        let load_base = self.next_load_addr;
        let next_addr = load_base
            .checked_add(mapped_size)
            .and_then(|a| a.checked_add(DSO_GUARD_GAP))
            .ok_or(LoadError::AddressSpaceExhausted)?;
        self.next_load_addr = align_up(next_addr, PAGE_SIZE).ok_or(LoadError::AddressSpaceExhausted)?;
        let load_bias = load_base.wrapping_sub(min_vaddr);

        let handle = DsoHandle(self.next_handle);
        self.next_handle += 1;

        // Map `PT_LOAD` segments: share read-only `.text`/`.rodata` via `SharedVmoRegistry`,
        // keep writable `.data`/`.got`/`.bss` private.
        let mut segments = Vec::new();
        for ph in image.load_segments() {
            let seg = self.map_segment(&image, ph, vmo_registry)?;
            segments.push(seg);
        }

        // Parse O(1) 64-bit `DT_GNU_HASH` export table if present.
        let gnu_hash_table = if let Some(gh_vaddr) = dyn_sec.gnu_hash {
            let gh_slice = image
                .tail_slice_at_vaddr(gh_vaddr)
                .ok_or(Elf64Error::UnmappedVaddr(gh_vaddr))?;
            let symtab_vaddr = dyn_sec.symtab.ok_or(Elf64Error::InvalidSymbolTable)?;
            let symtab_slice = image
                .tail_slice_at_vaddr(symtab_vaddr)
                .ok_or(Elf64Error::InvalidSymbolTable)?;
            let strtab_vaddr = dyn_sec.strtab.ok_or(Elf64Error::InvalidStringTable)?;
            let strsz =
                usize::try_from(dyn_sec.strsz).map_err(|_| Elf64Error::InvalidStringTable)?;
            let strtab_slice = image
                .slice_at_vaddr(strtab_vaddr, strsz)
                .ok_or(Elf64Error::InvalidStringTable)?;
            Some(GnuHashTable::parse(
                gh_slice,
                symtab_slice,
                dyn_sec.syment as usize,
                strtab_slice,
            )?)
        } else {
            None
        };

        let entry_point = if image.header().e_entry != 0 {
            Some(load_bias.wrapping_add(image.header().e_entry))
        } else {
            None
        };

        let loaded = LoadedDso {
            handle,
            soname: String::from(soname),
            machine: dso_machine,
            load_base,
            load_bias,
            min_vaddr,
            mapped_size,
            entry_point,
            external_refcount: 0,
            dependent_refcount: 0,
            dependencies: Vec::new(),
            gnu_hash: gnu_hash_table,
            segments,
            relro_range: None,
            relro_locked: false,
            init_addrs: Vec::new(),
            fini_addrs: Vec::new(),
            symbolic: dyn_sec.symbolic,
        };

        self.by_name.insert(String::from(soname), handle);
        self.dsos.insert(handle, loaded);
        self.global_scope.push(handle);
        mapped_handles.push(handle);
        self.metrics.dsos_loaded += 1;

        visiting.push(String::from(soname));

        // Recursively map `DT_NEEDED` dependencies first so `pending` is in
        // strict topological post-order (dependencies before dependents).
        let mut dep_handles = Vec::with_capacity(dyn_sec.needed.len());
        for dep_name in &dyn_sec.needed {
            let dep_handle = if visiting.iter().any(|v| v == dep_name) {
                // Cyclic dependency already mapped above.
                *self
                    .by_name
                    .get(dep_name)
                    .ok_or_else(|| LoadError::NotFound(dep_name.clone()))?
            } else {
                self.map_recursive(
                    dep_name,
                    store,
                    vmo_registry,
                    visiting,
                    mapped_handles,
                    pending,
                )?
            };
            if dep_handle != handle {
                if let Some(dep_dso) = self.dsos.get_mut(&dep_handle) {
                    dep_dso.dependent_refcount += 1;
                }
                dep_handles.push(dep_handle);
            }
        }

        visiting.pop();

        if let Some(dso) = self.dsos.get_mut(&handle) {
            dso.dependencies = dep_handles;
        }

        pending.push(PendingDso {
            handle,
            elf_bytes: elf_slice.to_vec(),
            dyn_sec,
        });

        Ok(handle)
    }

    fn map_segment(
        &mut self,
        image: &Elf64Image<'_>,
        ph: Elf64Phdr,
        vmo_registry: &mut SharedVmoRegistry,
    ) -> Result<MappedSegment, LoadError> {
        let vaddr_start = align_down(ph.p_vaddr, PAGE_SIZE);
        let vaddr_end_raw = ph.vaddr_end().ok_or(Elf64Error::Overflow)?;
        let vaddr_end = align_up(vaddr_end_raw, PAGE_SIZE).ok_or(Elf64Error::Overflow)?;
        let seg_len = usize::try_from(vaddr_end - vaddr_start).map_err(|_| Elf64Error::Overflow)?;

        let mut buf = vec![0u8; seg_len];
        let in_page_off =
            usize::try_from(ph.p_vaddr - vaddr_start).map_err(|_| Elf64Error::Overflow)?;
        let file_off = usize::try_from(ph.p_offset).map_err(|_| Elf64Error::Overflow)?;
        let filesz = usize::try_from(ph.p_filesz).map_err(|_| Elf64Error::Overflow)?;
        buf[in_page_off..in_page_off + filesz]
            .copy_from_slice(&image.as_bytes()[file_off..file_off + filesz]);

        let protection = if ph.is_writable() {
            MemoryProtection::ReadWrite
        } else if ph.is_executable() {
            MemoryProtection::ReadExecute
        } else {
            MemoryProtection::ReadOnly
        };

        if ph.is_read_only_shareable() {
            let (vmo_id, reused, pages) = vmo_registry.acquire_or_insert(buf, ph.p_flags);
            self.metrics.shared_ro_pages_mapped += pages;
            if reused {
                self.metrics.shared_ro_pages_saved += pages;
            }
            Ok(MappedSegment {
                vaddr_start,
                vaddr_end,
                elf_flags: ph.p_flags,
                protection,
                mapping_kind: VmoMappingKind::SharedReadOnlyVmo(vmo_id),
                private_bytes: Vec::new(),
            })
        } else {
            Ok(MappedSegment {
                vaddr_start,
                vaddr_end,
                elf_flags: ph.p_flags,
                protection,
                mapping_kind: VmoMappingKind::PrivateWritable,
                private_bytes: buf,
            })
        }
    }

    fn relocate_pending(
        &mut self,
        pending: &[PendingDso],
        vmo_registry: &SharedVmoRegistry,
    ) -> Result<(), LoadError> {
        for item in pending {
            let image = Elf64Image::parse(&item.elf_bytes)?;
            let handle = item.handle;

            // Build the symbol search order for this DSO:
            // If `DT_SYMBOLIC`, search self first; then global scope (BFS/load order).
            let mut search_order = Vec::with_capacity(self.global_scope.len() + 1);
            if self.dsos.get(&handle).is_some_and(|d| d.symbolic) {
                search_order.push(handle);
            }
            for &h in &self.global_scope {
                if !search_order.contains(&h) {
                    search_order.push(h);
                }
            }

            // Temporarily take `segments` out of `self.dsos[handle]` so `ScopeSymbolResolver`
            // can immutably borrow `self.dsos` (including `handle`'s own `gnu_hash` table!)
            // while `SegmentRelocTarget` mutates `segments`.
            let (load_bias, mut segments) = {
                let dso = self
                    .dsos
                    .get_mut(&handle)
                    .ok_or(LoadError::InvalidHandle(handle))?;
                (dso.load_bias, core::mem::take(&mut dso.segments))
            };

            let reloc_result = {
                let mut target = SegmentRelocTarget {
                    segments: &mut segments,
                    vmo_registry,
                };
                let mut resolver = ScopeSymbolResolver {
                    dsos: &self.dsos,
                    search_order: &search_order,
                    metrics: &mut self.metrics,
                };
                RelocEngine::apply_all(&image, &item.dyn_sec, load_bias, &mut target, &mut resolver)
            };

            // Always restore segments before inspecting `reloc_result`.
            if let Some(dso) = self.dsos.get_mut(&handle) {
                dso.segments = segments;
            }

            let report = reloc_result?;
            self.metrics.relr_relocations += report.relr_applied;
            self.metrics.rela_relocations += report.rela_applied;
            self.metrics.jmprel_relocations += report.jmprel_applied;

            // Lock `PT_GNU_RELRO` pages read-only and read relocated `DT_INIT_ARRAY`/`DT_FINI_ARRAY`.
            let dso = self
                .dsos
                .get_mut(&handle)
                .ok_or(LoadError::InvalidHandle(handle))?;

            if let Some(relro) = report.relro {
                let relro_pages = relro.page_count();
                dso.relro_range = Some(relro);
                dso.relro_locked = true;
                self.metrics.relro_pages_locked += relro_pages;
            }

            // Collect relocated `DT_INIT` and `DT_INIT_ARRAY` entries.
            if let Some(init_vaddr) = item.dyn_sec.init {
                dso.init_addrs.push(load_bias.wrapping_add(init_vaddr));
            }
            if let Some(arr_vaddr) = item.dyn_sec.init_array {
                let count = item.dyn_sec.init_arraysz / 8;
                for i in 0..count {
                    if let Some(fn_addr) = dso.read_u64_link_vaddr(arr_vaddr + i * 8, vmo_registry)
                        && fn_addr != 0
                        && fn_addr != u64::MAX
                    {
                        dso.init_addrs.push(fn_addr);
                    }
                }
            }

            // Collect relocated `DT_FINI_ARRAY` (reverse order per ELF spec) and `DT_FINI`.
            if let Some(arr_vaddr) = item.dyn_sec.fini_array {
                let count = item.dyn_sec.fini_arraysz / 8;
                for i in (0..count).rev() {
                    if let Some(fn_addr) = dso.read_u64_link_vaddr(arr_vaddr + i * 8, vmo_registry)
                        && fn_addr != 0
                        && fn_addr != u64::MAX
                    {
                        dso.fini_addrs.push(fn_addr);
                    }
                }
            }
            if let Some(fini_vaddr) = item.dyn_sec.fini {
                dso.fini_addrs.push(load_bias.wrapping_add(fini_vaddr));
            }
        }

        Ok(())
    }

    fn rollback_handles(&mut self, mapped_handles: &[DsoHandle], vmo_registry: &mut SharedVmoRegistry) {
        for &handle in mapped_handles.iter().rev() {
            if let Some(dso) = self.dsos.remove(&handle) {
                self.by_name.remove(&dso.soname);
                self.global_scope.retain(|&h| h != handle);
                self.metrics.dsos_loaded = self.metrics.dsos_loaded.saturating_sub(1);
                for &dep in &dso.dependencies {
                    if let Some(dep_dso) = self.dsos.get_mut(&dep) {
                        dep_dso.dependent_refcount = dep_dso.dependent_refcount.saturating_sub(1);
                    }
                }
                for seg in &dso.segments {
                    if let VmoMappingKind::SharedReadOnlyVmo(id) = seg.mapping_kind {
                        vmo_registry.release(id);
                    }
                }
            }
        }
        if self.dsos.is_empty() {
            self.machine = None;
        }
    }

    /// Resolves `symbol_name` starting from `handle` and searching its `DT_NEEDED`
    /// closure in breadth-first order using O(1) 64-bit Bloom filters.
    pub fn dlsym(&mut self, handle: DsoHandle, symbol_name: &str) -> Option<u64> {
        if !self.dsos.contains_key(&handle) {
            return None;
        }
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(symbol_name.as_bytes());

        let mut queue = VecDeque::new();
        let mut visited = Vec::new();
        queue.push_back(handle);
        visited.push(handle);

        while let Some(cur) = queue.pop_front() {
            if let Some(dso) = self.dsos.get(&cur) {
                if let Some(table) = &dso.gnu_hash {
                    self.metrics.bloom_checks += 1;
                    match table.lookup_with_hash(symbol_name, hash) {
                        GnuHashLookup::Found(m) => {
                            return Some(dso.load_bias.wrapping_add(m.sym.st_value));
                        }
                        GnuHashLookup::BloomRejected => {
                            self.metrics.bloom_rejections += 1;
                        }
                        GnuHashLookup::ChainMiss => {}
                    }
                }
                for &dep in &dso.dependencies {
                    if !visited.contains(&dep) {
                        visited.push(dep);
                        queue.push_back(dep);
                    }
                }
            }
        }
        None
    }

    /// Resolves `symbol_name` across the entire loaded DSO global scope.
    pub fn dlsym_global(&mut self, symbol_name: &str) -> Option<u64> {
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(symbol_name.as_bytes());
        for &handle in &self.global_scope {
            if let Some(dso) = self.dsos.get(&handle)
                && let Some(table) = &dso.gnu_hash
            {
                self.metrics.bloom_checks += 1;
                match table.lookup_with_hash(symbol_name, hash) {
                    GnuHashLookup::Found(m) => {
                        return Some(dso.load_bias.wrapping_add(m.sym.st_value));
                    }
                    GnuHashLookup::BloomRejected => {
                        self.metrics.bloom_rejections += 1;
                    }
                    GnuHashLookup::ChainMiss => {}
                }
            }
        }
        None
    }

    /// Decrements the external reference count of `handle` and unloads it (plus any
    /// newly unreferenced `DT_NEEDED` dependencies) when its total refcount hits zero.
    ///
    /// Returns `Ok(true)` if `handle` was unloaded, or `Ok(false)` if still referenced.
    pub fn dlclose(&mut self, handle: DsoHandle) -> Result<bool, LoadError> {
        let mut owned_registry = core::mem::take(&mut self.vmo_registry);
        let result = self.dlclose_inner(handle, &mut owned_registry);
        self.vmo_registry = owned_registry;
        result
    }

    /// [`Self::dlclose`] variant releasing shared VMOs from an external [`SharedVmoRegistry`].
    pub fn dlclose_with_vmo_registry(
        &mut self,
        handle: DsoHandle,
        external_registry: &mut SharedVmoRegistry,
    ) -> Result<bool, LoadError> {
        self.dlclose_inner(handle, external_registry)
    }

    fn dlclose_inner(
        &mut self,
        handle: DsoHandle,
        vmo_registry: &mut SharedVmoRegistry,
    ) -> Result<bool, LoadError> {
        {
            let dso = self
                .dsos
                .get_mut(&handle)
                .ok_or(LoadError::InvalidHandle(handle))?;
            if dso.external_refcount == 0 {
                return Err(LoadError::InvalidHandle(handle));
            }
            dso.external_refcount -= 1;
        }

        let mut unloaded_root = false;
        let mut queue = VecDeque::new();
        queue.push_back(handle);

        while let Some(candidate) = queue.pop_front() {
            let can_unload = self
                .dsos
                .get(&candidate)
                .is_some_and(|d| d.total_refcount() == 0);
            if !can_unload {
                continue;
            }
            if candidate == handle {
                unloaded_root = true;
            }
            if let Some(removed) = self.dsos.remove(&candidate) {
                self.by_name.remove(&removed.soname);
                self.global_scope.retain(|&h| h != candidate);
                self.init_order.retain(|&h| h != candidate);
                self.metrics.dsos_unloaded += 1;

                for seg in &removed.segments {
                    if let VmoMappingKind::SharedReadOnlyVmo(id) = seg.mapping_kind {
                        vmo_registry.release(id);
                    }
                }

                for dep in removed.dependencies {
                    if let Some(dep_dso) = self.dsos.get_mut(&dep) {
                        dep_dso.dependent_refcount = dep_dso.dependent_refcount.saturating_sub(1);
                        if dep_dso.total_refcount() == 0 {
                            queue.push_back(dep);
                        }
                    }
                }
            }
        }

        Ok(unloaded_root)
    }

    /// Returns metadata for a loaded DSO.
    #[inline]
    pub fn dso(&self, handle: DsoHandle) -> Option<&LoadedDso> {
        self.dsos.get(&handle)
    }

    /// Looks up a loaded DSO handle by soname.
    #[inline]
    pub fn handle_by_name(&self, soname: &str) -> Option<DsoHandle> {
        self.by_name.get(soname).copied()
    }

    /// Returns `true` if `handle` is currently loaded.
    #[inline]
    pub fn is_loaded(&self, handle: DsoHandle) -> bool {
        self.dsos.contains_key(&handle)
    }

    /// Number of DSOs currently loaded in this linker.
    #[inline]
    pub fn loaded_count(&self) -> usize {
        self.dsos.len()
    }

    /// Topological initialization order (dependencies precede dependents).
    #[inline]
    pub fn init_order(&self) -> &[DsoHandle] {
        &self.init_order
    }

    /// Reads a relocated `u64` at `link_vaddr` inside `handle` using the internal VMO registry.
    #[inline]
    pub fn read_u64(&self, handle: DsoHandle, link_vaddr: u64) -> Option<u64> {
        self.dsos
            .get(&handle)?
            .read_u64_link_vaddr(link_vaddr, &self.vmo_registry)
    }

    /// Reads a relocated `u64` at `link_vaddr` inside `handle` using an external VMO registry.
    #[inline]
    pub fn read_u64_with_registry(
        &self,
        handle: DsoHandle,
        link_vaddr: u64,
        vmo_registry: &SharedVmoRegistry,
    ) -> Option<u64> {
        self.dsos
            .get(&handle)?
            .read_u64_link_vaddr(link_vaddr, vmo_registry)
    }

    /// Attempts a checked write to `link_vaddr` inside `handle` (enforces W^X and RELRO locks).
    #[inline]
    pub fn write_u64_checked(
        &mut self,
        handle: DsoHandle,
        link_vaddr: u64,
        value: u64,
    ) -> Result<(), LoadError> {
        let dso = self
            .dsos
            .get_mut(&handle)
            .ok_or(LoadError::InvalidHandle(handle))?;
        dso.write_u64_link_vaddr_checked(link_vaddr, value)
    }

    /// Returns the linker's internal shared VMO registry.
    #[inline]
    pub const fn vmo_registry(&self) -> &SharedVmoRegistry {
        &self.vmo_registry
    }

    /// Returns cumulative linker telemetry and deduplication metrics.
    #[inline]
    pub const fn metrics(&self) -> &LoadMetrics {
        &self.metrics
    }
}

/// Pure `#![no_std]` SHA-256 implementation for content-addressed shared VMO deduplication.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, chunk) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
