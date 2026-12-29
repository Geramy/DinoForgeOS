use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::bloom::{GnuHashLookup, GnuHashTable, gnu_hash};
use crate::elf64::{DynamicSection, Elf64Machine, read_u64_le};
use crate::reloc::{RelocError, RelocTarget, RelroRange, SymbolResolver, TlsRelocBinding};
use crate::sig_verify::{DsoAttestation, TrustTier};

use super::shared_vmo::SharedVmoRegistry;
use super::types::{
    DsoHandle, LoadError, LoadMetrics, MappedSegment, MemoryProtection, SharedVmoId,
    TlsModuleMeta, VmoMappingKind,
};

/// Complete runtime descriptor for a loaded DSO.
#[derive(Debug, Clone)]
pub struct LoadedDso {
    pub handle: DsoHandle,
    pub soname: String,
    pub machine: Elf64Machine,
    pub load_base: u64,
    pub load_bias: u64,
    pub min_vaddr: u64,
    pub mapped_size: u64,
    pub entry_point: Option<u64>,
    pub external_refcount: usize,
    pub dependent_refcount: usize,
    pub dependencies: Vec<DsoHandle>,
    pub gnu_hash: Option<GnuHashTable>,
    pub segments: Vec<MappedSegment>,
    pub relro_range: Option<RelroRange>,
    pub relro_locked: bool,
    pub preinit_addrs: Vec<u64>,
    pub init_addrs: Vec<u64>,
    pub fini_addrs: Vec<u64>,
    pub tls_module: Option<TlsModuleMeta>,
    pub attestation: DsoAttestation,
    pub(crate) symbolic: bool,
}

impl LoadedDso {
    #[inline]
    pub const fn trust_tier(&self) -> TrustTier {
        self.attestation.trust_tier
    }

    #[inline]
    pub const fn total_refcount(&self) -> usize {
        self.external_refcount + self.dependent_refcount
    }

    pub fn shared_vmo_ids(&self) -> Vec<SharedVmoId> {
        self.segments
            .iter()
            .filter_map(|seg| match seg.mapping_kind {
                VmoMappingKind::SharedReadOnlyVmo(id) => Some(id),
                VmoMappingKind::PrivateWritable => None,
            })
            .collect()
    }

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
        if let Some(val) = read_u64_le(bytes, off) {
            return Some(val);
        }
        if seg.demand_info.is_some_and(|d| d.is_demand_deferred)
            && link_vaddr.checked_add(8).is_some_and(|e| e <= seg.vaddr_end)
        {
            return Some(0);
        }
        None
    }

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

pub(crate) struct SegmentRelocTarget<'a> {
    pub(crate) segments: &'a mut [MappedSegment],
    pub(crate) vmo_registry: &'a SharedVmoRegistry,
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

pub(crate) struct ScopeSymbolResolver<'a> {
    pub(crate) self_handle: DsoHandle,
    pub(crate) dsos: &'a BTreeMap<DsoHandle, LoadedDso>,
    pub(crate) search_order: &'a [DsoHandle],
    pub(crate) metrics: &'a mut LoadMetrics,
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

    fn resolve_tls(&mut self, name: Option<&str>) -> Option<TlsRelocBinding> {
        let Some(sym_name) = name else {
            let dso = self.dsos.get(&self.self_handle)?;
            let tls = dso.tls_module?;
            return Some(TlsRelocBinding {
                mod_id: tls.mod_id,
                sym_offset: 0,
                static_tp_offset: tls.static_tp_offset,
            });
        };
        self.metrics.symbol_lookups += 1;
        let hash = gnu_hash(sym_name.as_bytes());
        for &handle in self.search_order {
            if let Some(dso) = self.dsos.get(&handle)
                && let Some(table) = &dso.gnu_hash
            {
                self.metrics.bloom_checks += 1;
                match table.lookup_with_hash(sym_name, hash) {
                    GnuHashLookup::Found(m) => {
                        let tls = dso.tls_module?;
                        return Some(TlsRelocBinding {
                            mod_id: tls.mod_id,
                            sym_offset: m.sym.st_value,
                            static_tp_offset: tls.static_tp_offset,
                        });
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

pub(crate) struct PendingDso {
    pub(crate) handle: DsoHandle,
    pub(crate) elf_bytes: Vec<u8>,
    pub(crate) dyn_sec: DynamicSection,
}
