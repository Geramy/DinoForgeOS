use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::elf64::{Elf64Machine, PAGE_SIZE, align_down};
use crate::sig_verify::{DsoAttestation, DsoVerifyConfig, TrustTier};

use super::dso::{LoadedDso, PendingDso};
use super::shared_vmo::SharedVmoRegistry;
use super::types::{DEFAULT_LOAD_BASE, DsoHandle, DsoStore, LoadError, LoadMetrics};

/// DinoForgeOS Dynamic ELF64 Linker.
#[derive(Debug)]
pub struct DynamicLinker {
    pub(crate) next_handle: u32,
    pub(crate) next_load_addr: u64,
    pub(crate) next_tls_mod_id: u64,
    pub(crate) next_tls_offset: u64,
    pub(crate) machine: Option<Elf64Machine>,
    pub(crate) by_name: BTreeMap<String, DsoHandle>,
    pub(crate) dsos: BTreeMap<DsoHandle, LoadedDso>,
    pub(crate) global_scope: Vec<DsoHandle>,
    pub(crate) init_order: Vec<DsoHandle>,
    pub(crate) vmo_registry: SharedVmoRegistry,
    pub(crate) sig_config: DsoVerifyConfig,
    pub(crate) metrics: LoadMetrics,
}

impl Default for DynamicLinker {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicLinker {
    pub fn new() -> Self {
        Self::with_base_address(DEFAULT_LOAD_BASE)
    }

    pub fn with_base_address(base_address: u64) -> Self {
        Self {
            next_handle: 1,
            next_load_addr: align_down(base_address, PAGE_SIZE),
            next_tls_mod_id: 1,
            next_tls_offset: 16,
            machine: None,
            by_name: BTreeMap::new(),
            dsos: BTreeMap::new(),
            global_scope: Vec::new(),
            init_order: Vec::new(),
            vmo_registry: SharedVmoRegistry::new(),
            sig_config: DsoVerifyConfig::disabled(),
            metrics: LoadMetrics::default(),
        }
    }

    pub fn set_sig_config(&mut self, cfg: DsoVerifyConfig) {
        self.sig_config = cfg;
    }

    #[inline]
    pub const fn sig_config(&self) -> &DsoVerifyConfig {
        &self.sig_config
    }

    #[inline]
    pub fn dso_trust_tier(&self, handle: DsoHandle) -> Option<TrustTier> {
        self.dsos.get(&handle).map(|d| d.attestation.trust_tier)
    }

    #[inline]
    pub fn dso_attestation(&self, handle: DsoHandle) -> Option<&DsoAttestation> {
        self.dsos.get(&handle).map(|d| &d.attestation)
    }

    pub fn dlopen<S: DsoStore>(&mut self, soname: &str, store: &S) -> Result<DsoHandle, LoadError> {
        let mut owned_registry = core::mem::take(&mut self.vmo_registry);
        let result = self.dlopen_inner(soname, store, &mut owned_registry);
        self.vmo_registry = owned_registry;
        result
    }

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
        if let Some(&existing) = self.by_name.get(soname)
            && let Some(dso) = self.dsos.get_mut(&existing)
        {
            dso.external_refcount += 1;
            return Ok(existing);
        }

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

        if let Err(err) = self.relocate_pending(&pending, vmo_registry) {
            self.rollback_handles(&mapped_handles, vmo_registry);
            return Err(err);
        }

        if let Some(root_dso) = self.dsos.get_mut(&root_handle) {
            root_dso.external_refcount += 1;
        }

        for item in &pending {
            self.init_order.push(item.handle);
        }

        Ok(root_handle)
    }

    #[inline]
    pub fn dso(&self, handle: DsoHandle) -> Option<&LoadedDso> {
        self.dsos.get(&handle)
    }

    #[inline]
    pub fn handle_by_name(&self, soname: &str) -> Option<DsoHandle> {
        self.by_name.get(soname).copied()
    }

    #[inline]
    pub fn is_loaded(&self, handle: DsoHandle) -> bool {
        self.dsos.contains_key(&handle)
    }

    #[inline]
    pub fn loaded_count(&self) -> usize {
        self.dsos.len()
    }

    #[inline]
    pub fn init_order(&self) -> &[DsoHandle] {
        &self.init_order
    }

    #[inline]
    pub fn read_u64(&self, handle: DsoHandle, link_vaddr: u64) -> Option<u64> {
        self.dsos
            .get(&handle)?
            .read_u64_link_vaddr(link_vaddr, &self.vmo_registry)
    }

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

    #[inline]
    pub const fn vmo_registry(&self) -> &SharedVmoRegistry {
        &self.vmo_registry
    }

    #[inline]
    pub const fn metrics(&self) -> &LoadMetrics {
        &self.metrics
    }
}
