use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::bloom::{GnuHashLookup, gnu_hash};
use crate::elf64::Elf64Image;
use crate::reloc::RelocEngine;

use super::dso::{PendingDso, ScopeSymbolResolver, SegmentRelocTarget};
use super::linker::DynamicLinker;
use super::shared_vmo::SharedVmoRegistry;
use super::types::{DlInfo, DsoHandle, LoadError, VmoMappingKind};

impl DynamicLinker {
    pub(crate) fn relocate_pending(
        &mut self,
        pending: &[PendingDso],
        vmo_registry: &SharedVmoRegistry,
    ) -> Result<(), LoadError> {
        for item in pending {
            let image = Elf64Image::parse(&item.elf_bytes)?;
            let handle = item.handle;

            let mut search_order = Vec::with_capacity(self.global_scope.len() + 1);
            if self.dsos.get(&handle).is_some_and(|d| d.symbolic) {
                search_order.push(handle);
            }
            for &h in &self.global_scope {
                if !search_order.contains(&h) {
                    search_order.push(h);
                }
            }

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
                    self_handle: handle,
                    dsos: &self.dsos,
                    search_order: &search_order,
                    metrics: &mut self.metrics,
                };
                RelocEngine::apply_all(&image, &item.dyn_sec, load_bias, &mut target, &mut resolver)
            };

            if let Some(dso) = self.dsos.get_mut(&handle) {
                dso.segments = segments;
            }

            let report = reloc_result?;
            self.metrics.relr_relocations += report.relr_applied;
            self.metrics.rela_relocations += report.rela_applied;
            self.metrics.jmprel_relocations += report.jmprel_applied;
            self.metrics.tls_relocations += report.tls_relocations;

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

            if let Some(arr_vaddr) = item.dyn_sec.preinit_array {
                let count = item.dyn_sec.preinit_arraysz / 8;
                for i in 0..count {
                    if let Some(fn_addr) = dso.read_u64_link_vaddr(arr_vaddr + i * 8, vmo_registry)
                        && fn_addr != 0
                        && fn_addr != u64::MAX
                    {
                        dso.preinit_addrs.push(fn_addr);
                    }
                }
            }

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

    pub(crate) fn rollback_handles(
        &mut self,
        mapped_handles: &[DsoHandle],
        vmo_registry: &mut SharedVmoRegistry,
    ) {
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

    pub fn dlclose(&mut self, handle: DsoHandle) -> Result<bool, LoadError> {
        let mut owned_registry = core::mem::take(&mut self.vmo_registry);
        let result = self.dlclose_inner(handle, &mut owned_registry);
        self.vmo_registry = owned_registry;
        result
    }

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

    pub fn dladdr(&self, addr: u64) -> Option<DlInfo> {
        for dso in self.dsos.values() {
            let end = dso.load_base.saturating_add(dso.mapped_size);
            if addr >= dso.load_base && addr < end {
                let link_addr = addr.wrapping_sub(dso.load_bias);
                let (sname, saddr) = dso
                    .gnu_hash
                    .as_ref()
                    .and_then(|gh| gh.find_nearest_symbol(link_addr))
                    .map(|(n, v)| (Some(String::from(n)), dso.load_bias.wrapping_add(v)))
                    .unwrap_or((None, 0));
                return Some(DlInfo {
                    dli_fname: dso.soname.clone(),
                    dli_fbase: dso.load_base,
                    dli_sname: sname,
                    dli_saddr: saddr,
                });
            }
        }
        None
    }

    pub fn collect_constructors(&self, root_handle: Option<DsoHandle>) -> Vec<u64> {
        let mut addrs = Vec::new();
        if let Some(root) = root_handle
            && let Some(dso) = self.dsos.get(&root)
        {
            addrs.extend_from_slice(&dso.preinit_addrs);
        }
        for &h in &self.init_order {
            if let Some(dso) = self.dsos.get(&h) {
                addrs.extend_from_slice(&dso.init_addrs);
            }
        }
        addrs
    }
}
