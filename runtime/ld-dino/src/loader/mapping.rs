use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::bloom::GnuHashTable;
use crate::elf64::{Elf64Error, Elf64Image, Elf64Machine, Elf64Phdr, PAGE_SIZE, align_down, align_up};
use crate::sig_verify::verify_elf64_dso_bytes;

use super::dso::{LoadedDso, PendingDso};
use super::linker::DynamicLinker;
use super::shared_vmo::SharedVmoRegistry;
use super::types::{
    DSO_GUARD_GAP, DemandSegmentInfo, DsoHandle, DsoStore, LoadError, MappedSegment,
    MemoryProtection, TlsModuleMeta, VmoMappingKind,
};

impl DynamicLinker {
    pub(crate) fn map_recursive<S: DsoStore>(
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
        let attestation = verify_elf64_dso_bytes(elf_slice, &self.sig_config)?;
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

        for ph in image.load_segments() {
            if ph.violates_wx() {
                return Err(LoadError::WxViolation(String::from(soname)));
            }
        }

        let (min_vaddr, mapped_size) = image.address_span()?;
        let load_base = self.next_load_addr;
        let next_addr = load_base
            .checked_add(mapped_size)
            .and_then(|a| a.checked_add(DSO_GUARD_GAP))
            .ok_or(LoadError::AddressSpaceExhausted)?;
        self.next_load_addr =
            align_up(next_addr, PAGE_SIZE).ok_or(LoadError::AddressSpaceExhausted)?;
        let load_bias = load_base.wrapping_sub(min_vaddr);

        let handle = DsoHandle(self.next_handle);
        self.next_handle += 1;

        let mut segments = Vec::new();
        for ph in image.load_segments() {
            let seg = self.map_segment(&image, ph, vmo_registry)?;
            segments.push(seg);
        }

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

        let tls_module = image.tls_template().map(|tpl| {
            let mod_id = self.next_tls_mod_id;
            self.next_tls_mod_id += 1;
            let align = tpl.align.max(1);
            let aligned_off = align_up(self.next_tls_offset, align).unwrap_or(self.next_tls_offset);
            let static_tp_offset = match dso_machine {
                Elf64Machine::AArch64 => aligned_off as i64,
                Elf64Machine::X86_64 => -((aligned_off + tpl.memsz) as i64),
            };
            self.next_tls_offset = aligned_off.saturating_add(tpl.memsz);
            TlsModuleMeta {
                mod_id,
                template_vaddr: load_bias.wrapping_add(tpl.vaddr),
                filesz: tpl.filesz,
                memsz: tpl.memsz,
                align,
                static_tp_offset,
            }
        });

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
            preinit_addrs: Vec::new(),
            init_addrs: Vec::new(),
            fini_addrs: Vec::new(),
            tls_module,
            attestation,
            symbolic: dyn_sec.symbolic,
        };

        self.by_name.insert(String::from(soname), handle);
        self.dsos.insert(handle, loaded);
        self.global_scope.push(handle);
        mapped_handles.push(handle);
        self.metrics.dsos_loaded += 1;

        visiting.push(String::from(soname));

        let mut dep_handles = Vec::with_capacity(dyn_sec.needed.len());
        for dep_name in &dyn_sec.needed {
            let dep_handle = if visiting.iter().any(|v| v == dep_name) {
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
        const DEMAND_RO_THRESHOLD_BYTES: usize = 256 * 1024;

        let vaddr_start = align_down(ph.p_vaddr, PAGE_SIZE);
        let vaddr_end_raw = ph.vaddr_end().ok_or(Elf64Error::Overflow)?;
        let vaddr_end = align_up(vaddr_end_raw, PAGE_SIZE).ok_or(Elf64Error::Overflow)?;
        let seg_len = usize::try_from(vaddr_end - vaddr_start).map_err(|_| Elf64Error::Overflow)?;
        let page_count = (vaddr_end - vaddr_start) / PAGE_SIZE;

        let in_page_off =
            usize::try_from(ph.p_vaddr - vaddr_start).map_err(|_| Elf64Error::Overflow)?;
        let file_off = usize::try_from(ph.p_offset).map_err(|_| Elf64Error::Overflow)?;
        let filesz = usize::try_from(ph.p_filesz).map_err(|_| Elf64Error::Overflow)?;

        let protection = if ph.is_writable() {
            MemoryProtection::ReadWrite
        } else if ph.is_executable() {
            MemoryProtection::ReadExecute
        } else {
            MemoryProtection::ReadOnly
        };

        if ph.is_read_only_shareable() {
            let is_demand_deferred = seg_len > DEMAND_RO_THRESHOLD_BYTES;
            let (vmo_id, reused, pages) = if is_demand_deferred {
                let prefix_len = usize::try_from(
                    align_up((in_page_off + filesz) as u64, PAGE_SIZE).unwrap_or(0),
                )
                .map_err(|_| Elf64Error::Overflow)?
                .min(seg_len);
                let mut prefix = vec![0u8; prefix_len];
                if filesz > 0 {
                    prefix[in_page_off..in_page_off + filesz]
                        .copy_from_slice(&image.as_bytes()[file_off..file_off + filesz]);
                }
                self.metrics.demand_ro_pages_reserved += page_count;
                vmo_registry.acquire_or_insert_demand(prefix, vaddr_end - vaddr_start, ph.p_flags)
            } else {
                let mut buf = vec![0u8; seg_len];
                if filesz > 0 {
                    buf[in_page_off..in_page_off + filesz]
                        .copy_from_slice(&image.as_bytes()[file_off..file_off + filesz]);
                }
                vmo_registry.acquire_or_insert(buf, ph.p_flags)
            };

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
                demand_info: Some(DemandSegmentInfo {
                    vaddr_start,
                    vaddr_end,
                    file_offset: ph.p_offset,
                    file_size: ph.p_filesz,
                    mem_size: ph.p_memsz,
                    page_count,
                    is_shared_ro: true,
                    is_demand_deferred,
                }),
                private_bytes: Vec::new(),
            })
        } else {
            let mut buf = vec![0u8; seg_len];
            if filesz > 0 {
                buf[in_page_off..in_page_off + filesz]
                    .copy_from_slice(&image.as_bytes()[file_off..file_off + filesz]);
            }
            Ok(MappedSegment {
                vaddr_start,
                vaddr_end,
                elf_flags: ph.p_flags,
                protection,
                mapping_kind: VmoMappingKind::PrivateWritable,
                demand_info: Some(DemandSegmentInfo {
                    vaddr_start,
                    vaddr_end,
                    file_offset: ph.p_offset,
                    file_size: ph.p_filesz,
                    mem_size: ph.p_memsz,
                    page_count,
                    is_shared_ro: false,
                    is_demand_deferred: false,
                }),
                private_bytes: buf,
            })
        }
    }
}
