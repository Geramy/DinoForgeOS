use alloc::vec::Vec;

use runtime_abi::syscall::{MAP_ANON, MAP_PRIVATE, PROT_R, PROT_W};

use crate::elf64::{Elf64Machine, Elf64Phdr, PAGE_SIZE, align_up};
use crate::loader::TlsModuleMeta;

use super::backend::LiveBackend;
use super::linker::LiveLinker;
use super::types::{
    DlIteratePhdrCallback, DlPhdrInfo, LiveLoadError, PhdrSnapshotEntry, TlsDescDynamicArg, TlsIndex,
};

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn alloc_tls_module(
        &mut self,
        machine: Elf64Machine,
        load_bias: u64,
        ph: Elf64Phdr,
    ) -> TlsModuleMeta {
        let mod_id = self.next_tls_mod_id;
        self.next_tls_mod_id += 1;
        let align = ph.p_align.max(1);
        let cur_offset = if self.tls_modules.is_empty() {
            match machine {
                Elf64Machine::AArch64 => 16,
                Elf64Machine::X86_64 => 0,
            }
        } else {
            self.next_tls_offset
        };
        let aligned_off = align_up(cur_offset, align).unwrap_or(cur_offset);
        let static_tp_offset = match machine {
            Elf64Machine::AArch64 => aligned_off as i64,
            Elf64Machine::X86_64 => -((aligned_off + ph.p_memsz) as i64),
        };
        self.next_tls_offset = aligned_off.saturating_add(ph.p_memsz);
        let meta = TlsModuleMeta {
            mod_id,
            template_vaddr: load_bias.wrapping_add(ph.p_vaddr),
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            align,
            static_tp_offset,
        };
        self.tls_modules.push(meta);
        meta
    }

    pub(crate) fn init_static_tls(&mut self, machine: Elf64Machine) -> Result<u64, LiveLoadError> {
        self.startup_tls_sealed = true;
        if self.tls_modules.is_empty() {
            return Ok(0);
        }
        let block_bytes =
            align_up(self.next_tls_offset.saturating_add(64), PAGE_SIZE).unwrap_or(PAGE_SIZE);
        let region = self
            .backend
            .mmap_anon(0, block_bytes, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON)
            .map_err(LiveLoadError::SyscallFailed)?;

        let tp = match machine {
            Elf64Machine::AArch64 => region,
            Elf64Machine::X86_64 => region + block_bytes - 64,
        };
        self.tls_tp = tp;
        self.dtv_addrs.clear();
        self.dtv_addrs.resize(self.tls_modules.len() + 1, 0);

        let modules = self.tls_modules.clone();
        for m in modules {
            let block_va = (tp as i64).wrapping_add(m.static_tp_offset) as u64;
            if m.filesz > 0
                && let Some(init_data) = self.backend.read_mem_bytes(m.template_vaddr, m.filesz as usize)
            {
                let _ = self.backend.copy_to_mem(block_va, &init_data);
            }
            if m.memsz > m.filesz {
                let _ = self
                    .backend
                    .zero_mem(block_va + m.filesz, (m.memsz - m.filesz) as usize);
            }
            if (m.mod_id as usize) < self.dtv_addrs.len() {
                self.dtv_addrs[m.mod_id as usize] = block_va;
            }
        }
        if machine == Elf64Machine::X86_64 {
            let _ = self.backend.write_mem_u64(tp, tp);
        }
        let _ = self.backend.set_tls_base(tp);
        Ok(tp)
    }

    pub fn c_tls_get_addr(&self, ti: TlsIndex) -> u64 {
        let mod_idx = ti.ti_module;
        if let Some(m) = self.tls_modules.iter().find(|m| m.mod_id as usize == mod_idx) {
            let current_tp = self.backend.tls_base();
            if current_tp != 0 && (m.static_tp_offset != 0 || mod_idx < self.dtv_addrs.len()) {
                return (current_tp as i64)
                    .wrapping_add(m.static_tp_offset)
                    .wrapping_add(ti.ti_offset as i64) as u64;
            }
        }
        if let Some(&base) = self.dtv_addrs.get(mod_idx)
            && base != 0
        {
            return base.wrapping_add(ti.ti_offset as u64);
        }
        if let Some(m) = self.tls_modules.iter().find(|m| m.mod_id as usize == mod_idx)
            && self.tls_tp != 0
        {
            return (self.tls_tp as i64)
                .wrapping_add(m.static_tp_offset)
                .wrapping_add(ti.ti_offset as i64) as u64;
        }
        0
    }

    #[inline]
    pub(crate) fn is_static_tls_module(&self, mod_id: u64) -> bool {
        !self.startup_tls_sealed || (mod_id as usize) < self.dtv_addrs.len()
    }

    fn resolve_dynamic_tls_block(&mut self, tp: u64, mod_id: u64) -> u64 {
        if let Some(&existing) = self.dynamic_tls_blocks.get(&(tp, mod_id)) {
            return existing;
        }
        let Some(m) = self.tls_modules.iter().find(|m| m.mod_id == mod_id).copied() else {
            return 0;
        };
        let block_va = allocate_dynamic_tls_block_direct(&mut self.backend, m);
        if block_va == 0 {
            return 0;
        }
        self.dynamic_tls_blocks.insert((tp, mod_id), block_va);
        block_va
    }

    #[inline]
    pub(crate) fn tls_module_meta(&self, mod_id: u64) -> Option<TlsModuleMeta> {
        self.tls_modules.iter().find(|m| m.mod_id == mod_id).copied()
    }

    pub(crate) fn record_dynamic_tls_block(&mut self, tp: u64, mod_id: u64, block_va: u64) {
        self.dynamic_tls_blocks.insert((tp, mod_id), block_va);
    }

    pub fn c_tls_get_addr_mut(&mut self, ti: TlsIndex) -> u64 {
        let mod_id = ti.ti_module as u64;
        if self.is_static_tls_module(mod_id) {
            return self.c_tls_get_addr(ti);
        }
        let current_tp = self.backend.tls_base();
        let tp = if current_tp != 0 {
            current_tp
        } else {
            self.tls_tp
        };
        let block_va = self.resolve_dynamic_tls_block(tp, mod_id);
        if block_va == 0 {
            return 0;
        }
        block_va.wrapping_add(ti.ti_offset as u64)
    }

    pub fn resolve_tlsdesc_dynamic(&mut self, arg: &TlsDescDynamicArg) -> i64 {
        let current_tp = self.backend.tls_base();
        let tp = if current_tp != 0 {
            current_tp
        } else {
            self.tls_tp
        };
        if self.is_static_tls_module(arg.mod_id) {
            if let Some(m) = self.tls_modules.iter().find(|m| m.mod_id == arg.mod_id) {
                return m.static_tp_offset.wrapping_add(arg.offset as i64);
            }
            return 0;
        }
        let block_va = self.resolve_dynamic_tls_block(tp, arg.mod_id);
        if block_va == 0 {
            return 0;
        }
        let target_va = block_va.wrapping_add(arg.offset);
        (target_va as i64).wrapping_sub(tp as i64)
    }

    pub fn collect_phdr_infos(&self) -> Vec<DlPhdrInfo> {
        let mut out = Vec::with_capacity(self.dsos.len());
        for dso in self.dsos.values() {
            let (tls_modid, tls_data) = match dso.tls_module {
                Some(m) => {
                    let mod_id = m.mod_id as usize;
                    let ptr = self.c_tls_get_addr(TlsIndex {
                        ti_module: mod_id,
                        ti_offset: 0,
                    });
                    (mod_id, ptr as usize as *mut u8)
                }
                None => (0, core::ptr::null_mut()),
            };
            out.push(DlPhdrInfo {
                dlpi_addr: dso.load_bias,
                dlpi_name: dso.soname_cstr.as_ptr(),
                dlpi_phdr: dso.phdr_ptr as usize as *const u8,
                dlpi_phnum: dso.phnum,
                dlpi_adds: self.dlpi_adds,
                dlpi_subs: self.dlpi_subs,
                dlpi_tls_modid: tls_modid,
                dlpi_tls_data: tls_data,
            });
        }
        out
    }

    pub fn snapshot_phdr_entries(&self) -> Vec<PhdrSnapshotEntry> {
        let mut out = Vec::with_capacity(self.dsos.len());
        for dso in self.dsos.values() {
            let (tls_modid, tls_data) = match dso.tls_module {
                Some(m) => {
                    let mod_id = m.mod_id as usize;
                    let ptr = self.c_tls_get_addr(TlsIndex {
                        ti_module: mod_id,
                        ti_offset: 0,
                    });
                    (mod_id, ptr)
                }
                None => (0, 0),
            };
            out.push(PhdrSnapshotEntry {
                addr: dso.load_bias,
                name_cstr: dso.soname_cstr.clone(),
                phdr: dso.phdr_ptr,
                phnum: dso.phnum,
                adds: self.dlpi_adds,
                subs: self.dlpi_subs,
                tls_modid,
                tls_data,
            });
        }
        out
    }

    pub fn take_main_inits(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.pending_main_inits)
    }

    /// Iterates all loaded DSOs and invokes `cb` until it returns non-zero.
    ///
    /// # Safety
    /// `cb` must be safe to call with a valid `*const DlPhdrInfo`, `size_of::<DlPhdrInfo>()`,
    /// and `data`.
    pub unsafe fn iterate_phdr(&self, cb: DlIteratePhdrCallback, data: *mut u8) -> i32 {
        let infos = self.collect_phdr_infos();
        for info in &infos {
            let rc = unsafe { cb(info as *const DlPhdrInfo, core::mem::size_of::<DlPhdrInfo>(), data) };
            if rc != 0 {
                return rc;
            }
        }
        0
    }
}

#[inline(never)]
pub(crate) fn allocate_dynamic_tls_block_direct<B: LiveBackend>(
    backend: &mut B,
    m: TlsModuleMeta,
) -> u64 {
    let align = m.align.max(1);
    let alloc_len =
        align_up(m.memsz.max(1).saturating_add(align), PAGE_SIZE).unwrap_or(PAGE_SIZE);
    let Ok(region) = backend.mmap_anon(0, alloc_len, PROT_R | PROT_W, MAP_PRIVATE | MAP_ANON)
    else {
        return 0;
    };
    let block_va = align_up(region, align).unwrap_or(region);
    if m.filesz > 0 && m.template_vaddr != 0 {
        let _ = backend.copy_mem_from_va(block_va, m.template_vaddr, m.filesz as usize);
    }
    if m.memsz > m.filesz {
        let _ = backend.zero_mem(block_va + m.filesz, (m.memsz - m.filesz) as usize);
    }
    block_va
}
