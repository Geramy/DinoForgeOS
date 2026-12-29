use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use runtime_abi::syscall::PROT_R;

use crate::elf64::{ELF64_RELA_SIZE, ELF64_RELR_SIZE, ELF64_SYM_SIZE, Elf64Machine, Elf64Rela, PAGE_SIZE};
use crate::loader::DsoHandle;
use crate::reloc::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT,
    R_AARCH64_NONE, R_AARCH64_RELATIVE, R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL,
    R_AARCH64_TLS_TPREL, R_AARCH64_TLSDESC, R_X86_64_64, R_X86_64_DTPMOD64, R_X86_64_DTPOFF64,
    R_X86_64_GLOB_DAT, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_NONE, R_X86_64_RELATIVE,
    R_X86_64_TPOFF64, RelocError,
};

use super::backend::LiveBackend;
use super::dyn_parse::normalize_dyn_ptr;
use super::linker::LiveLinker;
use super::types::{LiveLoadError, TlsDescDynamicArg};

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn relocate_handles(&mut self, handles: &[DsoHandle]) -> Result<(), LiveLoadError> {
        for &handle in handles {
            let (machine, load_bias, dyn_sec, relro_range, symbolic) = {
                let dso = self
                    .dsos
                    .get(&handle)
                    .ok_or(LiveLoadError::InvalidHandle)?;
                (
                    dso.machine,
                    dso.load_bias,
                    dso.dyn_sec.clone(),
                    dso.relro_range,
                    dso.dyn_sec.symbolic,
                )
            };

            let mut local_closure = Vec::new();
            let mut queue = VecDeque::new();
            queue.push_back(handle);
            while let Some(cur) = queue.pop_front() {
                if !local_closure.contains(&cur) {
                    local_closure.push(cur);
                    if let Some(dso) = self.dsos.get(&cur) {
                        for &dep in &dso.dependencies {
                            if !local_closure.contains(&dep) {
                                queue.push_back(dep);
                            }
                        }
                    }
                }
            }

            let mut search_order = Vec::with_capacity(self.global_scope.len() + local_closure.len());
            if symbolic {
                search_order.push(handle);
            }
            for &h in &self.global_scope {
                if !search_order.contains(&h) {
                    search_order.push(h);
                }
            }
            for h in local_closure {
                if !search_order.contains(&h) {
                    search_order.push(h);
                }
            }

            if let Some(relr_vaddr) = dyn_sec.relr
                && dyn_sec.relrsz > 0
            {
                if dyn_sec.relrent != ELF64_RELR_SIZE as u64
                    || !dyn_sec.relrsz.is_multiple_of(ELF64_RELR_SIZE as u64)
                {
                    return Err(RelocError::InvalidRelrTable.into());
                }
                let relr_va = normalize_dyn_ptr(relr_vaddr, load_bias);
                let relr_bytes = self
                    .backend
                    .read_mem_bytes(relr_va, dyn_sec.relrsz as usize)
                    .ok_or(RelocError::InvalidRelrTable)?;
                let (chunks, _) = relr_bytes.as_chunks::<ELF64_RELR_SIZE>();
                let mut where_addr: Option<u64> = None;
                for chunk in chunks {
                    let entry = u64::from_le_bytes(*chunk);
                    if (entry & 1) == 0 {
                        let slot = load_bias.wrapping_add(entry);
                        let cur = self
                            .backend
                            .read_mem_u64(slot)
                            .ok_or(RelocError::OutOfBoundsTarget(entry))?;
                        self.backend.write_mem_u64(slot, cur.wrapping_add(load_bias));
                        self.metrics.relr_relocations += 1;
                        where_addr = Some(entry.wrapping_add(8));
                    } else {
                        let base = where_addr.ok_or(RelocError::InvalidRelrTable)?;
                        let mut bitmap = entry >> 1;
                        while bitmap != 0 {
                            let bit = bitmap.trailing_zeros() as u64;
                            let slot_off = base + bit * 8;
                            let slot = load_bias.wrapping_add(slot_off);
                            let cur = self
                                .backend
                                .read_mem_u64(slot)
                                .ok_or(RelocError::OutOfBoundsTarget(slot_off))?;
                            self.backend.write_mem_u64(slot, cur.wrapping_add(load_bias));
                            self.metrics.relr_relocations += 1;
                            bitmap &= bitmap - 1;
                        }
                        where_addr = Some(base.wrapping_add(63 * 8));
                    }
                }
            }

            if let Some(rela_vaddr) = dyn_sec.rela
                && dyn_sec.relasz > 0
            {
                let applied = self.apply_live_rela_table(
                    handle,
                    machine,
                    load_bias,
                    &dyn_sec,
                    &search_order,
                    rela_vaddr,
                    dyn_sec.relasz,
                    dyn_sec.relaent,
                )?;
                self.metrics.rela_relocations += applied;
            }
            if let Some(jmprel_vaddr) = dyn_sec.jmprel
                && dyn_sec.pltrelsz > 0
            {
                let applied = self.apply_live_rela_table(
                    handle,
                    machine,
                    load_bias,
                    &dyn_sec,
                    &search_order,
                    jmprel_vaddr,
                    dyn_sec.pltrelsz,
                    ELF64_RELA_SIZE as u64,
                )?;
                self.metrics.jmprel_relocations += applied;
            }

            if let Some(relro) = relro_range {
                let pages = relro.page_count();
                if pages > 0 {
                    let byte_len = pages * PAGE_SIZE;
                    self.backend
                        .protect_va(relro.page_start, byte_len, PROT_R)
                        .map_err(LiveLoadError::SyscallFailed)?;
                    self.metrics.relro_pages_locked += pages;
                }
                if let Some(dso) = self.dsos.get_mut(&handle) {
                    dso.relro_locked = true;
                }
            }

            let mut preinit_addrs = Vec::new();
            if let Some(arr) = dyn_sec.preinit_array {
                let count = dyn_sec.preinit_arraysz / 8;
                for i in 0..count {
                    if let Some(fn_va) = self
                        .backend
                        .read_mem_u64(load_bias.wrapping_add(arr + i * 8))
                        && fn_va != 0
                        && fn_va != u64::MAX
                    {
                        preinit_addrs.push(fn_va);
                    }
                }
            }
            let mut init_addrs = Vec::new();
            if let Some(init) = dyn_sec.init {
                init_addrs.push(load_bias.wrapping_add(init));
            }
            if let Some(arr) = dyn_sec.init_array {
                let count = dyn_sec.init_arraysz / 8;
                for i in 0..count {
                    if let Some(fn_va) = self
                        .backend
                        .read_mem_u64(load_bias.wrapping_add(arr + i * 8))
                        && fn_va != 0
                        && fn_va != u64::MAX
                    {
                        init_addrs.push(fn_va);
                    }
                }
            }
            let mut fini_addrs = Vec::new();
            if let Some(arr) = dyn_sec.fini_array {
                let count = dyn_sec.fini_arraysz / 8;
                for i in (0..count).rev() {
                    if let Some(fn_va) = self
                        .backend
                        .read_mem_u64(load_bias.wrapping_add(arr + i * 8))
                        && fn_va != 0
                        && fn_va != u64::MAX
                    {
                        fini_addrs.push(fn_va);
                    }
                }
            }
            if let Some(fini) = dyn_sec.fini {
                fini_addrs.push(load_bias.wrapping_add(fini));
            }

            if let Some(dso) = self.dsos.get_mut(&handle) {
                dso.preinit_addrs = preinit_addrs;
                dso.init_addrs = init_addrs;
                dso.fini_addrs = fini_addrs;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_live_rela_table(
        &mut self,
        self_handle: DsoHandle,
        machine: Elf64Machine,
        load_bias: u64,
        dyn_sec: &crate::elf64::DynamicSection,
        search_order: &[DsoHandle],
        table_vaddr: u64,
        table_size: u64,
        entry_size: u64,
    ) -> Result<u64, LiveLoadError> {
        if entry_size < ELF64_RELA_SIZE as u64 || !table_size.is_multiple_of(entry_size) {
            return Err(RelocError::InvalidRelaTable.into());
        }
        let table_va = normalize_dyn_ptr(table_vaddr, load_bias);
        let table_bytes = self
            .backend
            .read_mem_bytes(table_va, table_size as usize)
            .ok_or(RelocError::InvalidRelaTable)?;

        let symtab_va = dyn_sec.symtab.map(|v| normalize_dyn_ptr(v, load_bias));
        let strtab_va = dyn_sec.strtab.map(|v| normalize_dyn_ptr(v, load_bias));
        let syment = dyn_sec.syment.max(ELF64_SYM_SIZE as u64);

        let mut applied = 0u64;
        let mut cursor = 0usize;
        let stride = entry_size as usize;
        while cursor < table_bytes.len() {
            let rela = Elf64Rela::parse(&table_bytes[cursor..cursor + ELF64_RELA_SIZE])
                .ok_or(RelocError::InvalidRelaTable)?;
            cursor += stride;

            let r_type = rela.reloc_type();
            let slot = load_bias.wrapping_add(rela.r_offset);

            match (machine, r_type) {
                (Elf64Machine::AArch64, R_AARCH64_NONE) | (Elf64Machine::X86_64, R_X86_64_NONE) => {}
                (Elf64Machine::AArch64, R_AARCH64_RELATIVE)
                | (Elf64Machine::X86_64, R_X86_64_RELATIVE)
                | (Elf64Machine::AArch64, R_AARCH64_IRELATIVE)
                | (Elf64Machine::X86_64, R_X86_64_IRELATIVE) => {
                    let val = load_bias.wrapping_add_signed(rela.r_addend);
                    self.backend.write_mem_u64(slot, val);
                }
                (Elf64Machine::AArch64, R_AARCH64_ABS64)
                | (Elf64Machine::AArch64, R_AARCH64_GLOB_DAT)
                | (Elf64Machine::AArch64, R_AARCH64_JUMP_SLOT)
                | (Elf64Machine::X86_64, R_X86_64_64) => {
                    let sym_addr = self.resolve_rela_sym_addr(
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    let val = sym_addr.wrapping_add_signed(rela.r_addend);
                    self.backend.write_mem_u64(slot, val);
                }
                (Elf64Machine::X86_64, R_X86_64_GLOB_DAT)
                | (Elf64Machine::X86_64, R_X86_64_JUMP_SLOT) => {
                    let sym_addr = self.resolve_rela_sym_addr(
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    self.backend.write_mem_u64(slot, sym_addr);
                }
                (Elf64Machine::AArch64, R_AARCH64_TLS_DTPMOD)
                | (Elf64Machine::X86_64, R_X86_64_DTPMOD64) => {
                    let tls = self.resolve_rela_tls_binding(
                        self_handle,
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    self.backend.write_mem_u64(slot, tls.mod_id);
                    self.metrics.tls_relocations += 1;
                }
                (Elf64Machine::AArch64, R_AARCH64_TLS_DTPREL)
                | (Elf64Machine::X86_64, R_X86_64_DTPOFF64) => {
                    let tls = self.resolve_rela_tls_binding(
                        self_handle,
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    let val = tls.sym_offset.wrapping_add_signed(rela.r_addend);
                    self.backend.write_mem_u64(slot, val);
                    self.metrics.tls_relocations += 1;
                }
                (Elf64Machine::AArch64, R_AARCH64_TLS_TPREL)
                | (Elf64Machine::X86_64, R_X86_64_TPOFF64) => {
                    let tls = self.resolve_rela_tls_binding(
                        self_handle,
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    let base = (tls.static_tp_offset as u64).wrapping_add(tls.sym_offset);
                    let val = base.wrapping_add_signed(rela.r_addend);
                    self.backend.write_mem_u64(slot, val);
                    self.metrics.tls_relocations += 1;
                }
                (Elf64Machine::AArch64, R_AARCH64_TLSDESC) => {
                    let tls = self.resolve_rela_tls_binding(
                        self_handle,
                        symtab_va,
                        syment,
                        strtab_va,
                        rela.sym_index(),
                        search_order,
                    )?;
                    let (static_trampoline, dynamic_trampoline) =
                        self.backend.tlsdesc_trampolines();
                    if tls.mod_id == 0 {
                        self.backend.write_mem_u64(slot, static_trampoline);
                        self.backend.write_mem_u64(slot.wrapping_add(8), 0);
                    } else if self.is_static_tls_module(tls.mod_id) {
                        let tp_off = (tls.static_tp_offset as u64)
                            .wrapping_add(tls.sym_offset)
                            .wrapping_add_signed(rela.r_addend);
                        self.backend.write_mem_u64(slot, static_trampoline);
                        self.backend.write_mem_u64(slot.wrapping_add(8), tp_off);
                    } else {
                        let offset = tls.sym_offset.wrapping_add_signed(rela.r_addend);
                        let boxed = Box::new(TlsDescDynamicArg {
                            mod_id: tls.mod_id,
                            offset,
                        });
                        let arg_ptr = (&*boxed as *const TlsDescDynamicArg) as usize as u64;
                        self.tlsdesc_dyn_args.push(boxed);
                        self.backend.write_mem_u64(slot, dynamic_trampoline);
                        self.backend.write_mem_u64(slot.wrapping_add(8), arg_ptr);
                    }
                    self.metrics.tls_relocations += 1;
                }
                _ => return Err(RelocError::UnsupportedRelocType { machine, r_type }.into()),
            }
            applied += 1;
        }
        Ok(applied)
    }
}
