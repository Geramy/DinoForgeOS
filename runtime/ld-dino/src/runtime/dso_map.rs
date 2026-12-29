use alloc::string::String;
use alloc::vec::Vec;

use runtime_abi::syscall::{Errno, MAP_ANON, MAP_FIXED, MAP_PRIVATE, PROT_R, PROT_W, PROT_X};

use crate::auxv::candidate_dso_paths;
use crate::elf64::{
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELFMAG, ET_DYN, ET_EXEC, EV_CURRENT,
    Elf64Error, Elf64Machine, Elf64Phdr, PAGE_SIZE, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_RELRO,
    PT_LOAD, PT_PHDR, PT_TLS, align_down, align_up, read_u16_le, read_u32_le, read_u64_le,
};
use crate::loader::DsoHandle;
use crate::reloc::RelroRange;
use crate::sig_verify::{DsoAttestation, DsoSigError, verify_elf64_dso_stream};

use super::backend::LiveBackend;
use super::linker::LiveLinker;
use super::types::{LIVE_DSO_GUARD, LiveDso, LiveLoadError};

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn map_dso_recursive(
        &mut self,
        soname: &str,
        global_visible: bool,
        visiting: &mut Vec<String>,
        pending: &mut Vec<DsoHandle>,
    ) -> Result<DsoHandle, LiveLoadError> {
        if let Some(&existing) = self.by_name.get(soname) {
            if global_visible && let Some(d) = self.dsos.get_mut(&existing) {
                d.global_visible = true;
            }
            return Ok(existing);
        }

        let candidates = candidate_dso_paths(soname, &self.search_dirs);
        let mut opened: Option<(String, u32, Vec<u8>)> = None;
        let mut access_err: Option<(String, isize)> = None;
        for cand in candidates {
            match self.backend.open_and_read_header(&cand, 16384) {
                Ok((cap, hdr)) => {
                    opened = Some((cand, cap, hdr));
                    break;
                }
                Err(rc)
                    if rc == Errno::Again as isize
                        || rc == Errno::Perm as isize
                        || rc == -13 =>
                {
                    if access_err.is_none() {
                        access_err = Some((cand, rc));
                    }
                }
                Err(_) => {}
            }
        }
        let Some((resolved_path, file_cap, hdr_bytes)) = opened else {
            if let Some((path, rc)) = access_err {
                if rc == Errno::Again as isize {
                    return Err(LiveLoadError::ConsentPending(path));
                }
                return Err(LiveLoadError::PermissionDenied { path, errno: rc });
            }
            return Err(LiveLoadError::NotFound(String::from(soname)));
        };

        let map_res = self.map_opened_dso(
            soname,
            &resolved_path,
            file_cap,
            &hdr_bytes,
            global_visible,
            visiting,
            pending,
        );
        self.backend.close_cap(file_cap);
        map_res
    }

    #[allow(clippy::too_many_arguments)]
    fn map_opened_dso(
        &mut self,
        soname: &str,
        resolved_path: &str,
        file_cap: u32,
        hdr_bytes: &[u8],
        global_visible: bool,
        visiting: &mut Vec<String>,
        pending: &mut Vec<DsoHandle>,
    ) -> Result<DsoHandle, LiveLoadError> {
        if hdr_bytes.len() < ELF64_EHDR_SIZE {
            return Err(LiveLoadError::Elf(Elf64Error::Truncated));
        }
        if hdr_bytes[0..4] != ELFMAG
            || hdr_bytes[4] != ELFCLASS64
            || hdr_bytes[5] != ELFDATA2LSB
            || hdr_bytes[6] != EV_CURRENT
        {
            return Err(LiveLoadError::Elf(Elf64Error::UnsupportedFormat));
        }
        let e_type = read_u16_le(hdr_bytes, 16).ok_or(Elf64Error::Truncated)?;
        if e_type != ET_DYN && e_type != ET_EXEC {
            return Err(LiveLoadError::Elf(Elf64Error::UnsupportedType(e_type)));
        }
        let raw_machine = read_u16_le(hdr_bytes, 18).ok_or(Elf64Error::Truncated)?;
        let dso_machine =
            Elf64Machine::from_raw(raw_machine).ok_or(Elf64Error::UnsupportedMachine(raw_machine))?;
        if let Some(expected) = self.machine {
            if expected != dso_machine {
                return Err(LiveLoadError::MachineMismatch {
                    expected,
                    found: dso_machine,
                });
            }
        } else {
            self.machine = Some(dso_machine);
        }

        let attestation = if self.sig_config.enabled {
            let file_len = self
                .backend
                .cap_file_len(file_cap)
                .map_err(|rc| LiveLoadError::Signature(DsoSigError::IoError(rc)))?;
            let sig_cfg = self.sig_config.clone();
            let backend = &mut self.backend;
            verify_elf64_dso_stream(
                file_len,
                hdr_bytes,
                |off, out| backend.read_cap_range(file_cap, off, out),
                &sig_cfg,
            )?
        } else {
            DsoAttestation::unsigned_dev()
        };

        let e_phoff = read_u64_le(hdr_bytes, 32).ok_or(Elf64Error::Truncated)?;
        let e_phentsize = read_u16_le(hdr_bytes, 54).ok_or(Elf64Error::Truncated)? as usize;
        let e_phnum = read_u16_le(hdr_bytes, 56).ok_or(Elf64Error::Truncated)? as usize;
        if e_phnum == 0 || e_phentsize < ELF64_PHDR_SIZE {
            return Err(LiveLoadError::Elf(Elf64Error::InvalidProgramHeaderTable));
        }
        let ph_end = (e_phoff as usize)
            .checked_add(e_phnum.checked_mul(e_phentsize).ok_or(Elf64Error::Overflow)?)
            .ok_or(Elf64Error::Overflow)?;
        if ph_end > hdr_bytes.len() {
            return Err(LiveLoadError::Elf(Elf64Error::InvalidProgramHeaderTable));
        }

        let mut load_phdrs = Vec::new();
        let mut pt_phdr_vaddr: Option<u64> = None;
        let mut dyn_phdr: Option<Elf64Phdr> = None;
        let mut relro_phdr: Option<Elf64Phdr> = None;
        let mut tls_phdr: Option<Elf64Phdr> = None;
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;

        for i in 0..e_phnum {
            let off = e_phoff as usize + i * e_phentsize;
            let s = &hdr_bytes[off..off + ELF64_PHDR_SIZE];
            let ph = Elf64Phdr {
                p_type: read_u32_le(s, 0).ok_or(Elf64Error::Truncated)?,
                p_flags: read_u32_le(s, 4).ok_or(Elf64Error::Truncated)?,
                p_offset: read_u64_le(s, 8).ok_or(Elf64Error::Truncated)?,
                p_vaddr: read_u64_le(s, 16).ok_or(Elf64Error::Truncated)?,
                p_paddr: read_u64_le(s, 24).ok_or(Elf64Error::Truncated)?,
                p_filesz: read_u64_le(s, 32).ok_or(Elf64Error::Truncated)?,
                p_memsz: read_u64_le(s, 40).ok_or(Elf64Error::Truncated)?,
                p_align: read_u64_le(s, 48).ok_or(Elf64Error::Truncated)?,
            };
            match ph.p_type {
                PT_LOAD if ph.p_memsz > 0 => {
                    if ph.violates_wx() {
                        return Err(LiveLoadError::WxViolation(String::from(soname)));
                    }
                    if ph.p_filesz > ph.p_memsz {
                        return Err(LiveLoadError::Elf(Elf64Error::InvalidLoadSegment));
                    }
                    let seg_start = align_down(ph.p_vaddr, PAGE_SIZE);
                    let seg_end = align_up(
                        ph.vaddr_end().ok_or(Elf64Error::Overflow)?,
                        PAGE_SIZE,
                    )
                    .ok_or(Elf64Error::Overflow)?;
                    min_vaddr = min_vaddr.min(seg_start);
                    max_vaddr = max_vaddr.max(seg_end);
                    load_phdrs.push(ph);
                }
                PT_PHDR => pt_phdr_vaddr = Some(ph.p_vaddr),
                PT_DYNAMIC => dyn_phdr = Some(ph),
                PT_GNU_RELRO => relro_phdr = Some(ph),
                PT_TLS => tls_phdr = Some(ph),
                _ => {}
            }
        }
        if load_phdrs.is_empty() || min_vaddr == u64::MAX {
            return Err(LiveLoadError::Elf(Elf64Error::NoLoadSegments));
        }

        let mapped_size = max_vaddr.saturating_sub(min_vaddr);
        let load_base = self.next_load_addr;
        self.next_load_addr = align_up(
            load_base
                .checked_add(mapped_size)
                .and_then(|v| v.checked_add(LIVE_DSO_GUARD))
                .ok_or(LiveLoadError::AddressSpaceExhausted)?,
            PAGE_SIZE,
        )
        .ok_or(LiveLoadError::AddressSpaceExhausted)?;
        let load_bias = load_base.wrapping_sub(min_vaddr);

        for ph in &load_phdrs {
            let seg_start = align_down(ph.p_vaddr, PAGE_SIZE);
            let seg_end = align_up(ph.p_vaddr + ph.p_memsz, PAGE_SIZE)
                .ok_or(LiveLoadError::AddressSpaceExhausted)?;
            let seg_len = seg_end - seg_start;
            let page_delta = ph.p_vaddr - seg_start;
            let file_off_aligned = align_down(ph.p_offset, PAGE_SIZE);
            let file_span_len = align_up(page_delta + ph.p_filesz, PAGE_SIZE).unwrap_or(0);

            let mut prot = 0u32;
            if (ph.p_flags & PF_R) != 0 {
                prot |= PROT_R;
            }
            if (ph.p_flags & PF_W) != 0 {
                prot |= PROT_W;
            }
            if (ph.p_flags & PF_X) != 0 {
                prot |= PROT_X;
            }
            if prot == 0 {
                prot = PROT_R;
            }

            let target_va = load_bias.wrapping_add(seg_start);
            if ph.is_read_only_shareable() {
                let map_len = seg_len.max(PAGE_SIZE);
                self.backend
                    .map_file_segment(file_cap, file_off_aligned, map_len, prot, target_va)
                    .map_err(LiveLoadError::SyscallFailed)?;
                let pages = map_len / PAGE_SIZE;
                self.metrics.shared_ro_pages_mapped += pages;
                if seg_len > 256 * 1024 {
                    self.metrics.demand_ro_pages_reserved += pages;
                }
            } else {
                if file_span_len > 0 {
                    self.backend
                        .map_file_segment(
                            file_cap,
                            file_off_aligned,
                            file_span_len,
                            prot,
                            target_va,
                        )
                        .map_err(LiveLoadError::SyscallFailed)?;
                    let file_end_va = target_va + page_delta + ph.p_filesz;
                    let aligned_file_end_va = target_va + file_span_len;
                    if aligned_file_end_va > file_end_va {
                        let tail = (aligned_file_end_va - file_end_va) as usize;
                        let _ = self.backend.zero_mem(file_end_va, tail);
                    }
                }
                if seg_len > file_span_len {
                    let bss_va = target_va + file_span_len;
                    let bss_len = seg_len - file_span_len;
                    self.backend
                        .mmap_anon(bss_va, bss_len, prot, MAP_PRIVATE | MAP_ANON | MAP_FIXED)
                        .map_err(LiveLoadError::SyscallFailed)?;
                }
            }
        }

        let dyn_sec = if let Some(dp) = dyn_phdr {
            self.parse_dynamic_in_memory(load_bias.wrapping_add(dp.p_vaddr), dp.p_memsz, load_bias)?
        } else {
            return Err(LiveLoadError::Elf(Elf64Error::MissingDynamicSegment));
        };
        let gnu_hash = self.parse_gnu_hash_in_memory(&dyn_sec, load_bias)?;
        let tls_module = tls_phdr.map(|ph| self.alloc_tls_module(dso_machine, load_bias, ph));
        let relro_range = relro_phdr
            .map(|ph| RelroRange::from_phdr(ph, load_bias))
            .transpose()?;

        let phdr_ptr = if let Some(pv) = pt_phdr_vaddr {
            load_bias.wrapping_add(pv)
        } else if let Some(seg) = load_phdrs
            .iter()
            .find(|p| e_phoff >= p.p_offset && e_phoff < p.p_offset.saturating_add(p.p_filesz))
        {
            load_bias.wrapping_add(seg.p_vaddr + (e_phoff - seg.p_offset))
        } else {
            load_base.wrapping_add(e_phoff)
        };

        let handle = DsoHandle(self.next_handle);
        self.next_handle += 1;

        let canonical_name = dyn_sec
            .soname
            .clone()
            .unwrap_or_else(|| String::from(soname));
        let mut soname_cstr = resolved_path.as_bytes().to_vec();
        soname_cstr.push(0);

        let dso = LiveDso {
            handle,
            soname: canonical_name.clone(),
            path: String::from(resolved_path),
            soname_cstr,
            machine: dso_machine,
            load_base,
            load_bias,
            mapped_size,
            phdr_ptr,
            phnum: e_phnum as u16,
            external_refcount: 0,
            dependent_refcount: 0,
            global_visible,
            dependencies: Vec::new(),
            dyn_sec: dyn_sec.clone(),
            gnu_hash,
            relro_range,
            relro_locked: false,
            is_main_exec: false,
            init_executed: false,
            rtld_nodelete: false,
            tls_module,
            attestation,
            preinit_addrs: Vec::new(),
            init_addrs: Vec::new(),
            fini_addrs: Vec::new(),
            dladdr_name_cache: Vec::new(),
        };

        self.by_name.insert(String::from(soname), handle);
        self.by_name.insert(canonical_name, handle);
        self.by_name.insert(String::from(resolved_path), handle);
        self.dsos.insert(handle, dso);
        if global_visible {
            self.global_scope.push(handle);
        }
        self.dlpi_adds += 1;
        self.metrics.dsos_loaded += 1;

        visiting.push(String::from(soname));
        let mut dep_handles = Vec::with_capacity(dyn_sec.needed.len());
        for dep in &dyn_sec.needed {
            let dh = if visiting.iter().any(|v| v == dep) {
                *self
                    .by_name
                    .get(dep)
                    .ok_or_else(|| LiveLoadError::NotFound(dep.clone()))?
            } else {
                self.map_dso_recursive(dep, global_visible, visiting, pending)?
            };
            if dh != handle {
                if let Some(d) = self.dsos.get_mut(&dh) {
                    d.dependent_refcount += 1;
                }
                dep_handles.push(dh);
            }
        }
        visiting.pop();

        if let Some(d) = self.dsos.get_mut(&handle) {
            d.dependencies = dep_handles;
        }
        pending.push(handle);
        Ok(handle)
    }
}
