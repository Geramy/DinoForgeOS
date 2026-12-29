use alloc::string::String;
use alloc::vec::Vec;

use runtime_abi::elf_sig::{ElfVerifyPolicy, TrustTier};
use runtime_abi::syscall::PROT_R;

use crate::auxv::{SysvStackView, build_search_paths};
use crate::elf64::{
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFMAG, Elf64Machine, Elf64Phdr, PAGE_SIZE, PT_DYNAMIC,
    PT_GNU_RELRO, PT_LOAD, PT_PHDR, PT_TLS, align_down, align_up, read_u16_le, read_u32_le,
    read_u64_le,
};
use crate::loader::DsoHandle;
use crate::reloc::RelroRange;
use crate::sig_verify::DsoAttestation;

use super::backend::LiveBackend;
use super::dyn_parse::empty_dynamic_section;
use super::linker::LiveLinker;
use super::types::{LiveDso, LiveLoadError};

impl<B: LiveBackend> LiveLinker<B> {
    pub(crate) fn register_main_from_auxv(
        &mut self,
        exec_name: &str,
        stack: &SysvStackView,
        machine: Elf64Machine,
    ) -> Result<DsoHandle, LiveLoadError> {
        let auxv = &stack.auxv;
        let phent = (auxv.phent as usize).max(ELF64_PHDR_SIZE);
        let phnum = auxv.phnum as usize;
        let ph_bytes = self
            .backend
            .read_mem_bytes(auxv.phdr, phnum * phent)
            .ok_or(LiveLoadError::InvalidMainHeader)?;

        let mut phdrs = Vec::with_capacity(phnum);
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;
        let mut pt_phdr_vaddr: Option<u64> = None;
        let mut dyn_phdr: Option<Elf64Phdr> = None;
        let mut relro_phdr: Option<Elf64Phdr> = None;
        let mut tls_phdr: Option<Elf64Phdr> = None;

        for i in 0..phnum {
            let slice = &ph_bytes[i * phent..i * phent + ELF64_PHDR_SIZE];
            let ph = Elf64Phdr {
                p_type: read_u32_le(slice, 0).unwrap_or(0),
                p_flags: read_u32_le(slice, 4).unwrap_or(0),
                p_offset: read_u64_le(slice, 8).unwrap_or(0),
                p_vaddr: read_u64_le(slice, 16).unwrap_or(0),
                p_paddr: read_u64_le(slice, 24).unwrap_or(0),
                p_filesz: read_u64_le(slice, 32).unwrap_or(0),
                p_memsz: read_u64_le(slice, 40).unwrap_or(0),
                p_align: read_u64_le(slice, 48).unwrap_or(1),
            };
            match ph.p_type {
                PT_LOAD if ph.p_memsz > 0 => {
                    let s = align_down(ph.p_vaddr, PAGE_SIZE);
                    let e = align_up(ph.p_vaddr.saturating_add(ph.p_memsz), PAGE_SIZE)
                        .ok_or(LiveLoadError::InvalidMainHeader)?;
                    min_vaddr = min_vaddr.min(s);
                    max_vaddr = max_vaddr.max(e);
                }
                PT_PHDR => pt_phdr_vaddr = Some(ph.p_vaddr),
                PT_DYNAMIC => dyn_phdr = Some(ph),
                PT_GNU_RELRO => relro_phdr = Some(ph),
                PT_TLS => tls_phdr = Some(ph),
                _ => {}
            }
            phdrs.push(ph);
        }

        if min_vaddr == u64::MAX {
            return Err(LiveLoadError::InvalidMainHeader);
        }

        let load_bias = if let Some(pv) = pt_phdr_vaddr {
            auxv.phdr.wrapping_sub(pv)
        } else if min_vaddr == 0 {
            align_down(auxv.phdr, PAGE_SIZE)
        } else {
            0
        };
        let load_base = load_bias.wrapping_add(min_vaddr);
        let mapped_size = max_vaddr.saturating_sub(min_vaddr);

        let dyn_sec = if let Some(dp) = dyn_phdr {
            self.parse_dynamic_in_memory(load_bias.wrapping_add(dp.p_vaddr), dp.p_memsz, load_bias)?
        } else {
            empty_dynamic_section()
        };

        self.search_dirs = build_search_paths(
            dyn_sec.runpath.as_deref(),
            dyn_sec.rpath.as_deref(),
            stack.ld_library_path(),
        );

        let gnu_hash = self.parse_gnu_hash_in_memory(&dyn_sec, load_bias)?;
        let tls_module = tls_phdr.map(|ph| self.alloc_tls_module(machine, load_bias, ph));
        let relro_range = relro_phdr
            .map(|ph| RelroRange::from_phdr(ph, load_bias))
            .transpose()?;

        let handle = DsoHandle(self.next_handle);
        self.next_handle += 1;

        let mut soname_cstr = exec_name.as_bytes().to_vec();
        soname_cstr.push(0);

        let dso = LiveDso {
            handle,
            soname: String::from(exec_name),
            path: String::from(exec_name),
            soname_cstr,
            machine,
            load_base,
            load_bias,
            mapped_size,
            phdr_ptr: auxv.phdr,
            phnum: auxv.phnum as u16,
            external_refcount: 1,
            dependent_refcount: 0,
            global_visible: true,
            dependencies: Vec::new(),
            dyn_sec,
            gnu_hash,
            relro_range,
            relro_locked: false,
            is_main_exec: true,
            init_executed: false,
            rtld_nodelete: true,
            tls_module,
            attestation: DsoAttestation {
                trust_tier: self.sig_config.process_tier,
                verified: self.sig_config.enabled
                    && self.sig_config.process_tier != TrustTier::UnlockedDevSandbox,
                publisher_cn: self.sig_config.process_publisher_cn.clone(),
                publisher_subject_der: self
                    .sig_config
                    .process_publisher_der
                    .clone()
                    .unwrap_or_default(),
            },
            preinit_addrs: Vec::new(),
            init_addrs: Vec::new(),
            fini_addrs: Vec::new(),
            dladdr_name_cache: Vec::new(),
        };

        self.main_handle = Some(handle);
        self.by_name.insert(String::from(exec_name), handle);
        self.dsos.insert(handle, dso);
        self.global_scope.push(handle);
        self.dlpi_adds += 1;
        self.metrics.dsos_loaded += 1;
        Ok(handle)
    }

    pub(crate) fn register_interp_from_base(
        &mut self,
        at_base: u64,
        machine: Elf64Machine,
    ) -> Result<(), LiveLoadError> {
        if let Some(&existing) = self.by_name.get("ld-dino.so")
            && self.dsos.contains_key(&existing)
        {
            return Ok(());
        }

        let ehdr = self
            .backend
            .read_mem_bytes(at_base, ELF64_EHDR_SIZE)
            .ok_or(LiveLoadError::InvalidMainHeader)?;
        if ehdr[0..4] != ELFMAG {
            return Ok(());
        }
        let e_phoff = read_u64_le(&ehdr, 32).unwrap_or(0);
        let e_phentsize = read_u16_le(&ehdr, 54).unwrap_or(0) as usize;
        let e_phnum = read_u16_le(&ehdr, 56).unwrap_or(0) as usize;
        if e_phnum == 0 || e_phentsize < ELF64_PHDR_SIZE {
            return Ok(());
        }
        let phs = self
            .backend
            .read_mem_bytes(at_base + e_phoff, e_phnum * e_phentsize)
            .ok_or(LiveLoadError::InvalidMainHeader)?;
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;
        let mut pt_phdr_vaddr: Option<u64> = None;
        let mut dyn_phdr: Option<Elf64Phdr> = None;
        let mut relro = None;
        for i in 0..e_phnum {
            let s = &phs[i * e_phentsize..i * e_phentsize + ELF64_PHDR_SIZE];
            let pt = read_u32_le(s, 0).unwrap_or(0);
            let pf = read_u32_le(s, 4).unwrap_or(0);
            let po = read_u64_le(s, 8).unwrap_or(0);
            let pv = read_u64_le(s, 16).unwrap_or(0);
            let pp = read_u64_le(s, 24).unwrap_or(0);
            let pfs = read_u64_le(s, 32).unwrap_or(0);
            let pm = read_u64_le(s, 40).unwrap_or(0);
            let pa = read_u64_le(s, 48).unwrap_or(1);
            let ph = Elf64Phdr {
                p_type: pt,
                p_flags: pf,
                p_offset: po,
                p_vaddr: pv,
                p_paddr: pp,
                p_filesz: pfs,
                p_memsz: pm,
                p_align: pa,
            };
            if pt == PT_LOAD && pm > 0 {
                min_va = min_va.min(align_down(pv, PAGE_SIZE));
                let seg_end = align_up(pv.saturating_add(pm), PAGE_SIZE).unwrap_or(pv);
                max_va = max_va.max(seg_end);
            } else if pt == PT_PHDR {
                pt_phdr_vaddr = Some(pv);
            } else if pt == PT_DYNAMIC {
                dyn_phdr = Some(ph);
            } else if pt == PT_GNU_RELRO {
                relro = Some(ph);
            }
        }
        if min_va == u64::MAX {
            return Ok(());
        }

        let load_bias = at_base.wrapping_sub(min_va);
        let mapped_size = max_va.saturating_sub(min_va);
        let phdr_ptr = match pt_phdr_vaddr {
            Some(pv) => load_bias.wrapping_add(pv),
            None => at_base.wrapping_add(e_phoff),
        };
        let mut relro_locked = false;
        let relro_range = if let Some(rp) = relro {
            let range = RelroRange::from_phdr(rp, load_bias)?;
            let pages = range.page_count();
            if pages > 0 {
                let _ = self.backend.protect_va(range.page_start, pages * PAGE_SIZE, PROT_R);
                relro_locked = true;
            }
            Some(range)
        } else {
            None
        };

        let dyn_sec = if let Some(dp) = dyn_phdr {
            self.parse_dynamic_in_memory(load_bias.wrapping_add(dp.p_vaddr), dp.p_memsz, load_bias)?
        } else {
            empty_dynamic_section()
        };
        let gnu_hash = self.parse_gnu_hash_in_memory(&dyn_sec, load_bias)?;
        let soname = dyn_sec
            .soname
            .clone()
            .unwrap_or_else(|| String::from("ld-dino.so"));
        let mut soname_cstr = soname.as_bytes().to_vec();
        soname_cstr.push(0);

        let handle = DsoHandle(self.next_handle);
        self.next_handle += 1;

        let dso = LiveDso {
            handle,
            soname: soname.clone(),
            path: String::from("/lib/ld-dino.so"),
            soname_cstr,
            machine,
            load_base: at_base,
            load_bias,
            mapped_size,
            phdr_ptr,
            phnum: e_phnum as u16,
            external_refcount: 1,
            dependent_refcount: 0,
            global_visible: true,
            dependencies: Vec::new(),
            dyn_sec,
            gnu_hash,
            relro_range,
            relro_locked,
            is_main_exec: false,
            init_executed: true,
            rtld_nodelete: true,
            tls_module: None,
            attestation: DsoAttestation {
                trust_tier: TrustTier::Tier0Kernel,
                verified: self.sig_config.enabled
                    && self.sig_config.policy == ElfVerifyPolicy::Enforcing,
                publisher_cn: None,
                publisher_subject_der: Vec::new(),
            },
            preinit_addrs: Vec::new(),
            init_addrs: Vec::new(),
            fini_addrs: Vec::new(),
            dladdr_name_cache: Vec::new(),
        };

        self.by_name.insert(String::from("ld-dino.so"), handle);
        self.by_name.insert(String::from("/lib/ld-dino.so"), handle);
        self.by_name.insert(soname, handle);
        self.dsos.insert(handle, dso);
        self.global_scope.push(handle);
        self.dlpi_adds += 1;
        Ok(())
    }
}
