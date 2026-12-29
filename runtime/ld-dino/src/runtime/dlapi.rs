use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_crypto_pki::PkiError;

use crate::loader::DsoHandle;
use crate::reloc::RelocError;
use crate::sig_verify::DsoSigError;

use super::backend::LiveBackend;
use super::cabi::{
    cabi_dl_iterate_phdr, cabi_dladdr, cabi_dlclose, cabi_dlerror, cabi_dlopen, cabi_dlsym,
    cabi_run_main_inits, cabi_tls_get_addr,
};
use super::linker::LiveLinker;
use super::types::{
    DlInfoC, LiveLoadError, RTLD_DEFAULT_ADDR, RTLD_GLOBAL, RTLD_NEXT_ADDR, RTLD_NODELETE,
};

impl<B: LiveBackend> LiveLinker<B> {
    fn set_error(&mut self, msg: &str) {
        let mut buf = msg.as_bytes().to_vec();
        buf.push(0);
        self.last_error = Some(buf);
    }

    pub fn c_dlopen(&mut self, filename: Option<&str>, flags: i32) -> usize {
        self.c_dlopen_with_inits(filename, flags).0
    }

    pub fn c_dlopen_with_inits(&mut self, filename: Option<&str>, flags: i32) -> (usize, Vec<u64>) {
        self.last_error = None;
        let Some(name) = filename else {
            let Some(handle) = self
                .main_handle
                .or_else(|| self.global_scope.first().copied())
            else {
                return (0, Vec::new());
            };
            if let Some(dso) = self.dsos.get_mut(&handle) {
                dso.external_refcount += 1;
            }
            return (handle.0 as usize, Vec::new());
        };
        let global_vis = (flags & RTLD_GLOBAL) != 0;
        let nodelete = (flags & RTLD_NODELETE) != 0;

        if let Some(&existing) = self.by_name.get(name)
            && let Some(dso) = self.dsos.get_mut(&existing)
        {
            dso.external_refcount += 1;
            if nodelete {
                dso.rtld_nodelete = true;
            }
            if global_vis {
                dso.global_visible = true;
                if !self.global_scope.contains(&existing) {
                    self.global_scope.push(existing);
                }
            }
            return (existing.0 as usize, Vec::new());
        }

        let mut visiting = Vec::new();
        let mut pending = Vec::new();
        match self.map_dso_recursive(name, global_vis, &mut visiting, &mut pending) {
            Ok(root) => {
                if let Err(e) = self.relocate_handles(&pending) {
                    self.set_error(match e {
                        LiveLoadError::Reloc(RelocError::UnresolvedSymbol(_)) => {
                            "ld-dino: unresolved symbol during dlopen"
                        }
                        _ => "ld-dino: relocation failed during dlopen",
                    });
                    return (0, Vec::new());
                }
                if let Some(dso) = self.dsos.get_mut(&root) {
                    dso.external_refcount += 1;
                    if nodelete {
                        dso.rtld_nodelete = true;
                    }
                }
                let mut init_addrs = Vec::new();
                for h in pending {
                    self.init_order.push(h);
                    if let Some(dso) = self.dsos.get_mut(&h)
                        && !dso.init_executed
                    {
                        dso.init_executed = true;
                        init_addrs.extend_from_slice(&dso.init_addrs);
                    }
                }
                (root.0 as usize, init_addrs)
            }
            Err(LiveLoadError::NotFound(_)) => {
                self.set_error("ld-dino: shared object not found");
                (0, Vec::new())
            }
            Err(LiveLoadError::ConsentPending(_)) => {
                self.set_error("ld-dino: shared object access awaiting user consent (EAGAIN)");
                (0, Vec::new())
            }
            Err(LiveLoadError::PermissionDenied { .. }) => {
                self.set_error("ld-dino: shared object access denied by sandbox (EPERM/EACCES)");
                (0, Vec::new())
            }
            Err(LiveLoadError::WxViolation(_)) => {
                self.set_error("ld-dino: W^X segment violation");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(DsoSigError::MissingSignature)) => {
                self.set_error("ld-dino: unsigned DSO rejected by signature policy");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(DsoSigError::Tier4TlsForbidden)) => {
                self.set_error("ld-dino: Tier-4 TLS certificate forbidden for DSO signing");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(DsoSigError::TierViolation { .. })) => {
                self.set_error("ld-dino: trust tier isolation violation");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(DsoSigError::CrossPublisherViolation { .. })) => {
                self.set_error("ld-dino: Tier-3 cross-publisher DSO rejected");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(DsoSigError::Pki(
                PkiError::CertificateRevoked { .. },
            ))) => {
                self.set_error("ld-dino: certificate revoked by CRL");
                (0, Vec::new())
            }
            Err(LiveLoadError::Signature(_)) => {
                self.set_error("ld-dino: .dinoforge.sig verification failed");
                (0, Vec::new())
            }
            Err(_) => {
                self.set_error("ld-dino: dlopen failed");
                (0, Vec::new())
            }
        }
    }

    pub(crate) fn lookup_rtld_builtin(symbol: &str) -> Option<u64> {
        match symbol {
            "dlopen" => Some(cabi_dlopen as *const () as usize as u64),
            "dlsym" => Some(cabi_dlsym as *const () as usize as u64),
            "dlclose" => Some(cabi_dlclose as *const () as usize as u64),
            "dlerror" => Some(cabi_dlerror as *const () as usize as u64),
            "dladdr" => Some(cabi_dladdr as *const () as usize as u64),
            "__tls_get_addr" => Some(cabi_tls_get_addr as *const () as usize as u64),
            "dl_iterate_phdr" => Some(cabi_dl_iterate_phdr as *const () as usize as u64),
            "__ld_dino_run_main_inits" => Some(cabi_run_main_inits as *const () as usize as u64),
            _ => None,
        }
    }

    pub fn c_dlsym(&mut self, handle_raw: usize, symbol: &str) -> u64 {
        self.last_error = None;
        if handle_raw == RTLD_DEFAULT_ADDR {
            let scope = self.global_scope.clone();
            if let Some(addr) = self.lookup_symbol_in_scope(symbol, &scope) {
                return addr;
            }
            if let Some(addr) = Self::lookup_rtld_builtin(symbol) {
                return addr;
            }
            self.set_error("ld-dino: symbol not found in global scope");
            return 0;
        }
        if handle_raw == RTLD_NEXT_ADDR {
            let scope: Vec<DsoHandle> = self.global_scope.iter().skip(1).copied().collect();
            if let Some(addr) = self.lookup_symbol_in_scope(symbol, &scope) {
                return addr;
            }
            if let Some(addr) = Self::lookup_rtld_builtin(symbol) {
                return addr;
            }
            self.set_error("ld-dino: symbol not found via RTLD_NEXT");
            return 0;
        }

        let handle = DsoHandle(handle_raw as u32);
        if !self.dsos.contains_key(&handle) {
            self.set_error("ld-dino: invalid DSO handle in dlsym");
            return 0;
        }

        let mut queue = VecDeque::new();
        let mut visited = Vec::new();
        queue.push_back(handle);
        visited.push(handle);
        let mut closure = Vec::new();
        while let Some(cur) = queue.pop_front() {
            closure.push(cur);
            if let Some(dso) = self.dsos.get(&cur) {
                for &dep in &dso.dependencies {
                    if !visited.contains(&dep) {
                        visited.push(dep);
                        queue.push_back(dep);
                    }
                }
            }
        }

        if let Some(addr) = self.lookup_symbol_in_scope(symbol, &closure) {
            addr
        } else if self.by_name.get("ld-dino.so").copied() == Some(handle)
            && let Some(addr) = Self::lookup_rtld_builtin(symbol)
        {
            addr
        } else {
            self.set_error("ld-dino: symbol not found");
            0
        }
    }

    pub fn c_dlclose(&mut self, handle_raw: usize) -> i32 {
        self.last_error = None;
        let handle = DsoHandle(handle_raw as u32);
        {
            let Some(dso) = self.dsos.get_mut(&handle) else {
                self.set_error("ld-dino: invalid handle in dlclose");
                return -1;
            };
            if dso.external_refcount == 0 {
                self.set_error("ld-dino: dlclose on unreferenced handle");
                return -1;
            }
            dso.external_refcount -= 1;
        }

        let mut queue = VecDeque::new();
        queue.push_back(handle);
        while let Some(cand) = queue.pop_front() {
            let unload = self
                .dsos
                .get(&cand)
                .is_some_and(|d| d.total_refcount() == 0 && !d.rtld_nodelete);
            if !unload {
                continue;
            }
            if let Some(removed) = self.dsos.remove(&cand) {
                self.by_name.retain(|_, &mut h| h != cand);
                self.global_scope.retain(|&h| h != cand);
                self.init_order.retain(|&h| h != cand);
                self.dlpi_subs += 1;
                self.metrics.dsos_unloaded += 1;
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
        0
    }

    pub fn c_dlerror(&mut self) -> *const u8 {
        match self.last_error.as_ref() {
            Some(buf) => buf.as_ptr(),
            None => core::ptr::null(),
        }
    }

    pub fn c_dladdr(&mut self, addr: u64) -> Option<DlInfoC> {
        let mut target_handle = None;
        for (&h, dso) in &self.dsos {
            if addr >= dso.load_base && addr < dso.load_base.saturating_add(dso.mapped_size) {
                target_handle = Some(h);
                break;
            }
        }
        let h = target_handle?;
        let dso = self.dsos.get_mut(&h)?;
        let fname_ptr = dso.soname_cstr.as_ptr();
        let fbase_ptr = dso.load_base as usize as *mut u8;
        let link_addr = addr.wrapping_sub(dso.load_bias);

        let found_sym = dso
            .gnu_hash
            .as_ref()
            .and_then(|gh| gh.find_nearest_symbol(link_addr))
            .map(|(name, v)| (String::from(name), dso.load_bias.wrapping_add(v)));

        let (sname_ptr, saddr_ptr) = if let Some((sname, saddr)) = found_sym {
            let mut cbytes = sname.into_bytes();
            cbytes.push(0);
            dso.dladdr_name_cache.push(cbytes);
            let p = dso.dladdr_name_cache.last().unwrap().as_ptr();
            (p, saddr as usize as *mut u8)
        } else {
            (core::ptr::null(), core::ptr::null_mut())
        };

        Some(DlInfoC {
            dli_fname: fname_ptr,
            dli_fbase: fbase_ptr,
            dli_sname: sname_ptr,
            dli_saddr: saddr_ptr,
        })
    }
}
