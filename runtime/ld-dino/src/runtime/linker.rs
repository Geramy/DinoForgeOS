use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::auxv::{AuxvInfo, SysvStackView, build_search_paths};
use crate::elf64::{Elf64Machine, PAGE_SIZE, align_down};
use crate::loader::{DsoHandle, LoadMetrics, TlsModuleMeta};
use crate::sig_verify::{
    DsoAttestation, DsoSigError, DsoVerifyConfig, ElfVerifyPolicy, TrustTier,
    verify_elf64_dso_bytes,
};

use super::backend::LiveBackend;
use super::types::{
    BootstrapResult, LIVE_DSO_BASE, LiveDso, LiveLoadError, TlsDescDynamicArg,
};

/// Live in-process dynamic linker engine supporting `PT_INTERP` startup, `VmoMapFile` DSO
/// loading, `DT_RELR` / `DT_RELA` / `DT_JMPREL` / TLS relocations, `VmoProtect` RELRO,
/// `dlopen`/`dlsym`/`dlclose`/`dlerror`/`dladdr`, and `__tls_get_addr`.
pub struct LiveLinker<B: LiveBackend> {
    pub(crate) backend: B,
    pub(crate) next_handle: u32,
    pub(crate) next_load_addr: u64,
    pub(crate) next_tls_mod_id: u64,
    pub(crate) next_tls_offset: u64,
    pub(crate) machine: Option<Elf64Machine>,
    pub(crate) main_handle: Option<DsoHandle>,
    pub(crate) by_name: BTreeMap<String, DsoHandle>,
    pub(crate) dsos: BTreeMap<DsoHandle, LiveDso>,
    pub(crate) global_scope: Vec<DsoHandle>,
    pub(crate) init_order: Vec<DsoHandle>,
    pub(crate) search_dirs: Vec<String>,
    pub(crate) tls_modules: Vec<TlsModuleMeta>,
    pub(crate) dtv_addrs: Vec<u64>,
    pub(crate) tls_tp: u64,
    pub(crate) startup_tls_sealed: bool,
    pub(crate) tlsdesc_dyn_args: Vec<Box<TlsDescDynamicArg>>,
    pub(crate) dynamic_tls_blocks: BTreeMap<(u64, u64), u64>,
    pub(crate) dlpi_adds: u64,
    pub(crate) dlpi_subs: u64,
    pub(crate) pending_main_inits: Vec<u64>,
    pub(crate) sig_config: DsoVerifyConfig,
    pub(crate) last_error: Option<Vec<u8>>,
    pub(crate) metrics: LoadMetrics,
}

impl<B: LiveBackend> LiveLinker<B> {
    pub fn new(backend: B) -> Self {
        Self::with_base_address(backend, LIVE_DSO_BASE)
    }

    pub fn with_base_address(backend: B, base_address: u64) -> Self {
        Self {
            backend,
            next_handle: 1,
            next_load_addr: align_down(base_address, PAGE_SIZE),
            next_tls_mod_id: 1,
            next_tls_offset: 0,
            machine: None,
            main_handle: None,
            by_name: BTreeMap::new(),
            dsos: BTreeMap::new(),
            global_scope: Vec::new(),
            init_order: Vec::new(),
            search_dirs: build_search_paths(None, None, None),
            tls_modules: Vec::new(),
            dtv_addrs: Vec::new(),
            tls_tp: 0,
            startup_tls_sealed: false,
            tlsdesc_dyn_args: Vec::new(),
            dynamic_tls_blocks: BTreeMap::new(),
            dlpi_adds: 0,
            dlpi_subs: 0,
            pending_main_inits: Vec::new(),
            sig_config: DsoVerifyConfig::disabled(),
            last_error: None,
            metrics: LoadMetrics::default(),
        }
    }

    pub const fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub const fn metrics(&self) -> &LoadMetrics {
        &self.metrics
    }

    pub fn dso(&self, handle: DsoHandle) -> Option<&LiveDso> {
        self.dsos.get(&handle)
    }

    pub fn handle_by_name(&self, name: &str) -> Option<DsoHandle> {
        self.by_name.get(name).copied()
    }

    pub const fn tls_modules(&self) -> &[TlsModuleMeta] {
        self.tls_modules.as_slice()
    }

    /// Configures `.dinoforge.sig` & `TrustTier` enforcement on this [`LiveLinker`].
    pub fn set_sig_config(&mut self, cfg: DsoVerifyConfig) {
        self.sig_config = cfg;
    }

    /// Returns the active `.dinoforge.sig` verification configuration.
    #[inline]
    pub const fn sig_config(&self) -> &DsoVerifyConfig {
        &self.sig_config
    }

    /// Queries the verified [`TrustTier`] of a loaded DSO by handle.
    #[inline]
    pub fn dso_trust_tier(&self, handle: DsoHandle) -> Option<TrustTier> {
        self.dsos.get(&handle).map(|d| d.attestation.trust_tier)
    }

    /// Queries the full [`DsoAttestation`] of a loaded DSO by handle.
    #[inline]
    pub fn dso_attestation(&self, handle: DsoHandle) -> Option<&DsoAttestation> {
        self.dsos.get(&handle).map(|d| &d.attestation)
    }

    /// Bootstraps a newly spawned `PT_INTERP` executable from its SysV initial stack (`auxv`),
    /// loads all `DT_NEEDED` DSOs recursively, relocates everything, locks `PT_GNU_RELRO` read-only,
    /// initializes static TLS, and returns `AT_ENTRY` + constructor lists.
    pub fn bootstrap_from_stack(
        &mut self,
        stack: &SysvStackView,
        machine: Elf64Machine,
    ) -> Result<BootstrapResult, LiveLoadError> {
        self.machine = Some(machine);
        let auxv = &stack.auxv;
        if auxv.entry == 0 {
            return Err(LiveLoadError::InvalidMainHeader);
        }

        let exec_name = stack
            .execfn
            .as_deref()
            .or_else(|| stack.argv.first().map(String::as_str))
            .unwrap_or("/bin/app");

        self.init_sig_policy_from_stack(auxv, exec_name)?;

        let mut pending: Vec<DsoHandle> = Vec::new();

        if auxv.phdr != 0 && auxv.phnum > 0 {
            let main_handle = self.register_main_from_auxv(exec_name, stack, machine)?;
            pending.push(main_handle);

            if auxv.base != 0 {
                let _ = self.register_interp_from_base(auxv.base, machine);
            }

            let needed = self
                .dsos
                .get(&main_handle)
                .map(|d| d.dyn_sec.needed.clone())
                .unwrap_or_default();

            let mut dep_handles = Vec::new();
            let mut dep_pending = Vec::new();
            let mut visiting = vec![String::from(exec_name)];
            for dep in &needed {
                let dh = self.map_dso_recursive(dep, true, &mut visiting, &mut dep_pending)?;
                if let Some(d) = self.dsos.get_mut(&dh) {
                    d.dependent_refcount += 1;
                }
                dep_handles.push(dh);
            }
            if let Some(main_dso) = self.dsos.get_mut(&main_handle) {
                main_dso.dependencies = dep_handles;
            }

            let mut reloc_order = dep_pending.clone();
            reloc_order.push(main_handle);
            self.relocate_handles(&reloc_order)?;
            for h in dep_pending {
                if let Some(d) = self.dsos.get_mut(&h) {
                    d.rtld_nodelete = true;
                }
                self.init_order.push(h);
            }
            self.init_order.push(main_handle);
        } else {
            self.search_dirs = build_search_paths(None, None, stack.ld_library_path());
            if auxv.base != 0 {
                let _ = self.register_interp_from_base(auxv.base, machine);
            }
        }

        let tls_tp = self.init_static_tls(machine)?;

        let main_h = self
            .main_handle
            .or_else(|| self.by_name.get(exec_name).copied());
        let preinit_addrs = main_h
            .and_then(|h| self.dsos.get(&h))
            .map(|d| d.preinit_addrs.clone())
            .unwrap_or_default();
        let mut dso_init_addrs = Vec::new();
        let mut main_init_addrs = Vec::new();
        let init_handles = self.init_order.clone();
        for h in init_handles {
            if let Some(d) = self.dsos.get_mut(&h)
                && !d.init_executed
            {
                d.init_executed = true;
                if d.is_main_exec {
                    main_init_addrs.extend_from_slice(&d.init_addrs);
                } else {
                    dso_init_addrs.extend_from_slice(&d.init_addrs);
                }
            }
        }
        let mut init_addrs = dso_init_addrs.clone();
        init_addrs.extend_from_slice(&main_init_addrs);
        self.pending_main_inits = main_init_addrs.clone();

        Ok(BootstrapResult {
            entry_va: auxv.entry,
            stack_sp: stack.sp,
            preinit_addrs,
            dso_init_addrs,
            main_init_addrs,
            init_addrs,
            tls_tp,
        })
    }

    pub(crate) fn init_sig_policy_from_stack(
        &mut self,
        auxv: &AuxvInfo,
        exec_name: &str,
    ) -> Result<(), LiveLoadError> {
        if !self.sig_config.enabled {
            let resolved = if let Some(policy_raw) = auxv.dino_verify_policy {
                let policy = ElfVerifyPolicy::from_u8(policy_raw).ok_or(
                    LiveLoadError::Signature(DsoSigError::TierViolation {
                        process_tier: TrustTier::UnlockedDevSandbox,
                        dso_tier: TrustTier::UnlockedDevSandbox,
                    }),
                )?;
                let tier = match auxv.dino_trust_tier {
                    Some(t_raw) => TrustTier::from_u8(t_raw).ok_or(LiveLoadError::Signature(
                        DsoSigError::TierViolation {
                            process_tier: TrustTier::UnlockedDevSandbox,
                            dso_tier: TrustTier::UnlockedDevSandbox,
                        },
                    ))?,
                    None => match policy {
                        ElfVerifyPolicy::Enforcing => TrustTier::Tier3VerifiedApp,
                        ElfVerifyPolicy::UnlockedDev => TrustTier::UnlockedDevSandbox,
                    },
                };
                if policy == ElfVerifyPolicy::Enforcing && tier == TrustTier::UnlockedDevSandbox {
                    return Err(LiveLoadError::Signature(DsoSigError::TierViolation {
                        process_tier: TrustTier::UnlockedDevSandbox,
                        dso_tier: TrustTier::Tier3VerifiedApp,
                    }));
                }
                Some((policy, tier))
            } else if let Some(t_raw) = auxv.dino_trust_tier {
                let tier = TrustTier::from_u8(t_raw).ok_or(LiveLoadError::Signature(
                    DsoSigError::TierViolation {
                        process_tier: TrustTier::UnlockedDevSandbox,
                        dso_tier: TrustTier::UnlockedDevSandbox,
                    },
                ))?;
                let policy = if tier == TrustTier::UnlockedDevSandbox {
                    ElfVerifyPolicy::UnlockedDev
                } else {
                    ElfVerifyPolicy::Enforcing
                };
                Some((policy, tier))
            } else if let Some((policy, _status)) = self.backend.query_sec_status_policy() {
                let tier = match policy {
                    ElfVerifyPolicy::Enforcing => TrustTier::Tier3VerifiedApp,
                    ElfVerifyPolicy::UnlockedDev => TrustTier::UnlockedDevSandbox,
                };
                Some((policy, tier))
            } else {
                None
            };

            if let Some((policy, tier)) = resolved {
                let prev_verifier = self.sig_config.custom_verifier.take();
                let prev_crls = core::mem::take(&mut self.sig_config.crl_blobs);
                let clock = if prev_verifier.is_some() {
                    self.sig_config.clock
                } else {
                    self.backend.validity_clock()
                };
                self.sig_config = DsoVerifyConfig {
                    enabled: true,
                    policy,
                    process_tier: tier,
                    process_publisher_der: None,
                    process_publisher_cn: None,
                    clock,
                    custom_verifier: prev_verifier,
                    crl_blobs: prev_crls,
                };
            }
        }

        if self.sig_config.enabled {
            for crl_path in ["/config/certs/crl.pem", "/etc/pki/crl.pem"] {
                if let Some(crl_bytes) = self.backend.read_optional_file(crl_path)
                    && !crl_bytes.is_empty()
                {
                    self.sig_config.add_crl_blob(crl_bytes);
                }
            }
            if self.sig_config.process_publisher_der.is_none()
                && self.sig_config.process_tier != TrustTier::UnlockedDevSandbox
                && let Some(main_bytes) = self.backend.read_optional_file(exec_name)
            {
                let mut main_cfg = self.sig_config.clone();
                main_cfg.process_tier = TrustTier::UnlockedDevSandbox;
                if let Ok(att) = verify_elf64_dso_bytes(&main_bytes, &main_cfg)
                    && att.trust_tier == self.sig_config.process_tier
                    && !att.publisher_subject_der.is_empty()
                {
                    self.sig_config.process_publisher_der = Some(att.publisher_subject_der);
                    self.sig_config.process_publisher_cn = att.publisher_cn;
                }
            }
        }
        Ok(())
    }
}
