//! Live kernel-syscall runtime dynamic linker, `VmoMapFile` / `VmoProtect` / TLS loader,
//! and C-ABI `dlopen` / `dlsym` / `dlclose` / `dlerror` / `dladdr` / `__tls_get_addr`.
//!
//! Strictly `#![no_std]` + `alloc`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

mod backend;
mod bootstrap_map;
mod cabi;
mod dlapi;
mod dso_map;
mod dyn_parse;
mod linker;
mod reloc;
mod sym_lookup;
mod tls_cache;
mod tls_ops;
mod types;

pub use backend::{LiveBackend, SyslibBackend};
pub use cabi::{
    cabi_dl_iterate_phdr, cabi_dladdr, cabi_dlclose, cabi_dlerror, cabi_dlopen, cabi_dlsym,
    cabi_run_main_inits, cabi_tls_get_addr, cabi_tlsdesc_dynamic_resolve,
    ld_dino_bootstrap_entry,
};
pub use linker::LiveLinker;
pub use tls_cache::{
    __LD_DINO_TLSDESC_CACHE, TLSDESC_CACHE_LEN, TLSDESC_CACHE_MASK, TlsDescCache,
    TlsDescCacheEntry, register_tlsdesc_trampolines, tlsdesc_cache_hash,
};
pub use types::{
    BootstrapResult, DlInfoC, DlIteratePhdrCallback, DlPhdrInfo, LIVE_DSO_BASE, LIVE_DSO_GUARD,
    LiveDso, LiveLoadError, PhdrSnapshotEntry, RTLD_DEFAULT_ADDR, RTLD_GLOBAL, RTLD_LAZY,
    RTLD_LOCAL, RTLD_NEXT_ADDR, RTLD_NODELETE, RTLD_NOW, TlsDescDynamicArg, TlsIndex,
};
