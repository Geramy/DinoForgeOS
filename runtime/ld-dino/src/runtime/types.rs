use alloc::string::String;
use alloc::vec::Vec;

use crate::bloom::GnuHashTable;
use crate::elf64::{Elf64Error, Elf64Machine};
use crate::loader::{DsoHandle, TlsModuleMeta};
use crate::reloc::{RelocError, RelroRange};
use crate::sig_verify::{DsoAttestation, DsoSigError, TrustTier};

pub const RTLD_LAZY: i32 = 0x0001;
pub const RTLD_NOW: i32 = 0x0002;
pub const RTLD_LOCAL: i32 = 0x0000;
pub const RTLD_GLOBAL: i32 = 0x0100;
pub const RTLD_NODELETE: i32 = 0x1000;
pub const RTLD_DEFAULT_ADDR: usize = 0;
pub const RTLD_NEXT_ADDR: usize = usize::MAX;

/// Default base virtual address for dynamically loaded DSOs in live processes.
pub const LIVE_DSO_BASE: u64 = 0x0000_7100_0000_0000;
pub const LIVE_DSO_GUARD: u64 = 0x1_0000;

/// C-ABI `Dl_info` structure matching POSIX `dladdr()`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DlInfoC {
    pub dli_fname: *const u8,
    pub dli_fbase: *mut u8,
    pub dli_sname: *const u8,
    pub dli_saddr: *mut u8,
}

/// C-ABI `struct dl_phdr_info` passed to `dl_iterate_phdr()` callbacks (`libunwind` / musl layout).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DlPhdrInfo {
    pub dlpi_addr: u64,
    pub dlpi_name: *const u8,
    pub dlpi_phdr: *const u8,
    pub dlpi_phnum: u16,
    pub dlpi_adds: u64,
    pub dlpi_subs: u64,
    pub dlpi_tls_modid: usize,
    pub dlpi_tls_data: *mut u8,
}

/// C-ABI callback pointer type accepted by `dl_iterate_phdr()`.
pub type DlIteratePhdrCallback =
    unsafe extern "C" fn(info: *const DlPhdrInfo, size: usize, data: *mut u8) -> i32;

/// Owned snapshot entry used so `cabi_dl_iterate_phdr` can drop `GLOBAL_LOCK` before
/// invoking user callbacks (`libunwind::findUnwindSections()`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhdrSnapshotEntry {
    pub addr: u64,
    pub name_cstr: Vec<u8>,
    pub phdr: u64,
    pub phnum: u16,
    pub adds: u64,
    pub subs: u64,
    pub tls_modid: usize,
    pub tls_data: u64,
}

/// C-ABI `tls_index` argument passed to `__tls_get_addr()`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsIndex {
    pub ti_module: usize,
    pub ti_offset: usize,
}

/// Argument block pointed to by slot+8 for dynamic `R_AARCH64_TLSDESC` descriptors.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsDescDynamicArg {
    pub mod_id: u64,
    pub offset: u64,
}

/// Errors produced during live dynamic linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveLoadError {
    InvalidMainHeader,
    NotFound(String),
    ConsentPending(String),
    PermissionDenied {
        path: String,
        errno: isize,
    },
    Elf(Elf64Error),
    Reloc(RelocError),
    WxViolation(String),
    MachineMismatch {
        expected: Elf64Machine,
        found: Elf64Machine,
    },
    SyscallFailed(isize),
    InvalidHandle,
    AddressSpaceExhausted,
    Signature(DsoSigError),
}

impl From<Elf64Error> for LiveLoadError {
    fn from(e: Elf64Error) -> Self {
        Self::Elf(e)
    }
}

impl From<RelocError> for LiveLoadError {
    fn from(e: RelocError) -> Self {
        Self::Reloc(e)
    }
}

impl From<DsoSigError> for LiveLoadError {
    fn from(e: DsoSigError) -> Self {
        Self::Signature(e)
    }
}

/// Live loaded module metadata tracked inside [`super::LiveLinker`].
#[derive(Debug, Clone)]
pub struct LiveDso {
    pub handle: DsoHandle,
    pub soname: String,
    pub path: String,
    pub soname_cstr: Vec<u8>,
    pub machine: Elf64Machine,
    pub load_base: u64,
    pub load_bias: u64,
    pub mapped_size: u64,
    pub phdr_ptr: u64,
    pub phnum: u16,
    pub external_refcount: usize,
    pub dependent_refcount: usize,
    pub global_visible: bool,
    pub dependencies: Vec<DsoHandle>,
    pub dyn_sec: crate::elf64::DynamicSection,
    pub gnu_hash: Option<GnuHashTable>,
    pub relro_range: Option<RelroRange>,
    pub relro_locked: bool,
    pub is_main_exec: bool,
    pub init_executed: bool,
    pub rtld_nodelete: bool,
    pub tls_module: Option<TlsModuleMeta>,
    pub attestation: DsoAttestation,
    pub preinit_addrs: Vec<u64>,
    pub init_addrs: Vec<u64>,
    pub fini_addrs: Vec<u64>,
    pub dladdr_name_cache: Vec<Vec<u8>>,
}

impl LiveDso {
    #[inline]
    pub const fn trust_tier(&self) -> TrustTier {
        self.attestation.trust_tier
    }

    #[inline]
    pub const fn total_refcount(&self) -> usize {
        self.external_refcount + self.dependent_refcount
    }
}

/// Result returned by [`super::LiveLinker::bootstrap_from_stack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapResult {
    pub entry_va: u64,
    pub stack_sp: u64,
    pub preinit_addrs: Vec<u64>,
    pub dso_init_addrs: Vec<u64>,
    pub main_init_addrs: Vec<u64>,
    pub init_addrs: Vec<u64>,
    pub tls_tp: u64,
}
