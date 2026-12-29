//! SysV initial stack & `auxv` parser, zero-alloc self-relocation, and library search paths.
//!
//! Strictly `#![no_std]` and ISA-neutral (zero `#[cfg(target_arch)]` conditionals).

mod self_reloc;
mod stack;

pub use self_reloc::{
    DEFAULT_LIB_DIRS, build_search_paths, candidate_dso_paths, self_relocate_at_base,
};
pub use stack::{
    AT_BASE, AT_DINO_BOOT_CAP, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY,
    AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT,
    AT_PHNUM, AT_RANDOM, AT_UID, AuxvError, AuxvInfo, RawSysvStack, SysvStackView,
    parse_sysv_stack_raw,
};
