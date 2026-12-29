//! ELF64 `DT_RELR` packed-bitmap decoder and `RELA`/`JMPREL` relocation engine.
//!
//! Dispatches statically on [`Elf64Machine`] with zero `#[cfg(target_arch)]`
//! conditionals and zero `dyn` trait dispatch on the relocation hot path.

mod engine;
mod relr;
mod types;

pub use engine::RelocEngine;
pub use relr::RelrEncoder;
pub use types::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT,
    R_AARCH64_NONE, R_AARCH64_RELATIVE, R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL,
    R_AARCH64_TLS_TPREL, R_AARCH64_TLSDESC, R_X86_64_64, R_X86_64_DTPMOD64, R_X86_64_DTPOFF64,
    R_X86_64_GLOB_DAT, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_NONE, R_X86_64_RELATIVE,
    R_X86_64_TPOFF64, RelocError, RelocReport, RelocTarget, RelroRange, SymbolResolver,
    TlsRelocBinding,
};
