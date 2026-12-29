//! ELF64 `.dinoforge.sig` cryptographic verification, CRL revocation checking,
//! and 5-Tier `TrustTier` dynamic-linking isolation (`#![no_std]` + `alloc`).
//!
//! Strictly `#![no_std]` + `alloc`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

mod stream;
mod types;
mod verify;

pub use stream::verify_elf64_dso_stream;
pub use types::{
    DEFAULT_VALIDITY_FLOOR_UNIX, DsoAttestation, DsoSigError, DsoVerifyConfig, ElfVerifyPolicy,
    PINNED_TIER0_CA_PEM, PINNED_TIER1_CA_PEM, PINNED_TIER2_CA_PEM, PINNED_TIER3_CA_PEM,
    PINNED_TIER4_CA_PEM, TrustTier, add_crls_to_verifier, pinned_user_pki_verifier,
};
pub use verify::{
    boot_verify_handoff_addr, check_tier_compatibility, inspect_elf64_attestation,
    verify_elf64_dso_bytes,
};
