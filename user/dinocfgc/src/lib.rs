//! `dinocfgc` — Compile-on-save TOML policy compiler, SHA-256 + Ed25519 signer,
//! read-only ELF64 `libsysconfig.so` DSO emitter, A/B LKG manager, and `dinoctl tune` CLI.

pub mod atomic_lkg;
pub mod cli;
pub mod dino_sys;
pub mod elf_dso;
pub mod pipeline;
pub mod pki_tier1;
pub mod service;
pub mod signing;
pub mod toml_merge;
pub mod watch;

pub use atomic_lkg::{
    LkgSlot, LkgStatus, atomic_write_file, promote_to_lkg, read_blob_and_pki_file,
    rollback_from_lkg,
};
pub use elf_dso::{
    DsoInspection, ElfTargetArch, SYSCONFIG_DSO_BLOB_LEN_SYMBOL, SYSCONFIG_DSO_BLOB_SYMBOL,
    SYSCONFIG_DSO_PKI_LEN_SYMBOL, SYSCONFIG_DSO_PKI_SYMBOL, SYSCONFIG_DSO_SONAME,
    emit_libsysconfig_so, emit_libsysconfig_so_with_pki, inspect_libsysconfig_so,
};
pub use pipeline::{
    CompileOptions, CompileResult, SysConfigPaths, compile_and_stage, diff_active_vs_pending,
    verify_bundle_with_paths,
};
pub use pki_tier1::{
    OracleAssetSignature, OracleDigestInput, OracleSignRequest, OracleSignResponse, PkiTrustAnchor,
    SYSCONFIG_PKI_ATTACHED_MAGIC, SYSCONFIG_PKI_SCHEMA, SysConfigPkiBundle, SysConfigPkiStatus,
    TIER1_DRIVER_OID, blob_sha384_hex, build_oracle_sign_request, bundle_from_oracle_response,
    decode_attached_sysconfig_bin, encode_attached_sysconfig_bin, load_pki_bundle_file,
    save_pki_bundle_file, sign_blob_tier1_p384, verify_blob_tier1_pki,
};
pub use service::{ServiceCmdOptions, ServicePaths, run_service_command};
pub use signing::{
    Signature, SigningKey, VerifyingKey, generate_signing_keypair, load_signing_key,
    load_verifying_key, save_signing_key, save_verifying_key, sign_blob, verify_signed_blob,
};
pub use toml_merge::{
    ConfigDiffEntry, MergedSysConfig, get_config_value, list_config_values,
    load_and_merge_sysconfig, set_conf_d_override,
};
pub use watch::{WatchConfig, WatchEvent, compile_on_save_once, watch_and_compile};
