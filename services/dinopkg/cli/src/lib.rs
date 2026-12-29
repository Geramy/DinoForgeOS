//! `dinopkg` — Developer CLI for DinoForgeOS package creation, pre-flight
//! verification (`Package.toml`, `elf_audit`, W^X, 5-Tier PKI, multi-ISA `loomc`),
//! deterministic BLAKE3 + zstd `.dpk` packaging, and `dinopkg-hub` submission.

pub mod cert;
pub mod check;
pub mod cli;
pub mod ec_key;
pub mod error;
pub mod http;
pub mod init;
pub mod keys;
pub mod pack;
pub mod pki;
pub mod status;
pub mod submit;

pub use cert::{
    CertIssueOptions, CertIssueResult, CertRevokeOptions, CertRevokeResult,
    cert_issue_transcript, cert_revoke_transcript, run_cert_issue, run_cert_revoke,
};
pub use check::{CheckOptions, CheckReport, PkiCheckReport, check_binary_bytes, run_check};
pub use cli::{CertCommands, Cli, Commands, run_from_env, run_with_args};
pub use ec_key::{EcCurve, EcSigningKey};
pub use error::{CliError, Result};
pub use init::{InitOptions, InitResult, ProjectTemplate, run_init};
pub use keys::{
    KeygenOptions, KeygenResult, PublisherCertificate, PublisherPrivateKeyFile,
    PublisherPublicKeyFile, load_certificate, load_signing_key, load_verifying_key,
    publisher_registration_transcript, run_keygen,
};
pub use pack::{PackOptions, PackResult, pack_directory_in_memory, run_pack, wrap_binary_in_memory};
pub use pki::{
    LoadedX509Cert, is_x509_cert_file, load_local_pki_store, load_x509_cert_and_chain,
    verify_x509_for_artifact,
};
pub use status::{StatusOptions, SubmissionStatus, fetch_status, run_status, watch_submission};
pub use submit::{SubmitOptions, SubmitResult, run_submit};
