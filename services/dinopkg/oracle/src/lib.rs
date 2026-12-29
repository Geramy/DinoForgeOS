//! `dinopkg-oracle` — Remote SSH CI Signing Oracle (`dinopkg-sign-oracle`)
//! for Tier-0/1/2 DinoForgeOS releases using ECDSA-SHA384 pre-hashed digest signing
//! and atomic SQLite WAL Merkle/audit logging.

pub mod db;
pub mod error;
pub mod oracle;
pub mod protocol;
pub mod signer;
pub mod sqlite_ffi;

pub use error::{OracleError, Result};
pub use oracle::{DEFAULT_DB_PATH, DEFAULT_PKI_DIR, OracleConfig, handle_sign_request, smoke_check};
pub use protocol::{
    ALLOWED_REPOS, AssetSignature, DigestInput, MAX_DIGESTS, MAX_STDIN_BYTES, SignRequest,
    SignResponse, ValidatedDigest, ValidatedRequest, parse_and_validate_json, validate_request,
};
pub use signer::{LoadedTierSigner, TierSpec, load_tier_signer, sign_sha384_digests, tier_spec};
