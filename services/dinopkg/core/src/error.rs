use thiserror::Error;

/// Unified error type for `dinopkg-core` manifest, archive, delta, signature, and Merkle operations.
#[derive(Debug, Error)]
pub enum DinopkgError {
    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("declarative manifest policy violation: script/hook key '{0}' is forbidden")]
    ForbiddenInstallScript(String),

    #[error("invalid manifest field '{field}': {reason}")]
    InvalidManifest { field: &'static str, reason: String },

    #[error("invalid or unsafe archive path '{path}': {reason}")]
    UnsafePath { path: String, reason: &'static str },

    #[error("duplicate archive entry path '{0}'")]
    DuplicatePath(String),

    #[error("symlink '{path}' escapes package root via target '{target}'")]
    SymlinkEscape { path: String, target: String },

    #[error("archive format error: {0}")]
    ArchiveFormat(String),

    #[error("archive integrity mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("zstd compression/decompression failed: {0}")]
    Zstd(String),

    #[error("delta patch error: {0}")]
    Delta(String),

    #[error("Ed25519 cryptographic error: {0}")]
    Signature(String),

    #[error("missing required registry counter-signature")]
    MissingCounterSignature,

    #[error("Merkle transparency proof error: {0}")]
    Merkle(String),

    #[error("X.509 PKI error: {0}")]
    X509(String),

    #[error("5-tier PKI policy violation: {0}")]
    PkiPolicyViolation(String),

    #[error("certificate revoked by CRL (serial={0})")]
    CertificateRevoked(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = core::result::Result<T, DinopkgError>;
