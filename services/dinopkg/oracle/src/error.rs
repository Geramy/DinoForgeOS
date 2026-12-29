use thiserror::Error;

/// Unified error type for `dinopkg-oracle`.
#[derive(Debug, Error)]
pub enum OracleError {
    #[error("validation rejected: {0}")]
    Validation(String),

    #[error("security policy rejected: {0}")]
    PolicyRejected(String),

    #[error("PKI error: {0}")]
    Pki(String),

    #[error("OpenSSL error: {0}")]
    OpenSsl(#[from] openssl::error::ErrorStack),

    #[error("dinopkg-core error: {0}")]
    Core(#[from] dinopkg_core::DinopkgError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("SQLite error: {0}")]
    Sqlite(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = core::result::Result<T, OracleError>;
