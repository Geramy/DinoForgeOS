use thiserror::Error;

/// Unified error type for the `dinopkg` developer CLI.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("dinopkg-core error: {0}")]
    Core(#[from] dinopkg_core::DinopkgError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("check failed: {0}")]
    CheckFailed(String),

    #[error("Loom shader validation failed: {0}")]
    Loom(String),

    #[error("HTTP error ({status}): {message}")]
    Http { status: u16, message: String },

    #[error("submission {submission_id} rejected: {reason}")]
    SubmissionRejected {
        submission_id: String,
        reason: String,
    },
}

pub type Result<T> = core::result::Result<T, CliError>;
