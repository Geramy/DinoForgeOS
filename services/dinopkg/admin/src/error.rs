use thiserror::Error;

pub type Result<T> = core::result::Result<T, AdminError>;

#[derive(Debug, Error)]
pub enum AdminError {
    #[error("sqlite error ({code}): {message}")]
    Sqlite { code: i32, message: String },

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("dinopkg-core error: {0}")]
    Core(#[from] dinopkg_core::DinopkgError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid argument or input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),
}
