use thiserror::Error;

/// Error type returned by the 6-gate `dinopkg-verifier` pipeline.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("dinopkg-core error: {0}")]
    Core(#[from] dinopkg_core::DinopkgError),

    #[error("gate {gate} ({gate_name}) rejected submission: {reason}")]
    GateRejected {
        gate: u8,
        gate_name: &'static str,
        reason: String,
    },

    #[error("verifier internal configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = core::result::Result<T, VerifierError>;
