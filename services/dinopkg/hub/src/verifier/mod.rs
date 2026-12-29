#[cfg(feature = "verifier")]
use crate::db::RegistryDb;
#[cfg(feature = "verifier")]
use crate::error::Result as HubResult;

#[cfg(feature = "verifier")]
pub use dinopkg_verifier::{
    BuildSpec, DiagnosticSeverity, GateDiagnostic, GateEvent, GateEventSink, SubmissionInput,
    SubmissionPayload, VerificationOutcome, VerificationPipeline, VerifierConfig,
    compute_bundle_blake3, sign_submission, submission_signing_transcript,
};

#[cfg(not(feature = "verifier"))]
mod types_fallback;

#[cfg(not(feature = "verifier"))]
pub use types_fallback::{
    BuildSpec, DiagnosticSeverity, GateDiagnostic, GateEvent, GateEventSink, SubmissionInput,
    SubmissionPayload, VerificationOutcome, compute_bundle_blake3, sign_submission,
    submission_signing_transcript,
};

/// Pluggable 6-gate verification hook implemented by `dinopkg-verifier` (`services/dinopkg/verifier`)
/// or custom test dispatchers.
pub trait VerificationDispatcher: Send + Sync + 'static {
    fn verify(
        &self,
        input: SubmissionInput,
        sink: &dyn GateEventSink,
    ) -> Result<VerificationOutcome, String>;
}

/// Production [`VerificationDispatcher`] backed by the full 6-gate `dinopkg-verifier` pipeline.
/// Hydrates and synchronizes `TransparencyLog` state from persisted SQLite `merkle_log` entries.
#[cfg(feature = "verifier")]
pub struct PipelineDispatcher {
    pipeline: VerificationPipeline,
    db: Option<RegistryDb>,
}

#[cfg(feature = "verifier")]
impl PipelineDispatcher {
    pub fn new(pipeline: VerificationPipeline) -> Self {
        Self { pipeline, db: None }
    }

    /// Creates a dispatcher hydrated from `db`'s persisted SQLite `merkle_log`
    /// and re-synced prior to every verification run.
    pub fn with_db(pipeline: VerificationPipeline, db: RegistryDb) -> HubResult<Self> {
        let leaves = db.merkle_leaf_hashes()?;
        pipeline.sync_transparency_log(&leaves);
        Ok(Self {
            pipeline,
            db: Some(db),
        })
    }

    pub fn transparency_log_len(&self) -> u64 {
        self.pipeline.transparency_log().len()
    }
}

#[cfg(feature = "verifier")]
impl VerificationDispatcher for PipelineDispatcher {
    fn verify(
        &self,
        input: SubmissionInput,
        sink: &dyn GateEventSink,
    ) -> Result<VerificationOutcome, String> {
        if let Some(db) = &self.db {
            let leaves = db.merkle_leaf_hashes().map_err(|e| e.to_string())?;
            self.pipeline.sync_transparency_log(&leaves);
        }
        Ok(self.pipeline.verify(input, sink))
    }
}
