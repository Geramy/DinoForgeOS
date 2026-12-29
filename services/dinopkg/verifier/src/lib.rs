//! `dinopkg-verifier` — Automated 6-gate submission verification pipeline
//! for DinoForgeOS `.dpk` packages.
//!
//! Streams live [`GateEvent`]s across:
//! 1. Gate 1 (`gate1_sig`): Publisher Ed25519 verification, anti-replay, `Package.toml` schema
//! 2. Gate 2 (`gate2_sast_loom`): Source SAST, dependency/CVE advisories, multi-ISA `loomc`
//! 3. Gate 3 (`gate3_hermetic_build`): Zero-network hermetic build, deterministic `.dpk` & delta
//! 4. Gate 4 (`gate4_elf_audit`): `kernel_core::elf_audit` W^X + capability enforcement
//! 5. Gate 5 (`gate5_smoke`): Ephemeral headless sandbox smoke verification
//! 6. Gate 6 (`gate6_countersign`): Merkle transparency log & Ed25519 counter-signing

pub mod error;
pub mod events;
pub mod gate1_sig;
pub mod gate2_sast_loom;
pub mod gate3_hermetic_build;
pub mod gate4_elf_audit;
pub mod gate5_smoke;
pub mod gate6_countersign;
pub mod pipeline;
pub mod types;

pub use error::{Result, VerifierError};
pub use events::{
    ChannelSink, DiagnosticSeverity, FnSink, GateDiagnostic, GateEvent, GateEventSink, NullSink,
    VecSink, now_ms,
};
pub use gate1_sig::{InMemoryReplayGuard, ReplayGuard};
pub use gate2_sast_loom::LOOM_VERIFICATION_TARGETS;
pub use gate6_countersign::TransparencyLog;
pub use pipeline::VerificationPipeline;
pub use types::{
    AdvisoryEntry, BuildSpec, SubmissionInput, SubmissionPayload, VerificationOutcome,
    VerifierConfig, compute_bundle_blake3, default_advisories, sign_submission,
    submission_signing_transcript,
};
