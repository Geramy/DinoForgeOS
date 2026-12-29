//! `dinopkg-hub` — Lightweight DinoForgeOS package registry, SQLite WAL persistence,
//! 5-Tier X.509 PKI issuance/CRL verification, live SSE/WS streaming, and Merkle transparency server.

pub mod auth;
pub mod db;
pub mod error;
pub mod html;
pub mod pki;
pub mod routes;
pub mod server;
pub mod sqlite_ffi;
pub mod stream;
pub mod verifier;

pub use auth::{
    AcceptedSubmissionResponse, ChallengeResponse, ChallengeStore, IssueCertRequest,
    IssueCertResponse, PayloadKind, RegisterPublisherRequest, RevokeCertRequest,
    RevokeCertResponse, SubmitPackageRequest, cert_issue_transcript, cert_revoke_transcript,
    publisher_registration_transcript,
};
pub use db::{
    CheckpointResponse, CrlStateRecord, DeltaRecord, MerkleProofResponse, PackageRecord,
    PublisherRecord, RegistryDb, SubmissionRecord, X509CertRecord,
};
pub use error::{HubError, Result};
pub use pki::{DEFAULT_PKI_DIR, HubPki, KeyInput, PKI_DIR_ENV, normalize_serial_hex};
pub use routes::HubState;
pub use server::{HubConfig, bind_and_serve, bind_and_serve_with_pki, handle_stream, serve_listener};
pub use stream::{StreamBroker, compute_websocket_accept};
#[cfg(feature = "verifier")]
pub use verifier::{PipelineDispatcher, VerificationPipeline, VerifierConfig};
pub use verifier::{
    BuildSpec, DiagnosticSeverity, GateDiagnostic, GateEvent, GateEventSink, SubmissionInput,
    SubmissionPayload, VerificationDispatcher, VerificationOutcome, compute_bundle_blake3,
    sign_submission, submission_signing_transcript,
};
