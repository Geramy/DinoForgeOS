use std::collections::BTreeMap;
use std::path::PathBuf;

use dinopkg_core::{
    Checkpoint, InclusionProof, PackageArch, PackageManifest, PackageSignatureEnvelope,
    RegistryCounterSignature, SigningKey,
};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::events::GateDiagnostic;

/// Build instructions for a [`SubmissionPayload::SourceBundle`] executed in Gate 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildSpec {
    /// Source bundle already includes pre-compiled DinoForgeOS artifacts to verify & pack hermetically.
    PrebuiltArtifacts,
    /// Execute a hermetic zero-network build command inside the isolated workspace (`env_clear()`).
    Command {
        program: String,
        args: Vec<String>,
        target_archs: Vec<PackageArch>,
        artifact_paths: Vec<String>,
    },
}

/// Package submission payload accepted by the 6-gate verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionPayload {
    /// Pre-packaged `.dpk` archive bytes.
    DpkBytes(Vec<u8>),
    /// Source bundle containing `Package.toml`, source files, `.loom` shaders, and/or ELF binaries.
    SourceBundle {
        files: BTreeMap<String, Vec<u8>>,
        build: Option<BuildSpec>,
    },
}

impl SubmissionPayload {
    /// Computes a deterministic BLAKE3 digest over the submitted payload bytes.
    pub fn content_blake3(&self) -> [u8; 32] {
        match self {
            Self::DpkBytes(bytes) => *blake3::hash(bytes).as_bytes(),
            Self::SourceBundle { files, .. } => compute_bundle_blake3(files),
        }
    }
}

/// Computes a deterministic BLAKE3 tree hash over a canonical `BTreeMap<path, bytes>` bundle.
pub fn compute_bundle_blake3(files: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"DINOPKG-BUNDLE-V1\0");
    hasher.update(&(files.len() as u64).to_le_bytes());
    for (path, data) in files {
        hasher.update(&(path.len() as u32).to_le_bytes());
        hasher.update(path.as_bytes());
        let file_b3 = blake3::hash(data);
        hasher.update(file_b3.as_bytes());
        hasher.update(&(data.len() as u64).to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Builds the canonical Ed25519 submission signing transcript verified in Gate 1.
pub fn submission_signing_transcript(
    manifest_blake3: &[u8; 32],
    content_blake3: &[u8; 32],
    publisher_id: &str,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + publisher_id.len() + nonce.len());
    msg.extend_from_slice(b"DINOPKG-SUBMIT-V1\0");
    msg.extend_from_slice(manifest_blake3);
    msg.extend_from_slice(content_blake3);
    msg.extend_from_slice(&(publisher_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(publisher_id.as_bytes());
    msg.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
    msg.extend_from_slice(nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

/// Signs a submission transcript with the publisher's Ed25519 [`SigningKey`].
pub fn sign_submission(
    manifest: &PackageManifest,
    payload: &SubmissionPayload,
    nonce: &str,
    timestamp_ms: u64,
    signing_key: &SigningKey,
) -> Result<[u8; 64], dinopkg_core::DinopkgError> {
    let manifest_b3 = manifest.blake3_digest()?;
    let content_b3 = payload.content_blake3();
    let transcript = submission_signing_transcript(
        &manifest_b3,
        &content_b3,
        &manifest.publisher_id,
        nonce,
        timestamp_ms,
    );
    Ok(signing_key.sign(&transcript).to_bytes())
}

/// Signed submission input passed from `dinopkg-hub` (or CLI/tests) into the 6-gate verifier.
#[derive(Debug, Clone)]
pub struct SubmissionInput {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub payload: SubmissionPayload,
    pub publisher_pubkey: [u8; 32],
    pub publisher_signature: [u8; 64],
    pub package_envelope: Option<PackageSignatureEnvelope>,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub prior_dpk: Option<Vec<u8>>,
    pub prior_version: Option<Version>,
    pub output_dir: Option<PathBuf>,
}

/// Known dependency vulnerability advisory record checked in Gate 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub package: String,
    pub affected_req: String,
    pub advisory_id: String,
    pub summary: String,
}

/// Configuration for the 6-gate verification pipeline.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    pub max_clock_skew_ms: u64,
    pub build_timeout_ms: u64,
    pub smoke_timeout_ms: u64,
    pub execute_host_smoke: bool,
    pub use_os_network_sandbox: bool,
    pub registry_key_id: String,
    pub registry_origin: String,
    pub advisories: Vec<AdvisoryEntry>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            max_clock_skew_ms: 300_000,
            build_timeout_ms: 60_000,
            smoke_timeout_ms: 5_000,
            execute_host_smoke: true,
            use_os_network_sandbox: false,
            registry_key_id: "dinoforge-registry-v1".to_owned(),
            registry_origin: "hub.dinoforgeos.org/log/v1".to_owned(),
            advisories: default_advisories(),
        }
    }
}

/// Built-in baseline CVE / RUSTSEC advisories checked during Gate 2.
pub fn default_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "insecure-tls".to_owned(),
            affected_req: "<0.4.2".to_owned(),
            advisory_id: "CVE-2025-1042".to_owned(),
            summary: "Plaintext fallback / weak nonce reuse in TLS handshake".to_owned(),
        },
        AdvisoryEntry {
            package: "legacy-tar".to_owned(),
            affected_req: "<1.2.0".to_owned(),
            advisory_id: "CVE-2024-9918".to_owned(),
            summary: "Symlink path traversal outside extraction root".to_owned(),
        },
    ]
}

/// Final outcome produced by [`crate::pipeline::VerificationPipeline`].
#[derive(Debug, Clone)]
pub struct VerificationOutcome {
    pub accepted: bool,
    pub submission_id: String,
    pub final_gate: u8,
    pub diagnostics: Vec<GateDiagnostic>,
    pub dpk_bytes: Option<Vec<u8>>,
    pub delta_bytes: Option<Vec<u8>>,
    pub package_blake3: Option<[u8; 32]>,
    pub signed_envelope: Option<PackageSignatureEnvelope>,
    pub counter_signature: Option<RegistryCounterSignature>,
    pub merkle_proof: Option<InclusionProof>,
    pub checkpoint: Option<Checkpoint>,
}
