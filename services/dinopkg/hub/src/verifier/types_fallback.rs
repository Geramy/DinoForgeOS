use std::collections::BTreeMap;
use std::path::PathBuf;

use dinopkg_core::{
    Checkpoint, InclusionProof, PackageArch, PackageManifest, PackageSignatureEnvelope,
    RegistryCounterSignature, SigningKey,
};
use semver::Version;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDiagnostic {
    pub gate: u8,
    pub file: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
}

impl GateDiagnostic {
    pub fn error(
        gate: u8,
        file: impl Into<String>,
        line: u32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            gate,
            file: file.into(),
            line,
            column: None,
            severity: DiagnosticSeverity::Error,
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GateEvent {
    Started {
        submission_id: String,
        gate: u8,
        gate_name: String,
        timestamp_ms: u64,
    },
    Log {
        submission_id: String,
        gate: u8,
        message: String,
        progress_pct: Option<u8>,
        timestamp_ms: u64,
    },
    Diagnostic {
        submission_id: String,
        gate: u8,
        diagnostic: GateDiagnostic,
        timestamp_ms: u64,
    },
    Passed {
        submission_id: String,
        gate: u8,
        gate_name: String,
        duration_ms: u64,
        summary: String,
        timestamp_ms: u64,
    },
    Rejected {
        submission_id: String,
        gate: u8,
        gate_name: String,
        reason: String,
        diagnostics: Vec<GateDiagnostic>,
        timestamp_ms: u64,
    },
}

impl GateEvent {
    pub fn submission_id(&self) -> &str {
        match self {
            Self::Started { submission_id, .. }
            | Self::Log { submission_id, .. }
            | Self::Diagnostic { submission_id, .. }
            | Self::Passed { submission_id, .. }
            | Self::Rejected { submission_id, .. } => submission_id,
        }
    }

    pub const fn gate(&self) -> u8 {
        match self {
            Self::Started { gate, .. }
            | Self::Log { gate, .. }
            | Self::Diagnostic { gate, .. }
            | Self::Passed { gate, .. }
            | Self::Rejected { gate, .. } => *gate,
        }
    }

    pub const fn timestamp_ms(&self) -> u64 {
        match self {
            Self::Started { timestamp_ms, .. }
            | Self::Log { timestamp_ms, .. }
            | Self::Diagnostic { timestamp_ms, .. }
            | Self::Passed { timestamp_ms, .. }
            | Self::Rejected { timestamp_ms, .. } => *timestamp_ms,
        }
    }
}

pub trait GateEventSink: Send + Sync {
    fn emit(&self, event: GateEvent);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildSpec {
    PrebuiltArtifacts,
    Command {
        program: String,
        args: Vec<String>,
        target_archs: Vec<PackageArch>,
        artifact_paths: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionPayload {
    DpkBytes(Vec<u8>),
    SourceBundle {
        files: BTreeMap<String, Vec<u8>>,
        build: Option<BuildSpec>,
    },
}

impl SubmissionPayload {
    pub fn content_blake3(&self) -> [u8; 32] {
        match self {
            Self::DpkBytes(bytes) => *blake3::hash(bytes).as_bytes(),
            Self::SourceBundle { files, .. } => compute_bundle_blake3(files),
        }
    }
}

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
