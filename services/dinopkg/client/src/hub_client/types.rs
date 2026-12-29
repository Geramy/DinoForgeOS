use std::collections::BTreeMap;
use std::ops::ControlFlow;

use dinopkg_core::{
    Checkpoint, ConsistencyProof, InclusionProof, PackageArch, PackageSignatureEnvelope,
};
use serde::{Deserialize, Serialize};

use super::wire::{http_request, stream_sse};
use crate::error::Result;

pub const DEFAULT_HUB_URL: &str = "https://hub.dinoforge.org";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubPackageItem {
    pub name: String,
    pub version: String,
    pub arch: PackageArch,
    pub publisher_id: String,
    pub manifest_blake3: String,
    pub archive_blake3: String,
    pub dpk_blake3: String,
    pub size_bytes: u64,
    pub envelope: PackageSignatureEnvelope,
    pub log_index: u64,
    pub yanked: bool,
    pub created_at: u64,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubPackageIndexResponse {
    pub packages: Vec<HubPackageItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubCheckpointResponse {
    pub checkpoint: Checkpoint,
    pub tree_size: u64,
    pub root_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubProofResponse {
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub checkpoint: Checkpoint,
    pub inclusion_proof: InclusionProof,
    #[serde(default)]
    pub consistency_proof: Option<ConsistencyProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitPackageRequest {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub envelope: Option<PackageSignatureEnvelope>,
    pub payload_kind: String,
    pub dpk_base64: String,
    pub submission_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitAcceptedResponse {
    pub submission_id: String,
    pub status: String,
    #[serde(default)]
    pub stream_url: Option<String>,
    #[serde(default)]
    pub events_url: Option<String>,
    #[serde(default)]
    pub status_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionStatusResponse {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub status: String,
    #[serde(default)]
    pub current_gate: u8,
    #[serde(default)]
    pub diagnostics: Vec<serde_json::Value>,
    #[serde(default)]
    pub package_blake3: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Static-dispatch HTTP/SSE transport trait (zero `dyn` on client paths).
pub trait HttpTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse>;

    fn stream_sse<F>(&self, url: &str, on_data: F) -> Result<bool>
    where
        F: FnMut(&str) -> Result<ControlFlow<()>>;
}

/// Live TCP/HTTP1.1 + HTTPS(curl) transport used by `dino` on device.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveHttpTransport;

impl HttpTransport for LiveHttpTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        http_request(method, url, headers, body)
    }

    fn stream_sse<F>(&self, url: &str, on_data: F) -> Result<bool>
    where
        F: FnMut(&str) -> Result<ControlFlow<()>>,
    {
        stream_sse(url, on_data)
    }
}
