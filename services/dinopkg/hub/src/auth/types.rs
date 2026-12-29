use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::PackageSignatureEnvelope;
use serde::{Deserialize, Serialize};

use crate::error::{HubError, Result};
use crate::verifier::{BuildSpec, SubmissionPayload};

const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPublisherRequest {
    pub publisher_id: String,
    pub ed25519_pubkey: String,
    pub challenge: String,
    pub timestamp_ms: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadKind {
    Dpk,
    SourceBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitPackageRequest {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub nonce: String,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub envelope: Option<PackageSignatureEnvelope>,
    pub payload_kind: PayloadKind,
    #[serde(default)]
    pub dpk_base64: Option<String>,
    #[serde(default)]
    pub source_files: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub build_spec: Option<BuildSpec>,
    pub submission_signature: String,
    #[serde(default)]
    pub x509_cert_pem: Option<String>,
    #[serde(default)]
    pub x509_chain_pem: Option<String>,
    #[serde(default)]
    pub x509_signature: Option<String>,
    #[serde(default)]
    pub artifact_class: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueCertRequest {
    pub publisher_id: String,
    pub common_name: String,
    #[serde(default)]
    pub csr_pem: Option<String>,
    #[serde(default)]
    pub public_key_pem: Option<String>,
    #[serde(default)]
    pub validity_days: Option<u32>,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueCertResponse {
    pub serial_hex: String,
    pub publisher_id: String,
    pub subject_cn: String,
    pub tier: u8,
    pub policy_oid: String,
    pub spki_sha256: String,
    pub cert_pem: String,
    pub chain_pem: String,
    pub crl_url: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeCertRequest {
    pub publisher_id: String,
    pub serial_hex: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeCertResponse {
    pub serial_hex: String,
    pub publisher_id: String,
    pub revoked_at_ms: u64,
    pub revoke_reason: String,
    pub crl_number: u64,
    pub crl_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedSubmissionResponse {
    pub submission_id: String,
    pub status: String,
    pub stream_url: String,
    pub ws_url: String,
    pub status_url: String,
}

/// Verified intake bundle ready to pass to `VerificationDispatcher`.
pub struct VerifiedSubmissionIntake {
    pub submission_id: String,
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub publisher_id: String,
    pub publisher_pubkey: [u8; 32],
    pub publisher_signature: [u8; 64],
    pub package_envelope: Option<PackageSignatureEnvelope>,
    pub payload: SubmissionPayload,
    pub nonce: String,
    pub timestamp_ms: u64,
}

/// Short-lived challenge tracker preventing replay of publisher registration requests.
#[derive(Default, Clone)]
pub struct ChallengeStore {
    inner: Arc<Mutex<ChallengeState>>,
}

#[derive(Default)]
struct ChallengeState {
    issued: HashMap<String, (Option<String>, u64)>,
    used: HashMap<String, u64>,
}

impl ChallengeStore {
    pub fn issue(&self, publisher_id: Option<&str>) -> Result<ChallengeResponse> {
        let now = now_ms();
        let expires_at_ms = now.saturating_add(CHALLENGE_TTL_MS);
        let challenge = format!(
            "{}{}",
            hex::encode(uuid::Uuid::new_v4().as_bytes()),
            hex::encode(uuid::Uuid::new_v4().as_bytes())
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| HubError::Internal("challenge store mutex poisoned".to_owned()))?;
        prune_expired(&mut guard, now);
        guard.issued.insert(
            challenge.clone(),
            (publisher_id.map(str::to_owned), expires_at_ms),
        );
        Ok(ChallengeResponse {
            challenge,
            expires_at_ms,
        })
    }

    pub fn consume(&self, challenge: &str, publisher_id: &str) -> Result<()> {
        let now = now_ms();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| HubError::Internal("challenge store mutex poisoned".to_owned()))?;
        prune_expired(&mut guard, now);

        if guard.used.contains_key(challenge) {
            return Err(HubError::Conflict(
                "registration challenge already consumed".to_owned(),
            ));
        }

        if let Some((bound_pub, expires_at)) = guard.issued.remove(challenge) {
            if now > expires_at {
                return Err(HubError::Unauthorized(
                    "registration challenge expired".to_owned(),
                ));
            }
            if let Some(expected) = bound_pub
                && expected != publisher_id
            {
                return Err(HubError::Unauthorized(
                    "registration challenge issued for a different publisher".to_owned(),
                ));
            }
        }
        guard
            .used
            .insert(challenge.to_owned(), now.saturating_add(CHALLENGE_TTL_MS));
        Ok(())
    }
}

fn prune_expired(state: &mut ChallengeState, now: u64) {
    state.issued.retain(|_, (_, exp)| *exp >= now);
    state.used.retain(|_, exp| *exp >= now);
}

/// Canonical domain-separated transcript signed for `POST /v1/publishers/register`.
pub fn publisher_registration_transcript(
    publisher_id: &str,
    pubkey: &[u8; 32],
    challenge: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96 + publisher_id.len() + challenge.len());
    msg.extend_from_slice(b"DINOPKG-PUBLISHER-REG-V1\0");
    push_len_prefixed(&mut msg, publisher_id.as_bytes());
    msg.extend_from_slice(pubkey);
    push_len_prefixed(&mut msg, challenge.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

/// Canonical domain-separated transcript signed for `POST /v1/certs/issue`.
pub fn cert_issue_transcript(
    publisher_id: &str,
    common_name: &str,
    key_material_pem: &str,
    validity_days: u32,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + key_material_pem.len());
    msg.extend_from_slice(b"DINOPKG-CERT-ISSUE-V1\0");
    push_len_prefixed(&mut msg, publisher_id.as_bytes());
    push_len_prefixed(&mut msg, common_name.as_bytes());
    push_len_prefixed(&mut msg, key_material_pem.as_bytes());
    msg.extend_from_slice(&validity_days.to_le_bytes());
    push_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}

/// Canonical domain-separated transcript signed for `POST /v1/certs/revoke`.
pub fn cert_revoke_transcript(
    publisher_id: &str,
    serial_hex: &str,
    reason: &str,
    nonce: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"DINOPKG-CERT-REVOKE-V1\0");
    push_len_prefixed(&mut msg, publisher_id.as_bytes());
    push_len_prefixed(&mut msg, serial_hex.as_bytes());
    push_len_prefixed(&mut msg, reason.as_bytes());
    push_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    msg
}


pub(super) fn push_len_prefixed(dst: &mut Vec<u8>, slice: &[u8]) {
    dst.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    dst.extend_from_slice(slice);
}


pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
