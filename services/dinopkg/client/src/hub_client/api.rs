use std::ops::ControlFlow;
use std::time::Duration;

use base64::Engine as _;
use dinopkg_core::{PackageArch, PackageManifest, PackageSignatureEnvelope, SigningKey};
use serde::{Deserialize, Serialize};

use super::types::{
    HttpResponse, HttpTransport, HubPackageIndexResponse, HubPackageItem, HubProofResponse,
    LiveHttpTransport, SubmissionStatusResponse, SubmitAcceptedResponse, SubmitPackageRequest,
};
use crate::consent::now_ns;
use crate::error::{ClientError, Result};
use crate::store::PackageStore;
use crate::verify::{TrustStore, VerifiedPackage, apply_delta_and_verify, verify_dpk_full};

/// Builds the canonical `DINOPKG-SUBMIT-V1` signature matching `dinopkg-hub` and `dinopkg-verifier`.
pub fn sign_hub_submission(
    manifest_blake3: &[u8; 32],
    content_blake3: &[u8; 32],
    publisher_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    signing_key: &SigningKey,
) -> String {
    let mut msg = Vec::with_capacity(128 + publisher_id.len() + nonce.len());
    msg.extend_from_slice(b"DINOPKG-SUBMIT-V1\0");
    msg.extend_from_slice(manifest_blake3);
    msg.extend_from_slice(content_blake3);
    push_lp(&mut msg, publisher_id.as_bytes());
    push_lp(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    hex::encode(signing_key.sign(&msg).to_bytes())
}

/// Downloads and cryptographically verifies a package using `LiveHttpTransport`.
pub fn fetch_and_verify_from_hub(
    hub_url: &str,
    store: &PackageStore,
    trust: &TrustStore,
    name: &str,
    version: Option<&str>,
    arch: PackageArch,
) -> Result<VerifiedPackage> {
    fetch_and_verify_from_hub_with(
        &LiveHttpTransport,
        hub_url,
        store,
        trust,
        name,
        version,
        arch,
    )
}

/// Downloads and verifies a package using an explicit static `HttpTransport`.
pub fn fetch_and_verify_from_hub_with<T: HttpTransport>(
    transport: &T,
    hub_url: &str,
    store: &PackageStore,
    trust: &TrustStore,
    name: &str,
    version: Option<&str>,
    arch: PackageArch,
) -> Result<VerifiedPackage> {
    let item = resolve_hub_package_with(transport, hub_url, name, version, arch)?;
    if item.yanked {
        return Err(ClientError::Verification(format!(
            "package '{} {}' has been yanked by registry",
            item.name, item.version
        )));
    }

    let from_size = trust.pinned_checkpoint.as_ref().map(|c| c.tree_size);
    let proof_url = match from_size {
        Some(sz) => join_url(hub_url, &format!("/v1/log/proof/{}?from_size={sz}", item.log_index)),
        None => join_url(hub_url, &format!("/v1/log/proof/{}", item.log_index)),
    };
    let proof_resp: HubProofResponse = get_json_with(transport, &proof_url)?;

    if let Some(base_dpk) = store.read_installed_dpk(&item.name)? {
        let base_b3 = hex::encode(blake3::hash(&base_dpk).as_bytes());
        let delta_url = join_url(hub_url, &format!("/v1/deltas/{base_b3}/{}", item.dpk_blake3));
        if let Ok(resp) = transport.request("GET", &delta_url, &[], None)
            && (200..300).contains(&resp.status)
        {
            return apply_delta_and_verify(
                &base_dpk,
                &resp.body,
                &item.envelope,
                &proof_resp.inclusion_proof,
                &proof_resp.checkpoint,
                proof_resp.consistency_proof.as_ref(),
                trust,
            );
        }
    }

    let dl_path = if item.download_url.is_empty() {
        format!(
            "/v1/packages/{}/{}/{}.dpk",
            item.name,
            item.version,
            item.arch.as_str()
        )
    } else {
        item.download_url.clone()
    };
    let dpk_url = if dl_path.starts_with("http://") || dl_path.starts_with("https://") {
        dl_path
    } else {
        join_url(hub_url, &dl_path)
    };
    let dpk_resp = transport.request("GET", &dpk_url, &[], None)?;
    if !(200..300).contains(&dpk_resp.status) {
        return Err(ClientError::Http {
            status: dpk_resp.status,
            message: String::from_utf8_lossy(&dpk_resp.body).into_owned(),
        });
    }

    verify_dpk_full(
        &dpk_resp.body,
        &item.envelope,
        &proof_resp.inclusion_proof,
        &proof_resp.checkpoint,
        proof_resp.consistency_proof.as_ref(),
        trust,
    )
}

pub fn resolve_hub_package(
    hub_url: &str,
    name: &str,
    version: Option<&str>,
    arch: PackageArch,
) -> Result<HubPackageItem> {
    resolve_hub_package_with(&LiveHttpTransport, hub_url, name, version, arch)
}

pub fn resolve_hub_package_with<T: HttpTransport>(
    transport: &T,
    hub_url: &str,
    name: &str,
    version: Option<&str>,
    arch: PackageArch,
) -> Result<HubPackageItem> {
    if let Some(ver) = version {
        let url = join_url(
            hub_url,
            &format!("/v1/packages/{name}/{ver}/{}", arch.as_str()),
        );
        return get_json_with(transport, &url);
    }

    let url = join_url(hub_url, &format!("/v1/packages?name={name}"));
    let idx: HubPackageIndexResponse = get_json_with(transport, &url)?;
    let mut matching: Vec<(semver::Version, HubPackageItem)> = idx
        .packages
        .into_iter()
        .filter(|p| {
            p.name == name && !p.yanked && (p.arch == arch || p.arch == PackageArch::Any)
        })
        .filter_map(|p| semver::Version::parse(&p.version).ok().map(|v| (v, p)))
        .collect();
    matching.sort_by(|a, b| a.0.cmp(&b.0));
    matching
        .pop()
        .map(|(_, item)| item)
        .ok_or_else(|| ClientError::NotFound(format!("package '{name}' for {}", arch.as_str())))
}

/// Submits a publisher-signed `.dpk` archive to `dinopkg-hub` (`POST /v1/submissions`).
pub fn submit_dpk_to_hub(
    hub_url: &str,
    manifest: &PackageManifest,
    dpk_bytes: &[u8],
    envelope: PackageSignatureEnvelope,
    signing_key: &SigningKey,
) -> Result<SubmitAcceptedResponse> {
    submit_dpk_to_hub_with(
        &LiveHttpTransport,
        hub_url,
        manifest,
        dpk_bytes,
        envelope,
        signing_key,
    )
}

pub fn submit_dpk_to_hub_with<T: HttpTransport>(
    transport: &T,
    hub_url: &str,
    manifest: &PackageManifest,
    dpk_bytes: &[u8],
    envelope: PackageSignatureEnvelope,
    signing_key: &SigningKey,
) -> Result<SubmitAcceptedResponse> {
    let version = manifest.version.to_string();
    let arch = manifest.arch.as_str();
    let timestamp_ms = now_ns() / 1_000_000;
    let nonce = format!("n-{}-{}", std::process::id(), now_ns());
    let manifest_b3 = manifest.blake3_digest()?;
    let content_b3 = *blake3::hash(dpk_bytes).as_bytes();
    let submission_signature = sign_hub_submission(
        &manifest_b3,
        &content_b3,
        &manifest.publisher_id,
        &nonce,
        timestamp_ms,
        signing_key,
    );

    let req = SubmitPackageRequest {
        package_name: manifest.name.clone(),
        version,
        arch: arch.to_owned(),
        publisher_id: manifest.publisher_id.clone(),
        nonce,
        timestamp_ms,
        envelope: Some(envelope),
        payload_kind: "dpk".to_owned(),
        dpk_base64: base64::engine::general_purpose::STANDARD.encode(dpk_bytes),
        submission_signature,
    };

    let endpoint = join_url(hub_url, "/v1/submissions");
    let resp = post_json_with(transport, &endpoint, &req)?;
    Ok(serde_json::from_slice(&resp.body)?)
}

/// Registers a publisher Ed25519 key with `dinopkg-hub` via challenge-response.
pub fn register_publisher_with_hub(
    hub_url: &str,
    publisher_id: &str,
    signing_key: &SigningKey,
) -> Result<serde_json::Value> {
    let ch_url = join_url(
        hub_url,
        &format!("/v1/publishers/challenge?publisher_id={publisher_id}"),
    );
    let ch_val: serde_json::Value = get_json(&ch_url)?;
    let challenge = ch_val["challenge"]
        .as_str()
        .ok_or_else(|| ClientError::Http {
            status: 502,
            message: "hub challenge missing 'challenge' field".to_owned(),
        })?;
    let pubkey = signing_key.verifying_key().to_bytes();
    let timestamp_ms = now_ns() / 1_000_000;

    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"DINOPKG-PUBLISHER-REG-V1\0");
    push_lp(&mut msg, publisher_id.as_bytes());
    msg.extend_from_slice(&pubkey);
    push_lp(&mut msg, challenge.as_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    let sig_hex = hex::encode(signing_key.sign(&msg).to_bytes());

    let reg_req = serde_json::json!({
        "publisher_id": publisher_id,
        "ed25519_pubkey": hex::encode(pubkey),
        "challenge": challenge,
        "timestamp_ms": timestamp_ms,
        "signature": sig_hex,
    });
    let resp = post_json(&join_url(hub_url, "/v1/publishers/register"), &reg_req)?;
    Ok(serde_json::from_slice(&resp.body)?)
}

pub fn get_submission_status(hub_url: &str, submission_id: &str) -> Result<SubmissionStatusResponse> {
    get_submission_status_with(&LiveHttpTransport, hub_url, submission_id)
}

pub fn get_submission_status_with<T: HttpTransport>(
    transport: &T,
    hub_url: &str,
    submission_id: &str,
) -> Result<SubmissionStatusResponse> {
    let url = join_url(hub_url, &format!("/v1/submissions/{submission_id}"));
    get_json_with(transport, &url)
}

/// Streams live SSE gate events from `/v1/submissions/:id/stream` (falling back to polling).
pub fn follow_submission<F>(
    hub_url: &str,
    submission_id: &str,
    stream_hint: Option<&str>,
    on_event: F,
) -> Result<SubmissionStatusResponse>
where
    F: FnMut(&str),
{
    follow_submission_with(&LiveHttpTransport, hub_url, submission_id, stream_hint, on_event)
}

pub fn follow_submission_with<T: HttpTransport, F>(
    transport: &T,
    hub_url: &str,
    submission_id: &str,
    stream_hint: Option<&str>,
    mut on_event: F,
) -> Result<SubmissionStatusResponse>
where
    F: FnMut(&str),
{
    let stream_path = stream_hint
        .map(str::to_owned)
        .unwrap_or_else(|| format!("/v1/submissions/{submission_id}/stream"));
    let stream_url = if stream_path.starts_with("http://") || stream_path.starts_with("https://") {
        stream_path
    } else {
        join_url(hub_url, &stream_path)
    };

    let streamed = transport.stream_sse(&stream_url, |data| {
        on_event(data);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
            let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
            if matches!(ty, "passed" | "rejected")
                || v.get("status")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| matches!(s, "accepted" | "rejected" | "failed"))
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    })?;

    if !streamed {
        for _ in 0..120 {
            let status = get_submission_status_with(transport, hub_url, submission_id)?;
            on_event(&serde_json::to_string(&status)?);
            if matches!(status.status.as_str(), "accepted" | "rejected" | "failed") {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    get_submission_status_with(transport, hub_url, submission_id)
}

pub fn join_url(base: &str, path: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/'))
}

pub fn get_json<T: for<'de> Deserialize<'de>>(url: &str) -> Result<T> {
    get_json_with(&LiveHttpTransport, url)
}

pub fn get_json_with<T: HttpTransport, R: for<'de> Deserialize<'de>>(
    transport: &T,
    url: &str,
) -> Result<R> {
    let resp = transport.request("GET", url, &[("Accept", "application/json")], None)?;
    if !(200..300).contains(&resp.status) {
        return Err(ClientError::Http {
            status: resp.status,
            message: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    Ok(serde_json::from_slice(&resp.body)?)
}

pub fn post_json<T: Serialize>(url: &str, payload: &T) -> Result<HttpResponse> {
    post_json_with(&LiveHttpTransport, url, payload)
}

pub fn post_json_with<T: HttpTransport, P: Serialize>(
    transport: &T,
    url: &str,
    payload: &P,
) -> Result<HttpResponse> {
    let body = serde_json::to_vec(payload)?;
    let resp = transport.request(
        "POST",
        url,
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(ClientError::Http {
            status: resp.status,
            message: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    Ok(resp)
}

fn push_lp(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    dst.extend_from_slice(bytes);
}
