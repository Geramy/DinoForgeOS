use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dinopkg_core::{DpkArchive, PackageManifest, verify_ed25519_strict};

use crate::db::{PublisherRecord, RegistryDb};
use crate::error::{HubError, Result};
use crate::pki::{HubPki, parse_artifact_class};
use crate::verifier::{
    SubmissionPayload, compute_bundle_blake3, submission_signing_transcript,
};
use super::types::{PayloadKind, SubmitPackageRequest, VerifiedSubmissionIntake, now_ms};

const MAX_CLOCK_SKEW_MS: u64 = 15 * 60 * 1_000;
const MAX_DPK_BYTES: usize = 128 * 1024 * 1024;
const MAX_BUNDLE_FILES: usize = 4_096;

pub fn verify_submission_intake(
    db: &RegistryDb,
    pki: Option<&HubPki>,
    req: SubmitPackageRequest,
) -> Result<VerifiedSubmissionIntake> {
    validate_safe_ident("publisher_id", &req.publisher_id)?;
    validate_safe_ident("package_name", &req.package_name)?;
    validate_nonce(&req.nonce)?;
    semver::Version::parse(&req.version)
        .map_err(|e| HubError::BadRequest(format!("invalid semver version: {e}")))?;
    if !matches!(req.arch.as_str(), "aarch64" | "x86_64" | "any") {
        return Err(HubError::BadRequest(format!(
            "unsupported package arch '{}'",
            req.arch
        )));
    }
    check_timestamp_fresh(req.timestamp_ms)?;

    let publisher = load_active_publisher(db, &req.publisher_id)?;
    let publisher_pubkey =
        decode_hex_fixed::<32>("publisher.ed25519_pubkey", &publisher.ed25519_pubkey)?;

    if let Some(env) = &req.envelope
        && env.publisher.ed25519_pubkey != publisher_pubkey
    {
        return Err(HubError::Unauthorized(
            "envelope publisher Ed25519 key does not match registered publisher key".to_owned(),
        ));
    }

    let (payload, manifest_b3, content_b3, x509_signed_payload) = match req.payload_kind {
        PayloadKind::Dpk => {
            let b64 = req
                .dpk_base64
                .as_deref()
                .ok_or_else(|| HubError::BadRequest("missing dpk_base64".to_owned()))?;
            let dpk_bytes = BASE64_STD
                .decode(b64.trim())
                .map_err(|e| HubError::BadRequest(format!("invalid dpk_base64: {e}")))?;
            if dpk_bytes.is_empty() || dpk_bytes.len() > MAX_DPK_BYTES {
                return Err(HubError::PayloadTooLarge(
                    "dpk payload empty or exceeds 128 MiB limit".to_owned(),
                ));
            }
            let archive = DpkArchive::from_dpk_bytes(&dpk_bytes)?;
            if archive.manifest.name != req.package_name
                || archive.manifest.version.to_string() != req.version
                || archive.manifest.arch.as_str() != req.arch
                || archive.manifest.publisher_id != req.publisher_id
            {
                return Err(HubError::BadRequest(
                    "submitted .dpk manifest does not match request metadata".to_owned(),
                ));
            }
            let env = req.envelope.as_ref().ok_or_else(|| {
                HubError::BadRequest("package signature envelope is required for dpk submissions".to_owned())
            })?;
            env.verify_publisher(
                &archive.manifest,
                &archive.archive_blake3,
                Some(&publisher_pubkey),
            )
            .map_err(|e| {
                HubError::Unauthorized(format!("envelope publisher signature invalid: {e}"))
            })?;
            let manifest_b3 = archive.manifest_blake3;
            let content_b3 = *blake3::hash(&dpk_bytes).as_bytes();
            let signed_bytes = dpk_bytes.clone();
            (
                SubmissionPayload::DpkBytes(dpk_bytes),
                manifest_b3,
                content_b3,
                Some(signed_bytes),
            )
        }
        PayloadKind::SourceBundle => {
            let encoded_files = req
                .source_files
                .as_ref()
                .ok_or_else(|| HubError::BadRequest("missing source_files".to_owned()))?;
            if encoded_files.is_empty() || encoded_files.len() > MAX_BUNDLE_FILES {
                return Err(HubError::BadRequest(
                    "source_files must contain 1..=4096 entries".to_owned(),
                ));
            }
            let mut decoded = BTreeMap::new();
            let mut total_bytes = 0usize;
            for (path, b64) in encoded_files {
                validate_bundle_rel_path(path)?;
                let raw = BASE64_STD.decode(b64.trim()).map_err(|e| {
                    HubError::BadRequest(format!("invalid base64 for source file '{path}': {e}"))
                })?;
                total_bytes = total_bytes
                    .checked_add(raw.len())
                    .ok_or_else(|| HubError::PayloadTooLarge("source bundle size overflow".to_owned()))?;
                if total_bytes > MAX_DPK_BYTES {
                    return Err(HubError::PayloadTooLarge(
                        "source bundle exceeds 128 MiB limit".to_owned(),
                    ));
                }
                decoded.insert(path.clone(), raw);
            }
            let toml_bytes = decoded.get("Package.toml").ok_or_else(|| {
                HubError::BadRequest("source_files missing Package.toml".to_owned())
            })?;
            let toml_str = core::str::from_utf8(toml_bytes)
                .map_err(|_| HubError::BadRequest("Package.toml is not valid UTF-8".to_owned()))?;
            let manifest = PackageManifest::parse_toml(toml_str)?;
            if manifest.name != req.package_name
                || manifest.version.to_string() != req.version
                || manifest.arch.as_str() != req.arch
                || manifest.publisher_id != req.publisher_id
            {
                return Err(HubError::BadRequest(
                    "source bundle Package.toml does not match request metadata".to_owned(),
                ));
            }
            let manifest_b3 = manifest.blake3_digest()?;
            let content_b3 = compute_bundle_blake3(&decoded);
            (
                SubmissionPayload::SourceBundle {
                    files: decoded,
                    build: req.build_spec,
                },
                manifest_b3,
                content_b3,
                None,
            )
        }
    };

    let sub_sig = decode_hex_fixed::<64>("submission_signature", &req.submission_signature)?;
    let transcript = submission_signing_transcript(
        &manifest_b3,
        &content_b3,
        &req.publisher_id,
        &req.nonce,
        req.timestamp_ms,
    );
    verify_ed25519_strict(&publisher_pubkey, &transcript, &sub_sig)
        .map_err(|e| HubError::Unauthorized(format!("submission_signature invalid: {e}")))?;

    match (&req.x509_cert_pem, &req.x509_signature) {
        (Some(cert_pem), Some(x509_sig)) => {
            let pki_mgr = pki.ok_or_else(|| {
                HubError::Forbidden("X.509 PKI trust store is not configured on this hub".to_owned())
            })?;
            let artifact_class = parse_artifact_class(req.artifact_class.as_deref())?;
            let signed_bytes = x509_signed_payload.as_deref().unwrap_or(&transcript);
            pki_mgr.verify_submission_x509(
                db,
                &req.publisher_id,
                cert_pem,
                req.x509_chain_pem.as_deref(),
                x509_sig,
                signed_bytes,
                artifact_class,
            )?;
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(HubError::BadRequest(
                "x509_cert_pem and x509_signature must both be provided together".to_owned(),
            ));
        }
        (None, None) => {}
    }

    let submission_id = uuid::Uuid::new_v4().to_string();
    db.record_submission_and_nonce(
        &submission_id,
        &req.package_name,
        &req.version,
        &req.arch,
        &req.publisher_id,
        &req.nonce,
        req.timestamp_ms,
    )?;

    Ok(VerifiedSubmissionIntake {
        submission_id,
        package_name: req.package_name,
        version: req.version,
        arch: req.arch,
        publisher_id: req.publisher_id,
        publisher_pubkey,
        publisher_signature: sub_sig,
        package_envelope: req.envelope,
        payload,
        nonce: req.nonce,
        timestamp_ms: req.timestamp_ms,
    })
}


pub(super) fn load_active_publisher(db: &RegistryDb, publisher_id: &str) -> Result<PublisherRecord> {
    let publisher = db
        .get_publisher(publisher_id)?
        .ok_or_else(|| HubError::Unauthorized(format!("unknown publisher '{publisher_id}'")))?;
    if publisher.status != "active" {
        return Err(HubError::Forbidden(format!(
            "publisher '{publisher_id}' is '{}'",
            publisher.status
        )));
    }
    Ok(publisher)
}


pub(super) fn validate_nonce(nonce: &str) -> Result<()> {
    if nonce.trim().is_empty()
        || nonce.len() > 128
        || !nonce.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(HubError::BadRequest(
            "nonce must be 1..=128 printable ASCII characters".to_owned(),
        ));
    }
    Ok(())
}


pub(super) fn validate_safe_ident(field: &str, s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 128
        || s.starts_with('.')
        || s.ends_with('.')
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HubError::BadRequest(format!("invalid {field} '{s}'")));
    }
    Ok(())
}


fn validate_bundle_rel_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('/')
        || path.contains('\\')
        || path.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(HubError::BadRequest(format!(
            "unsafe source bundle path '{path}'"
        )));
    }
    Ok(())
}


pub(super) fn check_timestamp_fresh(ts_ms: u64) -> Result<()> {
    if ts_ms == 0 {
        return Err(HubError::BadRequest("timestamp_ms must be non-zero".to_owned()));
    }
    let now = now_ms();
    let diff = now.abs_diff(ts_ms);
    if diff > MAX_CLOCK_SKEW_MS {
        return Err(HubError::Unauthorized(
            "request timestamp outside allowed anti-replay window".to_owned(),
        ));
    }
    Ok(())
}


pub fn decode_hex_fixed<const N: usize>(field: &str, hex_str: &str) -> Result<[u8; N]> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| HubError::BadRequest(format!("invalid hex in {field}: {e}")))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| HubError::BadRequest(format!("{field}: expected {N} bytes, got {}", v.len())))
}

