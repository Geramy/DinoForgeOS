//! Gate 1: Publisher Ed25519 signature, anti-replay nonce/window, and `Package.toml` validation.

mod replay;

use dinopkg_core::{DpkArchive, PackageManifest, verify_ed25519_strict};

use crate::events::{GateDiagnostic, GateEventSink, emit_diag, emit_log, now_ms};
use crate::types::{
    SubmissionInput, SubmissionPayload, VerifierConfig, submission_signing_transcript,
};

pub use replay::{InMemoryReplayGuard, ReplayGuard};

pub const GATE_NUM: u8 = 1;
pub const GATE_NAME: &str = "Signature, Anti-Replay & Manifest Validation";

/// Verified artifacts produced by Gate 1 for downstream gates.
#[derive(Debug, Clone)]
pub struct Gate1Output {
    pub manifest: PackageManifest,
    pub manifest_toml: String,
    pub parsed_archive: Option<DpkArchive>,
}

pub fn run_gate1(
    input: &SubmissionInput,
    config: &VerifierConfig,
    replay_guard: &dyn ReplayGuard,
    sink: &dyn GateEventSink,
) -> std::result::Result<Gate1Output, (String, Vec<GateDiagnostic>)> {
    let mut diagnostics = Vec::new();
    let sub_id = &input.submission_id;

    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        format!(
            "Validating Package.toml schema, anti-replay nonce, and Ed25519 publisher signature for '{}'",
            input.package_name
        ),
        Some(10),
    );

    // 1. Validate bundle paths or parse .dpk archive first.
    let (manifest, manifest_toml, parsed_archive) = match &input.payload {
        SubmissionPayload::SourceBundle { files, .. } => {
            for path in files.keys() {
                if let Err(reason) = validate_relative_path(path) {
                    let d = GateDiagnostic::error(
                        GATE_NUM,
                        path.clone(),
                        1,
                        "G1_PATH_TRAVERSAL",
                        format!("unsafe bundle path '{path}': {reason}"),
                    );
                    emit_diag(sink, sub_id, &d);
                    diagnostics.push(d);
                    return Err((format!("unsafe path traversal in bundle: {path}"), diagnostics));
                }
            }

            let Some(toml_bytes) = files.get("Package.toml") else {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    "Package.toml",
                    1,
                    "G1_MISSING_MANIFEST",
                    "submission bundle is missing required Package.toml",
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                return Err(("missing Package.toml".to_owned(), diagnostics));
            };

            let Ok(toml_str) = core::str::from_utf8(toml_bytes) else {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    "Package.toml",
                    1,
                    "G1_MANIFEST_UTF8",
                    "Package.toml is not valid UTF-8",
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                return Err(("Package.toml is not valid UTF-8".to_owned(), diagnostics));
            };

            let manifest = parse_and_diagnose_manifest(toml_str, sub_id, sink, &mut diagnostics)?;
            (manifest, toml_str.to_owned(), None)
        }
        SubmissionPayload::DpkBytes(bytes) => {
            let archive = DpkArchive::from_dpk_bytes(bytes).map_err(|e| {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    "package.dpk",
                    1,
                    "G1_ARCHIVE_INVALID",
                    format!("failed to parse/verify .dpk archive: {e}"),
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d.clone());
                (format!("invalid .dpk archive: {e}"), diagnostics.clone())
            })?;
            let toml_str = archive.manifest.to_toml_string().map_err(|e| {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    "Package.toml",
                    1,
                    "G1_MANIFEST_INVALID",
                    e.to_string(),
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d.clone());
                (e.to_string(), diagnostics.clone())
            })?;
            (archive.manifest.clone(), toml_str, Some(archive))
        }
    };

    emit_log(sink, sub_id, GATE_NUM, "Declarative Package.toml schema validated", Some(35));

    // 2. Submission header metadata must match manifest exactly.
    if manifest.name != input.package_name
        || manifest.version.to_string() != input.version
        || manifest.arch.as_str() != input.arch
        || manifest.publisher_id != input.publisher_id
    {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "Package.toml",
            1,
            "G1_METADATA_MISMATCH",
            format!(
                "submission header ({} {} {} by {}) does not match Package.toml ({} {} {} by {})",
                input.package_name,
                input.version,
                input.arch,
                input.publisher_id,
                manifest.name,
                manifest.version,
                manifest.arch.as_str(),
                manifest.publisher_id,
            ),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err((
            "submission metadata does not match Package.toml".to_owned(),
            diagnostics,
        ));
    }

    // 3. Monotonic version enforcement against prior release.
    if let Some(prior) = &input.prior_version
        && &manifest.version <= prior
    {
        let line = find_toml_key_line(&manifest_toml, "version").unwrap_or(1);
        let d = GateDiagnostic::error(
            GATE_NUM,
            "Package.toml",
            line,
            "G1_NON_MONOTONIC_VERSION",
            format!(
                "version {} must be strictly greater than prior published version {}",
                manifest.version, prior
            ),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err((
            format!("non-monotonic version {} <= {}", manifest.version, prior),
            diagnostics,
        ));
    }

    // 4. Anti-replay: nonce format, timestamp skew window, and replay cache check.
    if input.nonce.is_empty()
        || input.nonce.len() > 128
        || !input
            .nonce
            .bytes()
            .all(|b| b.is_ascii_graphic())
    {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "submission.sig",
            1,
            "G1_INVALID_NONCE",
            "submission nonce must be 1..=128 printable ASCII characters",
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err(("invalid submission nonce".to_owned(), diagnostics));
    }

    let now = now_ms();
    let skew = now.abs_diff(input.timestamp_ms);
    if skew > config.max_clock_skew_ms {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "submission.sig",
            1,
            "G1_TIMESTAMP_EXPIRED",
            format!(
                "submission timestamp {} is outside allowed clock skew window ({} ms; skew={} ms)",
                input.timestamp_ms, config.max_clock_skew_ms, skew
            ),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err(("submission timestamp outside anti-replay window".to_owned(), diagnostics));
    }

    if let Err(msg) = replay_guard.check_and_record(
        &input.publisher_id,
        &input.nonce,
        input.timestamp_ms,
        now,
        config.max_clock_skew_ms,
    ) {
        let d = GateDiagnostic::error(GATE_NUM, "submission.sig", 1, "G1_REPLAY_DETECTED", msg.clone());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err((msg, diagnostics));
    }

    emit_log(sink, sub_id, GATE_NUM, "Anti-replay nonce and monotonic version verified", Some(65));

    // 5. Strict Ed25519 publisher signature verification.
    let manifest_b3 = manifest.blake3_digest().map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "Package.toml", 1, "G1_MANIFEST_HASH", e.to_string());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d.clone());
        (e.to_string(), diagnostics.clone())
    })?;
    let content_b3 = input.payload.content_blake3();
    let transcript = submission_signing_transcript(
        &manifest_b3,
        &content_b3,
        &manifest.publisher_id,
        &input.nonce,
        input.timestamp_ms,
    );

    if let Err(e) = verify_ed25519_strict(
        &input.publisher_pubkey,
        &transcript,
        &input.publisher_signature,
    ) {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "submission.sig",
            1,
            "G1_BAD_SIGNATURE",
            format!("publisher Ed25519 signature verification failed: {e}"),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err((format!("Ed25519 signature verification failed: {e}"), diagnostics));
    }

    if let (Some(env), Some(archive)) = (&input.package_envelope, &parsed_archive)
        && let Err(e) = env.verify_publisher(
            &manifest,
            &archive.archive_blake3,
            Some(&input.publisher_pubkey),
        )
    {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "package.sig",
            1,
            "G1_BAD_ENVELOPE_SIGNATURE",
            format!("package envelope Ed25519 verification failed: {e}"),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        return Err((format!("package envelope signature failed: {e}"), diagnostics));
    }

    emit_log(sink, sub_id, GATE_NUM, "Ed25519 publisher signature verified", Some(100));

    Ok(Gate1Output {
        manifest,
        manifest_toml,
        parsed_archive,
    })
}

fn parse_and_diagnose_manifest(
    toml_str: &str,
    sub_id: &str,
    sink: &dyn GateEventSink,
    diagnostics: &mut Vec<GateDiagnostic>,
) -> std::result::Result<PackageManifest, (String, Vec<GateDiagnostic>)> {
    match PackageManifest::parse_toml(toml_str) {
        Ok(m) => Ok(m),
        Err(e) => {
            let (code, line) = match &e {
                dinopkg_core::DinopkgError::ForbiddenInstallScript(key) => (
                    "G1_FORBIDDEN_SCRIPT",
                    find_toml_key_line(toml_str, key).unwrap_or(1),
                ),
                dinopkg_core::DinopkgError::UnsafePath { path, .. } => (
                    "G1_PATH_TRAVERSAL",
                    find_toml_value_line(toml_str, path).unwrap_or(1),
                ),
                dinopkg_core::DinopkgError::InvalidManifest { field, .. } => (
                    "G1_MANIFEST_INVALID",
                    find_toml_key_line(toml_str, field).unwrap_or(1),
                ),
                _ => ("G1_TOML_PARSE", 1),
            };
            let d = GateDiagnostic::error(GATE_NUM, "Package.toml", line, code, e.to_string());
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            Err((e.to_string(), diagnostics.clone()))
        }
    }
}

fn validate_relative_path(path: &str) -> core::result::Result<(), &'static str> {
    if path.is_empty() {
        return Err("empty path");
    }
    if path.contains('\0') {
        return Err("NUL byte in path");
    }
    if path.starts_with('/') {
        return Err("absolute path is forbidden");
    }
    if path.contains('\\') {
        return Err("backslash separator is forbidden");
    }
    for seg in path.split('/') {
        if seg.is_empty() {
            return Err("empty path segment");
        }
        if seg == "." || seg == ".." {
            return Err("'.' or '..' traversal segment is forbidden");
        }
    }
    Ok(())
}

fn find_toml_key_line(toml_str: &str, key: &str) -> Option<u32> {
    let base = key.rsplit('.').next().unwrap_or(key);
    for (idx, line) in toml_str.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with(base)
            || trimmed.starts_with(&format!("[{base}"))
            || trimmed.starts_with(&format!("[[{base}"))
        {
            return Some((idx + 1) as u32);
        }
    }
    None
}

fn find_toml_value_line(toml_str: &str, needle: &str) -> Option<u32> {
    for (idx, line) in toml_str.lines().enumerate() {
        if line.contains(needle) {
            return Some((idx + 1) as u32);
        }
    }
    None
}
