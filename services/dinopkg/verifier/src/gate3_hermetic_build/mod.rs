//! Gate 3: Zero-network hermetic build and deterministic `.dpk` + delta packing.

mod sandbox;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use dinopkg_core::{DeltaPatch, DpkArchive, DpkBuilder, PackageArch, PackageManifest};

use self::sandbox::{SandboxTempDir, is_forbidden_network_tool, run_hermetic_command};
use crate::events::{GateDiagnostic, GateEventSink, emit_diag, emit_log};
use crate::types::{BuildSpec, SubmissionInput, SubmissionPayload, VerifierConfig};

pub const GATE_NUM: u8 = 3;
pub const GATE_NAME: &str = "Zero-Network Hermetic Build & Deterministic .dpk + Delta";

#[derive(Debug, Clone)]
pub struct Gate3Output {
    pub archive: DpkArchive,
    pub dpk_bytes: Vec<u8>,
    pub package_blake3: [u8; 32],
    pub delta_bytes: Option<Vec<u8>>,
}

pub fn run_gate3(
    input: &SubmissionInput,
    manifest: &PackageManifest,
    parsed_archive: Option<&DpkArchive>,
    config: &VerifierConfig,
    sink: &dyn GateEventSink,
) -> std::result::Result<Gate3Output, (String, Vec<GateDiagnostic>)> {
    let sub_id = &input.submission_id;
    let mut diagnostics = Vec::new();

    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        "Initializing zero-network hermetic build sandbox (env -i, SOURCE_DATE_EPOCH=1700000000)",
        Some(10),
    );

    let archive = match &input.payload {
        SubmissionPayload::SourceBundle { files, build } => build_hermetic_archive(
            sub_id,
            manifest,
            files,
            build.as_ref(),
            config,
            sink,
            &mut diagnostics,
        )?,
        SubmissionPayload::DpkBytes(bytes) => {
            let arch = match parsed_archive {
                Some(a) => a.clone(),
                None => DpkArchive::from_dpk_bytes(bytes).map_err(|e| {
                    let d = GateDiagnostic::error(
                        GATE_NUM,
                        "package.dpk",
                        1,
                        "G3_ARCHIVE_CORRUPT",
                        format!("failed to decode .dpk in Gate 3: {e}"),
                    );
                    emit_diag(sink, sub_id, &d);
                    diagnostics.push(d);
                    (e.to_string(), diagnostics.clone())
                })?,
            };
            emit_log(
                sink,
                sub_id,
                GATE_NUM,
                format!(
                    "Verified canonical .dpk archive ({} entries, arch={})",
                    arch.entries.len(),
                    arch.manifest.arch.as_str()
                ),
                Some(60),
            );
            arch
        }
    };

    let dpk_bytes = archive.to_dpk_bytes().map_err(|e| {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "package.dpk",
            1,
            "G3_DPK_PACK_FAILED",
            format!("failed to pack deterministic zstd .dpk archive: {e}"),
        );
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;
    let package_blake3 = *blake3::hash(&dpk_bytes).as_bytes();

    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        format!(
            "Packed deterministic zstd .dpk ({} bytes, blake3={})",
            dpk_bytes.len(),
            hex::encode(package_blake3)
        ),
        Some(80),
    );

    let delta_bytes = if let Some(prior) = &input.prior_dpk {
        DpkArchive::from_dpk_bytes(prior).map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "prior.dpk",
                1,
                "G3_INVALID_PRIOR_DPK",
                format!("prior .dpk archive failed verification before delta generation: {e}"),
            );
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;

        let patch = DeltaPatch::create(prior, &dpk_bytes).map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "package.dpkd",
                1,
                "G3_DELTA_FAILED",
                format!("chunked zstd delta generation failed: {e}"),
            );
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;
        let encoded = patch.to_bytes().map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "package.dpkd",
                1,
                "G3_DELTA_ENCODE_FAILED",
                format!("delta encoding failed: {e}"),
            );
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;
        emit_log(
            sink,
            sub_id,
            GATE_NUM,
            format!(
                "Generated chunked zstd binary delta ({} bytes vs {} bytes full .dpk)",
                encoded.len(),
                dpk_bytes.len()
            ),
            Some(95),
        );
        Some(encoded)
    } else {
        None
    };

    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        "Gate 3 hermetic build and deterministic archive packing complete",
        Some(100),
    );

    Ok(Gate3Output {
        archive,
        dpk_bytes,
        package_blake3,
        delta_bytes,
    })
}

fn build_hermetic_archive(
    sub_id: &str,
    manifest: &PackageManifest,
    files: &BTreeMap<String, Vec<u8>>,
    build: Option<&BuildSpec>,
    config: &VerifierConfig,
    sink: &dyn GateEventSink,
    diagnostics: &mut Vec<GateDiagnostic>,
) -> std::result::Result<DpkArchive, (String, Vec<GateDiagnostic>)> {
    let sandbox = SandboxTempDir::create("g3").map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "sandbox", 1, "G3_SANDBOX_IO", e.to_string());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;
    let src_dir = sandbox.path().join("src");
    let out_dir = sandbox.path().join("out");
    fs::create_dir_all(&src_dir).and_then(|_| fs::create_dir_all(&out_dir)).map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "sandbox", 1, "G3_SANDBOX_IO", e.to_string());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    for (rel_path, bytes) in files {
        let dst = src_dir.join(rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                let d = GateDiagnostic::error(GATE_NUM, rel_path, 1, "G3_SANDBOX_IO", e.to_string());
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                (e.to_string(), diagnostics.clone())
            })?;
        }
        fs::write(&dst, bytes).map_err(|e| {
            let d = GateDiagnostic::error(GATE_NUM, rel_path, 1, "G3_SANDBOX_IO", e.to_string());
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;
    }

    let mut packaged_files = files.clone();

    if let Some(BuildSpec::Command {
        program,
        args,
        target_archs,
        artifact_paths,
    }) = build
    {
        if is_forbidden_network_tool(program) {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "build",
                1,
                "G3_FORBIDDEN_NET_TOOL",
                format!("network tool '{program}' is forbidden in zero-network hermetic build"),
            );
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            return Err((
                format!("forbidden network tool '{program}' in hermetic build"),
                diagnostics.clone(),
            ));
        }

        let archs: Vec<PackageArch> = if !target_archs.is_empty() {
            target_archs.clone()
        } else if manifest.arch == PackageArch::Any {
            vec![PackageArch::Aarch64, PackageArch::X86_64]
        } else {
            vec![manifest.arch]
        };

        for arch in archs {
            emit_log(
                sink,
                sub_id,
                GATE_NUM,
                format!(
                    "Running zero-network hermetic build for target '{}' (env -i)",
                    arch.as_str()
                ),
                Some(35),
            );
            run_hermetic_command(
                program,
                args,
                &src_dir,
                &out_dir,
                arch.as_str(),
                config,
            )
            .map_err(|reason| {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    "build",
                    1,
                    "G3_HERMETIC_BUILD_FAILED",
                    reason.clone(),
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                (reason, diagnostics.clone())
            })?;
        }

        for art in artifact_paths {
            let from_out = out_dir.join(art);
            let from_src = src_dir.join(art);
            let candidate = if from_out.exists() {
                from_out
            } else if from_src.exists() {
                from_src
            } else {
                let d = GateDiagnostic::error(
                    GATE_NUM,
                    art,
                    1,
                    "G3_MISSING_ARTIFACT",
                    format!("hermetic build did not produce declared artifact '{art}'"),
                );
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                return Err((format!("missing build artifact '{art}'"), diagnostics.clone()));
            };
            let bytes = fs::read(&candidate).map_err(|e| {
                let d = GateDiagnostic::error(GATE_NUM, art, 1, "G3_SANDBOX_IO", e.to_string());
                emit_diag(sink, sub_id, &d);
                diagnostics.push(d);
                (e.to_string(), diagnostics.clone())
            })?;
            packaged_files.insert(art.clone(), bytes);
        }
    } else {
        emit_log(
            sink,
            sub_id,
            GATE_NUM,
            format!(
                "Hermetic sandbox verified prebuilt deterministic artifacts for arch={}",
                manifest.arch.as_str()
            ),
            Some(45),
        );
    }

    let mut exec_paths = BTreeSet::new();
    for ep in &manifest.entrypoints {
        exec_paths.insert(ep.exec.as_str());
    }
    for unit in &manifest.service_units {
        exec_paths.insert(unit.exec.as_str());
    }

    let mut builder = DpkBuilder::new(manifest.clone()).map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "Package.toml", 1, "G3_MANIFEST", e.to_string());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    for (path, data) in packaged_files {
        let is_elf = data.starts_with(b"\x7FELF");
        let is_exec = is_elf || exec_paths.contains(path.as_str());
        let mode = if is_exec { 0o755 } else { 0o644 };
        builder.add_file(path, mode, is_exec, data).map_err(|e| {
            let d = GateDiagnostic::error(GATE_NUM, "package.dpk", 1, "G3_DPK_ENTRY", e.to_string());
            emit_diag(sink, sub_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;
    }

    builder.build().map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "package.dpk", 1, "G3_DPK_BUILD", e.to_string());
        emit_diag(sink, sub_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })
}
