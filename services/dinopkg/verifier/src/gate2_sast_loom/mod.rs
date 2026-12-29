//! Gate 2: Source SAST, dependency CVE advisory checks, and multi-ISA Loom shader compilation.

mod advisory;
mod loom;
mod sast;

use std::collections::BTreeMap;

use dinopkg_core::{DpkArchive, PackageManifest};

use self::advisory::check_dependencies_and_advisories;
use self::loom::verify_loom_shaders;
use self::sast::{is_binary_blob, scan_source_file};
use crate::events::{
    DiagnosticSeverity, GateDiagnostic, GateEventSink, emit_diag, emit_log,
};
use crate::types::{SubmissionInput, SubmissionPayload, VerifierConfig};

pub use self::loom::LOOM_VERIFICATION_TARGETS;

pub const GATE_NUM: u8 = 2;
pub const GATE_NAME: &str = "SAST, Dependency Advisory & Multi-ISA Loom Shader Check";

pub fn run_gate2(
    input: &SubmissionInput,
    manifest: &PackageManifest,
    parsed_archive: Option<&DpkArchive>,
    config: &VerifierConfig,
    sink: &dyn GateEventSink,
) -> std::result::Result<(), (String, Vec<GateDiagnostic>)> {
    let sub_id = &input.submission_id;
    let mut diagnostics = Vec::new();

    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        "Running source SAST, secret/fork/FFI scan, dependency advisory check, and multi-ISA loomc",
        Some(10),
    );

    // Collect text files from bundle or archive.
    let files_map: BTreeMap<String, &[u8]> = match &input.payload {
        SubmissionPayload::SourceBundle { files, .. } => files
            .iter()
            .map(|(k, v)| (k.clone(), v.as_slice()))
            .collect(),
        SubmissionPayload::DpkBytes(_) => {
            let mut m = BTreeMap::new();
            if let Some(arch) = parsed_archive {
                for entry in &arch.entries {
                    if !entry.meta.is_symlink {
                        m.insert(entry.meta.path.clone(), entry.data.as_slice());
                    }
                }
            }
            m
        }
    };

    // 1. Source SAST across all non-binary source/config files.
    for (path, data) in &files_map {
        if is_binary_blob(path, data) {
            continue;
        }
        if let Ok(text) = core::str::from_utf8(data) {
            scan_source_file(path, text, &mut diagnostics);
        }
    }
    emit_log(sink, sub_id, GATE_NUM, "Source SAST completed", Some(40));

    // 2. Dependency checksum & CVE advisory check.
    check_dependencies_and_advisories(manifest, &files_map, config, &mut diagnostics);
    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        "Dependency checksum and CVE advisory check completed",
        Some(65),
    );

    // 3. Multi-ISA loomc compilation across RDNA, Apple AGX, Adreno, Maxwell, and CPU.
    verify_loom_shaders(manifest, &files_map, sub_id, sink, &mut diagnostics);
    emit_log(
        sink,
        sub_id,
        GATE_NUM,
        "Multi-ISA loomc compilation across RDNA, Apple AGX, Adreno, Maxwell, and CPU completed",
        Some(100),
    );

    for d in &diagnostics {
        emit_diag(sink, sub_id, d);
    }

    let errors: Vec<&GateDiagnostic> = diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .collect();
    if !errors.is_empty() {
        let first = errors[0];
        let reason = format!(
            "{} error(s) in Gate 2 (first at {}:{}: [{}] {})",
            errors.len(),
            first.file,
            first.line,
            first.code,
            first.message
        );
        return Err((reason, diagnostics));
    }

    Ok(())
}
