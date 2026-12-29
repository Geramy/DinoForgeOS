//! Multi-ISA Loom shader parser and `loomc` compilation verification.

use std::collections::BTreeMap;

use dinopkg_core::PackageManifest;
use runtime_loom_compiler::{LoomCodeObjectHeader, compile_loom_source, parse_loom_source};

use super::GATE_NUM;
use crate::events::{GateDiagnostic, GateEventSink, emit_log};

/// Canonical DinoForgeOS GPU + CPU targets verified by `loomc` in Gate 2.
pub const LOOM_VERIFICATION_TARGETS: &[(&str, &str)] = &[
    ("RDNA", "gfx1151"),
    ("Apple AGX", "apple-m5-max-gpu"),
    ("Adreno", "adreno_830"),
    ("Maxwell", "gm20b"),
    ("CPU", "cpu"),
];

pub(super) fn verify_loom_shaders(
    manifest: &PackageManifest,
    files: &BTreeMap<String, &[u8]>,
    sub_id: &str,
    sink: &dyn GateEventSink,
    diagnostics: &mut Vec<GateDiagnostic>,
) {
    for shader in &manifest.loom_shaders {
        let Some(src_bytes) = files.get(&shader.source) else {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                "Package.toml",
                1,
                "G2_LOOM_MISSING_SOURCE",
                format!(
                    "declared Loom shader '{}' references missing file '{}'",
                    shader.name, shader.source
                ),
            ));
            continue;
        };

        let Ok(src) = core::str::from_utf8(src_bytes) else {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                &shader.source,
                1,
                "G2_LOOM_UTF8",
                "Loom shader source is not valid UTF-8",
            ));
            continue;
        };

        // Pre-validate top-level syntax so non-Loom garbage is rejected cleanly with line numbers.
        if let Some((bad_line, bad_msg)) = find_invalid_top_level_loom_syntax(src) {
            diagnostics.push(GateDiagnostic::error(
                GATE_NUM,
                &shader.source,
                bad_line,
                "G2_LOOM_SYNTAX",
                bad_msg,
            ));
            continue;
        }

        // Parse AST first to verify entry existence cleanly.
        match parse_loom_source(src) {
            Ok(module) => {
                if !module.kernels.iter().any(|k| k.name == shader.entry) {
                    diagnostics.push(GateDiagnostic::error(
                        GATE_NUM,
                        &shader.source,
                        1,
                        "G2_LOOM_MISSING_ENTRY",
                        format!(
                            "declared entry '@kernel fn {}' not found in '{}'",
                            shader.entry, shader.source
                        ),
                    ));
                    continue;
                }
            }
            Err(e) => {
                let err_line = locate_loom_error_line(src, &e.message);
                diagnostics.push(GateDiagnostic::error(
                    GATE_NUM,
                    &shader.source,
                    err_line,
                    "G2_LOOM_PARSE_ERROR",
                    e.message,
                ));
                continue;
            }
        }

        // Compile across ALL DinoForge GPU + CPU target ISAs (`RDNA`, `Apple AGX`, `Adreno`, `Maxwell`, `CPU`).
        for &(family_label, target_isa) in LOOM_VERIFICATION_TARGETS {
            match compile_loom_source(src, target_isa) {
                Ok(kernels) => {
                    for k in &kernels {
                        if let Err(e) = LoomCodeObjectHeader::parse(&k.code_object) {
                            diagnostics.push(GateDiagnostic::error(
                                GATE_NUM,
                                &shader.source,
                                1,
                                "G2_LOOM_CODEOBJ_INVALID",
                                format!(
                                    "LOOM v1 code object verification failed for {family_label} ({target_isa}): {e}"
                                ),
                            ));
                        }
                    }
                    emit_log(
                        sink,
                        sub_id,
                        GATE_NUM,
                        format!(
                            "loomc [{family_label} / {target_isa}] compiled '{}' ({} kernel(s))",
                            shader.source,
                            kernels.len()
                        ),
                        None,
                    );
                }
                Err(e) => {
                    let err_line = locate_loom_error_line(src, &e.message);
                    diagnostics.push(GateDiagnostic::error(
                        GATE_NUM,
                        &shader.source,
                        err_line,
                        "G2_LOOM_COMPILE_ERROR",
                        format!("loomc failed for {family_label} ({target_isa}): {e}"),
                    ));
                }
            }
        }
    }
}

fn find_invalid_top_level_loom_syntax(src: &str) -> Option<(u32, String)> {
    let mut brace_depth = 0isize;
    for (idx, raw) in src.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let code = raw.split("//").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if brace_depth == 0 {
            let valid_top = code.starts_with("module ")
                || code.starts_with("extern ")
                || code.starts_with("@kernel")
                || code.starts_with("fn ")
                || code == "{"
                || code == "}";
            if !valid_top {
                return Some((
                    line_no,
                    format!("unexpected top-level token in .loom shader: '{code}'"),
                ));
            }
        }
        for ch in code.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => {
                    brace_depth -= 1;
                    if brace_depth < 0 {
                        return Some((line_no, "unmatched closing '}' in .loom shader".to_owned()));
                    }
                }
                _ => {}
            }
        }
    }
    if brace_depth != 0 {
        return Some((
            src.lines().count().max(1) as u32,
            "unclosed '{' block in .loom shader".to_owned(),
        ));
    }
    None
}

fn locate_loom_error_line(src: &str, err_msg: &str) -> u32 {
    if err_msg.contains("let") {
        for (i, l) in src.lines().enumerate() {
            if l.contains("let") && (!l.contains(';') || !l.contains('=')) {
                return (i + 1) as u32;
            }
        }
    }
    if err_msg.contains("missing ';'") {
        for (i, l) in src.lines().enumerate() {
            let t = l.split("//").next().unwrap_or("").trim();
            if !t.is_empty()
                && !t.ends_with(';')
                && !t.ends_with('{')
                && !t.ends_with('}')
                && !t.starts_with("@kernel")
                && !t.starts_with("fn ")
            {
                return (i + 1) as u32;
            }
        }
    }
    1
}
