//! Pipeline event emitters, outcome builders, and artifact persistence helpers.

use std::fs;
use std::time::Instant;

use crate::events::{GateDiagnostic, GateEvent, GateEventSink, now_ms};
use crate::gate1_sig;
use crate::gate2_sast_loom;
use crate::gate3_hermetic_build;
use crate::gate4_elf_audit;
use crate::gate5_smoke;
use crate::gate6_countersign;
use crate::types::VerificationOutcome;

pub(super) fn persist_verified_artifacts(
    out_dir: &std::path::Path,
    g3: &gate3_hermetic_build::Gate3Output,
    g6: &gate6_countersign::Gate6Output,
) -> std::io::Result<()> {
    fs::create_dir_all(out_dir)?;
    fs::write(out_dir.join("package.dpk"), &g3.dpk_bytes)?;
    if let Some(delta) = &g3.delta_bytes {
        fs::write(out_dir.join("package.dpkd"), delta)?;
    }
    if let Some(env) = &g6.signed_envelope {
        let json = serde_json::to_vec_pretty(env).map_err(std::io::Error::other)?;
        fs::write(out_dir.join("package.sig.json"), json)?;
    }
    let cs_json = serde_json::to_vec_pretty(&g6.counter_signature).map_err(std::io::Error::other)?;
    fs::write(out_dir.join("counter_signature.json"), cs_json)?;
    let cp_json = serde_json::to_vec_pretty(&g6.checkpoint).map_err(std::io::Error::other)?;
    fs::write(out_dir.join("checkpoint.json"), cp_json)?;
    Ok(())
}

pub(super) fn rejected_outcome(
    submission_id: String,
    final_gate: u8,
    diagnostics: Vec<GateDiagnostic>,
) -> VerificationOutcome {
    VerificationOutcome {
        accepted: false,
        submission_id,
        final_gate,
        diagnostics,
        dpk_bytes: None,
        delta_bytes: None,
        package_blake3: None,
        signed_envelope: None,
        counter_signature: None,
        merkle_proof: None,
        checkpoint: None,
    }
}

pub(super) fn emit_started(sink: &dyn GateEventSink, sub_id: &str, gate: u8, gate_name: &str) {
    sink.emit(GateEvent::Started {
        submission_id: sub_id.to_owned(),
        gate,
        gate_name: gate_name.to_owned(),
        timestamp_ms: now_ms(),
    });
}

pub(super) fn emit_passed(
    sink: &dyn GateEventSink,
    sub_id: &str,
    gate: u8,
    gate_name: &str,
    started_at: Instant,
    summary: String,
) {
    sink.emit(GateEvent::Passed {
        submission_id: sub_id.to_owned(),
        gate,
        gate_name: gate_name.to_owned(),
        duration_ms: started_at.elapsed().as_millis() as u64,
        summary,
        timestamp_ms: now_ms(),
    });
}

pub(super) fn emit_rejected(
    sink: &dyn GateEventSink,
    sub_id: &str,
    gate: u8,
    gate_name: &str,
    reason: String,
    diagnostics: Vec<GateDiagnostic>,
) {
    sink.emit(GateEvent::Rejected {
        submission_id: sub_id.to_owned(),
        gate,
        gate_name: gate_name.to_owned(),
        reason,
        diagnostics,
        timestamp_ms: now_ms(),
    });
}

pub(super) const fn gate_name_for(gate: u8) -> &'static str {
    match gate {
        1 => gate1_sig::GATE_NAME,
        2 => gate2_sast_loom::GATE_NAME,
        3 => gate3_hermetic_build::GATE_NAME,
        4 => gate4_elf_audit::GATE_NAME,
        5 => gate5_smoke::GATE_NAME,
        6 => gate6_countersign::GATE_NAME,
        _ => "Unknown Gate",
    }
}
