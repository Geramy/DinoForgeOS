//! Automated 6-gate submission verification pipeline orchestrator.

mod helpers;

use std::sync::Arc;
use std::time::Instant;

use dinopkg_core::{SigningKey, generate_keypair};

use self::helpers::{
    emit_passed, emit_rejected, emit_started, gate_name_for, persist_verified_artifacts,
    rejected_outcome,
};
use crate::error::{Result, VerifierError};
use crate::events::{GateDiagnostic, GateEventSink};
use crate::gate1_sig::{self, InMemoryReplayGuard, ReplayGuard};
use crate::gate2_sast_loom;
use crate::gate3_hermetic_build;
use crate::gate4_elf_audit;
use crate::gate5_smoke;
use crate::gate6_countersign::{self, TransparencyLog};
use crate::types::{SubmissionInput, VerificationOutcome, VerifierConfig};

/// Automated 6-gate submission verification pipeline for DinoForgeOS `.dpk` packages.
pub struct VerificationPipeline {
    config: VerifierConfig,
    registry_signing_key: SigningKey,
    replay_guard: Arc<dyn ReplayGuard>,
    transparency_log: Arc<TransparencyLog>,
}

impl VerificationPipeline {
    /// Creates a new pipeline using an explicit registry Ed25519 [`SigningKey`].
    pub fn new(config: VerifierConfig, registry_signing_key: SigningKey) -> Self {
        Self {
            config,
            registry_signing_key,
            replay_guard: Arc::new(InMemoryReplayGuard::new()),
            transparency_log: Arc::new(TransparencyLog::new()),
        }
    }

    /// Creates a pipeline with a freshly generated ephemeral registry Ed25519 keypair.
    pub fn with_ephemeral_key(config: VerifierConfig) -> Result<Self> {
        let (sk, _) = generate_keypair()?;
        Ok(Self::new(config, sk))
    }

    /// Shares custom anti-replay and transparency log state across pipeline instances.
    pub fn with_shared_state(
        mut self,
        replay_guard: Arc<dyn ReplayGuard>,
        transparency_log: Arc<TransparencyLog>,
    ) -> Self {
        self.replay_guard = replay_guard;
        self.transparency_log = transparency_log;
        self
    }

    pub fn registry_pubkey(&self) -> [u8; 32] {
        self.registry_signing_key.verifying_key().to_bytes()
    }

    pub fn transparency_log(&self) -> &TransparencyLog {
        &self.transparency_log
    }

    /// Hydrates the pipeline's in-memory `TransparencyLog` from persisted `merkle_log` leaf hashes.
    pub fn sync_transparency_log(&self, leaf_hashes: &[[u8; 32]]) {
        self.transparency_log.sync_from_leaf_hashes(leaf_hashes);
    }

    /// Executes all 6 verification gates sequentially, streaming live [`GateEvent`]s to `sink`.
    pub fn verify(&self, input: SubmissionInput, sink: &dyn GateEventSink) -> VerificationOutcome {
        let sub_id = input.submission_id.clone();
        let mut all_diagnostics: Vec<GateDiagnostic> = Vec::new();

        // --- Gate 1: Publisher Signature, Anti-Replay & Declarative Manifest ---
        emit_started(sink, &sub_id, gate1_sig::GATE_NUM, gate1_sig::GATE_NAME);
        let t1 = Instant::now();
        let g1 = match gate1_sig::run_gate1(
            &input,
            &self.config,
            self.replay_guard.as_ref(),
            sink,
        ) {
            Ok(out) => {
                emit_passed(
                    sink,
                    &sub_id,
                    gate1_sig::GATE_NUM,
                    gate1_sig::GATE_NAME,
                    t1,
                    format!(
                        "Verified Ed25519 signature & Package.toml for {} {}",
                        out.manifest.name, out.manifest.version
                    ),
                );
                out
            }
            Err((reason, diags)) => {
                all_diagnostics.extend(diags.iter().cloned());
                emit_rejected(
                    sink,
                    &sub_id,
                    gate1_sig::GATE_NUM,
                    gate1_sig::GATE_NAME,
                    reason,
                    diags,
                );
                return rejected_outcome(sub_id, gate1_sig::GATE_NUM, all_diagnostics);
            }
        };

        // --- Gate 2: SAST, Dependency Advisory & Multi-ISA loomc ---
        emit_started(
            sink,
            &sub_id,
            gate2_sast_loom::GATE_NUM,
            gate2_sast_loom::GATE_NAME,
        );
        let t2 = Instant::now();
        if let Err((reason, diags)) = gate2_sast_loom::run_gate2(
            &input,
            &g1.manifest,
            g1.parsed_archive.as_ref(),
            &self.config,
            sink,
        ) {
            all_diagnostics.extend(diags.iter().cloned());
            emit_rejected(
                sink,
                &sub_id,
                gate2_sast_loom::GATE_NUM,
                gate2_sast_loom::GATE_NAME,
                reason,
                diags,
            );
            return rejected_outcome(sub_id, gate2_sast_loom::GATE_NUM, all_diagnostics);
        }
        emit_passed(
            sink,
            &sub_id,
            gate2_sast_loom::GATE_NUM,
            gate2_sast_loom::GATE_NAME,
            t2,
            format!(
                "SAST, advisories, and {} Loom shader(s) passed across RDNA/AGX/Adreno/Maxwell/CPU",
                g1.manifest.loom_shaders.len()
            ),
        );

        // --- Gate 3: Zero-Network Hermetic Build & Deterministic .dpk + Delta ---
        emit_started(
            sink,
            &sub_id,
            gate3_hermetic_build::GATE_NUM,
            gate3_hermetic_build::GATE_NAME,
        );
        let t3 = Instant::now();
        let g3 = match gate3_hermetic_build::run_gate3(
            &input,
            &g1.manifest,
            g1.parsed_archive.as_ref(),
            &self.config,
            sink,
        ) {
            Ok(out) => {
                emit_passed(
                    sink,
                    &sub_id,
                    gate3_hermetic_build::GATE_NUM,
                    gate3_hermetic_build::GATE_NAME,
                    t3,
                    format!(
                        "Hermetic .dpk built ({} bytes{})",
                        out.dpk_bytes.len(),
                        out.delta_bytes
                            .as_ref()
                            .map(|d| format!(", delta {} bytes", d.len()))
                            .unwrap_or_default()
                    ),
                );
                out
            }
            Err((reason, diags)) => {
                all_diagnostics.extend(diags.iter().cloned());
                emit_rejected(
                    sink,
                    &sub_id,
                    gate3_hermetic_build::GATE_NUM,
                    gate3_hermetic_build::GATE_NAME,
                    reason,
                    diags,
                );
                return rejected_outcome(sub_id, gate3_hermetic_build::GATE_NUM, all_diagnostics);
            }
        };

        // --- Gate 4: ELF64 Audit (W^X & Declared Capability Enforcement) ---
        emit_started(
            sink,
            &sub_id,
            gate4_elf_audit::GATE_NUM,
            gate4_elf_audit::GATE_NAME,
        );
        let t4 = Instant::now();
        if let Err((reason, diags)) =
            gate4_elf_audit::run_gate4(&sub_id, &g1.manifest, &g3.archive, sink)
        {
            all_diagnostics.extend(diags.iter().cloned());
            emit_rejected(
                sink,
                &sub_id,
                gate4_elf_audit::GATE_NUM,
                gate4_elf_audit::GATE_NAME,
                reason,
                diags,
            );
            return rejected_outcome(sub_id, gate4_elf_audit::GATE_NUM, all_diagnostics);
        }
        emit_passed(
            sink,
            &sub_id,
            gate4_elf_audit::GATE_NUM,
            gate4_elf_audit::GATE_NAME,
            t4,
            "Strict W^X and capability-vs-manifest ELF64 audit passed".to_owned(),
        );

        // --- Gate 5: Ephemeral Headless Sandbox Smoke Verification ---
        emit_started(sink, &sub_id, gate5_smoke::GATE_NUM, gate5_smoke::GATE_NAME);
        let t5 = Instant::now();
        if let Err((reason, diags)) =
            gate5_smoke::run_gate5(&sub_id, &g1.manifest, &g3.archive, &self.config, sink)
        {
            all_diagnostics.extend(diags.iter().cloned());
            emit_rejected(
                sink,
                &sub_id,
                gate5_smoke::GATE_NUM,
                gate5_smoke::GATE_NAME,
                reason,
                diags,
            );
            return rejected_outcome(sub_id, gate5_smoke::GATE_NUM, all_diagnostics);
        }
        emit_passed(
            sink,
            &sub_id,
            gate5_smoke::GATE_NUM,
            gate5_smoke::GATE_NAME,
            t5,
            "Ephemeral headless sandbox smoke run succeeded".to_owned(),
        );

        // --- Gate 6: Merkle Transparency Log & Registry Ed25519 Counter-Signing ---
        emit_started(
            sink,
            &sub_id,
            gate6_countersign::GATE_NUM,
            gate6_countersign::GATE_NAME,
        );
        let t6 = Instant::now();
        let g6 = match gate6_countersign::run_gate6(
            &sub_id,
            &g1.manifest,
            &g3.archive,
            &input.publisher_pubkey,
            &input.publisher_signature,
            input.package_envelope,
            &self.registry_signing_key,
            self.transparency_log.as_ref(),
            &self.config,
            sink,
        ) {
            Ok(out) => {
                emit_passed(
                    sink,
                    &sub_id,
                    gate6_countersign::GATE_NUM,
                    gate6_countersign::GATE_NAME,
                    t6,
                    format!(
                        "Committed log_index={} (tree_size={}) and counter-signed",
                        out.merkle_proof.leaf_index, out.merkle_proof.tree_size
                    ),
                );
                out
            }
            Err((reason, diags)) => {
                all_diagnostics.extend(diags.iter().cloned());
                emit_rejected(
                    sink,
                    &sub_id,
                    gate6_countersign::GATE_NUM,
                    gate6_countersign::GATE_NAME,
                    reason,
                    diags,
                );
                return rejected_outcome(sub_id, gate6_countersign::GATE_NUM, all_diagnostics);
            }
        };

        // Optionally persist verified artifacts to `output_dir`.
        if let Some(out_dir) = &input.output_dir
            && let Err(e) = persist_verified_artifacts(out_dir, &g3, &g6)
        {
            let d = GateDiagnostic::error(
                gate6_countersign::GATE_NUM,
                "output_dir",
                1,
                "G6_PERSIST_IO",
                e.to_string(),
            );
            all_diagnostics.push(d.clone());
            emit_rejected(
                sink,
                &sub_id,
                gate6_countersign::GATE_NUM,
                gate6_countersign::GATE_NAME,
                e.to_string(),
                vec![d],
            );
            return rejected_outcome(sub_id, gate6_countersign::GATE_NUM, all_diagnostics);
        }

        VerificationOutcome {
            accepted: true,
            submission_id: sub_id,
            final_gate: gate6_countersign::GATE_NUM,
            diagnostics: all_diagnostics,
            dpk_bytes: Some(g3.dpk_bytes),
            delta_bytes: g3.delta_bytes,
            package_blake3: Some(g3.package_blake3),
            signed_envelope: g6.signed_envelope,
            counter_signature: Some(g6.counter_signature),
            merkle_proof: Some(g6.merkle_proof),
            checkpoint: Some(g6.checkpoint),
        }
    }

    /// Runs the 6-gate pipeline and converts rejection into [`VerifierError::GateRejected`].
    pub fn verify_strict(
        &self,
        input: SubmissionInput,
        sink: &dyn GateEventSink,
    ) -> Result<VerificationOutcome> {
        let outcome = self.verify(input, sink);
        if outcome.accepted {
            Ok(outcome)
        } else {
            let reason = outcome
                .diagnostics
                .iter()
                .map(|d| format!("{}:{}: [{}] {}", d.file, d.line, d.code, d.message))
                .collect::<Vec<_>>()
                .join("; ");
            Err(VerifierError::GateRejected {
                gate: outcome.final_gate,
                gate_name: gate_name_for(outcome.final_gate),
                reason,
            })
        }
    }
}
