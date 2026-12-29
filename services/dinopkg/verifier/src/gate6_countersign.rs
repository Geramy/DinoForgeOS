use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dinopkg_core::{
    Checkpoint, DpkArchive, InclusionProof, MerkleTree, PackageManifest, PackageSignatureEnvelope,
    PublisherSignature, RegistryCounterSignature, SigningKey, canonical_log_leaf_payload,
    hash_leaf, key_id_from_pubkey, parse_verifying_key, registry_signing_transcript,
};

use crate::events::{GateDiagnostic, GateEventSink, emit_diag, emit_log};
use crate::types::VerifierConfig;

pub const GATE_NUM: u8 = 6;
pub const GATE_NAME: &str = "Merkle Transparency Log & Registry Counter-Signing";

/// Thread-safe append-only Merkle transparency log state held by the verifier/registry.
#[derive(Debug, Default)]
pub struct TransparencyLog {
    tree: Mutex<MerkleTree>,
}

impl TransparencyLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_tree(tree: MerkleTree) -> Self {
        Self {
            tree: Mutex::new(tree),
        }
    }

    /// Replaces the in-memory `MerkleTree` with `leaf_hashes` persisted in SQLite WAL.
    pub fn sync_from_leaf_hashes(&self, leaf_hashes: &[[u8; 32]]) {
        let mut guard = self.tree.lock().expect("TransparencyLog mutex poisoned");
        *guard = MerkleTree::from_leaf_hashes(leaf_hashes.to_vec());
    }

    pub fn len(&self) -> u64 {
        self.tree
            .lock()
            .expect("TransparencyLog mutex poisoned")
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn root(&self) -> [u8; 32] {
        self.tree
            .lock()
            .expect("TransparencyLog mutex poisoned")
            .root()
    }

    /// Appends `leaf_payload` into the RFC 6962 BLAKE3 log and returns `(log_index, tree_size, root, inclusion_proof)`.
    pub fn append_and_prove(
        &self,
        leaf_payload: &[u8],
    ) -> dinopkg_core::Result<(u64, u64, [u8; 32], InclusionProof)> {
        let mut guard = self.tree.lock().expect("TransparencyLog mutex poisoned");
        let log_index = guard.append(leaf_payload);
        let tree_size = guard.len();
        let root = guard.root();
        let proof = guard.inclusion_proof(log_index)?;
        Ok((log_index, tree_size, root, proof))
    }
}

#[derive(Debug, Clone)]
pub struct Gate6Output {
    pub signed_envelope: Option<PackageSignatureEnvelope>,
    pub counter_signature: RegistryCounterSignature,
    pub merkle_proof: InclusionProof,
    pub checkpoint: Checkpoint,
}

#[allow(clippy::too_many_arguments)]
pub fn run_gate6(
    submission_id: &str,
    manifest: &PackageManifest,
    archive: &DpkArchive,
    publisher_pubkey: &[u8; 32],
    publisher_signature: &[u8; 64],
    package_envelope: Option<PackageSignatureEnvelope>,
    registry_signing_key: &SigningKey,
    log: &TransparencyLog,
    config: &VerifierConfig,
    sink: &dyn GateEventSink,
) -> std::result::Result<Gate6Output, (String, Vec<GateDiagnostic>)> {
    let mut diagnostics = Vec::new();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1);

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        "Appending BLAKE3 package leaf into RFC 6962 Merkle transparency log",
        Some(20),
    );

    let publisher_key_id = package_envelope
        .as_ref()
        .map(|e| e.publisher.publisher_key_id.clone())
        .unwrap_or_else(|| key_id_from_pubkey(publisher_pubkey));

    let leaf_payload = canonical_log_leaf_payload(
        manifest,
        &archive.manifest_blake3,
        &archive.archive_blake3,
        &publisher_key_id,
        publisher_pubkey,
    )
    .map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "Package.toml", 1, "G6_LEAF_PAYLOAD", e.to_string());
        emit_diag(sink, submission_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    let log_leaf_hash = hash_leaf(&leaf_payload);
    let (log_index, tree_size, root_hash, merkle_proof) =
        log.append_and_prove(&leaf_payload).map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "merkle.log",
                1,
                "G6_MERKLE_APPEND",
                format!("Merkle transparency log append failed: {e}"),
            );
            emit_diag(sink, submission_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;

    merkle_proof
        .verify_inclusion_hash(&log_leaf_hash, &root_hash)
        .map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "merkle.log",
                1,
                "G6_MERKLE_VERIFY",
                format!("Merkle inclusion proof self-check failed: {e}"),
            );
            emit_diag(sink, submission_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        format!(
            "Merkle inclusion verified (log_index={log_index}, tree_size={tree_size}, root={})",
            hex::encode(root_hash)
        ),
        Some(55),
    );

    let checkpoint = Checkpoint::sign(
        &config.registry_origin,
        tree_size,
        root_hash,
        issued_at,
        &config.registry_key_id,
        registry_signing_key,
    )
    .map_err(|e| {
        let d = GateDiagnostic::error(
            GATE_NUM,
            "checkpoint",
            1,
            "G6_CHECKPOINT_SIGN",
            format!("failed to sign Merkle checkpoint: {e}"),
        );
        emit_diag(sink, submission_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    let reg_pubkey = registry_signing_key.verifying_key().to_bytes();
    parse_verifying_key(&reg_pubkey).map_err(|e| {
        let d = GateDiagnostic::error(GATE_NUM, "registry.key", 1, "G6_REG_KEY", e.to_string());
        emit_diag(sink, submission_id, &d);
        diagnostics.push(d);
        (e.to_string(), diagnostics.clone())
    })?;

    let (signed_envelope, counter_signature) = if let Some(mut env) = package_envelope {
        env.countersign_registry(
            manifest,
            &config.registry_key_id,
            registry_signing_key,
            log_index,
            issued_at,
        )
        .map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "package.sig",
                1,
                "G6_COUNTERSIGN_FAILED",
                format!("registry counter-signature failed: {e}"),
            );
            emit_diag(sink, submission_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;

        env.verify_dual(
            manifest,
            &archive.archive_blake3,
            publisher_pubkey,
            &reg_pubkey,
        )
        .map_err(|e| {
            let d = GateDiagnostic::error(
                GATE_NUM,
                "package.sig",
                1,
                "G6_DUAL_VERIFY_FAILED",
                format!("dual signature verification failed: {e}"),
            );
            emit_diag(sink, submission_id, &d);
            diagnostics.push(d);
            (e.to_string(), diagnostics.clone())
        })?;

        let cs = env
            .registry
            .clone()
            .expect("countersign_registry always populates registry field");
        (Some(env), cs)
    } else {
        let pub_sig = PublisherSignature {
            publisher_key_id,
            ed25519_pubkey: *publisher_pubkey,
            sig: *publisher_signature,
        };
        let transcript = registry_signing_transcript(
            &archive.manifest_blake3,
            &archive.archive_blake3,
            &log_leaf_hash,
            &pub_sig,
            &config.registry_key_id,
            &reg_pubkey,
            log_index,
            issued_at,
        );
        let sig = registry_signing_key.sign(&transcript).to_bytes();
        let cs = RegistryCounterSignature {
            registry_key_id: config.registry_key_id.clone(),
            ed25519_pubkey: reg_pubkey,
            sig,
            log_index,
            issued_at,
        };
        (None, cs)
    };

    emit_log(
        sink,
        submission_id,
        GATE_NUM,
        format!(
            "Applied Ed25519 registry counter-signature (key_id={}, log_index={log_index})",
            counter_signature.registry_key_id
        ),
        Some(100),
    );

    Ok(Gate6Output {
        signed_envelope,
        counter_signature,
        merkle_proof,
        checkpoint,
    })
}
