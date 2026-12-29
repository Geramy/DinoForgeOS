use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use dinopkg_core::{
    Checkpoint, ConsistencyProof, DeltaPatch, DpkArchive, InclusionProof,
    PackageSignatureEnvelope, key_id_from_pubkey, parse_verifying_key,
};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};
pub use crate::verify_x509::{
    CA_CERTIFICATES_REL, PKI_DIR_REL, ca_certificates_bundle_path, classify_package_artifact,
    load_system_pki, load_x509_certs, verify_x509_artifact,
};

/// Relative path to the trusted Ed25519 publisher & registry key store.
pub const TRUST_STORE_REL: &str = "etc/dinopkg/trust.json";
/// Legacy path under `/config/` checked only when readable (skips FBE-locked EPERM).
pub const LEGACY_TRUST_STORE_REL: &str = "config/dinopkg/trust.json";

/// Persistent trust anchors for Ed25519 publishers and transparency-log registries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    /// Map of `publisher_key_id` -> 64-char hex Ed25519 public key.
    #[serde(default)]
    pub publishers: BTreeMap<String, String>,
    /// Map of `registry_key_id` -> 64-char hex Ed25519 public key.
    #[serde(default)]
    pub registries: BTreeMap<String, String>,
    /// Last pinned transparency log checkpoint (prevents equivocation / split-view rollback).
    #[serde(default)]
    pub pinned_checkpoint: Option<Checkpoint>,
}

impl TrustStore {
    pub fn load_or_default(root: &Path) -> Result<Self> {
        let primary = root.join(TRUST_STORE_REL);
        if primary.is_file() {
            let raw = fs::read_to_string(&primary)
                .io_ctx(|| format!("read trust store '{}'", primary.display()))?;
            return Ok(serde_json::from_str(&raw)?);
        }
        let legacy = root.join(LEGACY_TRUST_STORE_REL);
        match fs::read_to_string(&legacy) {
            Ok(raw) => Ok(serde_json::from_str(&raw)?),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(Self::default())
            }
            Err(e) => Err(e).io_ctx(|| format!("read trust store '{}'", legacy.display())),
        }
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let path = root.join(TRUST_STORE_REL);
        let bytes = serde_json::to_vec_pretty(self)?;
        crate::consent::atomic_write_bytes(&path, &bytes)
    }

    pub fn add_publisher_key(&mut self, key_id: impl Into<String>, pubkey: &[u8; 32]) -> Result<()> {
        let _ = parse_verifying_key(pubkey)?;
        self.publishers.insert(key_id.into(), hex::encode(pubkey));
        Ok(())
    }

    pub fn add_registry_key(&mut self, key_id: impl Into<String>, pubkey: &[u8; 32]) -> Result<()> {
        let _ = parse_verifying_key(pubkey)?;
        self.registries.insert(key_id.into(), hex::encode(pubkey));
        Ok(())
    }

    pub fn resolve_publisher_pubkey(&self, key_id: &str, candidate: &[u8; 32]) -> Result<[u8; 32]> {
        if let Some(hex_pk) = self.publishers.get(key_id) {
            return decode_32_hex(hex_pk);
        }
        let derived = key_id_from_pubkey(candidate);
        if let Some(hex_pk) = self.publishers.get(&derived) {
            return decode_32_hex(hex_pk);
        }
        Err(ClientError::Verification(format!(
            "untrusted publisher key_id '{key_id}'"
        )))
    }

    pub fn resolve_registry_pubkey(&self, key_id: &str, candidate: &[u8; 32]) -> Result<[u8; 32]> {
        if let Some(hex_pk) = self.registries.get(key_id) {
            return decode_32_hex(hex_pk);
        }
        let derived = key_id_from_pubkey(candidate);
        if let Some(hex_pk) = self.registries.get(&derived) {
            return decode_32_hex(hex_pk);
        }
        Err(ClientError::Verification(format!(
            "untrusted registry key_id '{key_id}'"
        )))
    }
}

/// Offline air-gapped `.dpk` verification bundle (e.g. Nintendo Switch 1 SD/USB transfer).
#[derive(Debug, Clone)]
pub struct OfflineBundle {
    pub dpk_bytes: Vec<u8>,
    pub envelope: PackageSignatureEnvelope,
    pub inclusion_proof: InclusionProof,
    pub checkpoint: Checkpoint,
    pub consistency_proof: Option<ConsistencyProof>,
}

impl OfflineBundle {
    /// Loads a bundle directory containing `<name>.dpk` (or `package.dpk`), `envelope.json`,
    /// `proof.json`, `checkpoint.json`, and optional `consistency.json`.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let dpk_path = find_dpk_in_dir(dir)?;
        let dpk_bytes =
            fs::read(&dpk_path).io_ctx(|| format!("read bundle dpk '{}'", dpk_path.display()))?;
        let env_path = dir.join("envelope.json");
        let envelope: PackageSignatureEnvelope = serde_json::from_slice(
            &fs::read(&env_path).io_ctx(|| format!("read '{}'", env_path.display()))?,
        )?;
        let proof_path = dir.join("proof.json");
        let inclusion_proof: InclusionProof = serde_json::from_slice(
            &fs::read(&proof_path).io_ctx(|| format!("read '{}'", proof_path.display()))?,
        )?;
        let cp_path = dir.join("checkpoint.json");
        let checkpoint: Checkpoint = serde_json::from_slice(
            &fs::read(&cp_path).io_ctx(|| format!("read '{}'", cp_path.display()))?,
        )?;
        let consistency_path = dir.join("consistency.json");
        let consistency_proof = if consistency_path.is_file() {
            Some(serde_json::from_slice(
                &fs::read(&consistency_path)
                    .io_ctx(|| format!("read '{}'", consistency_path.display()))?,
            )?)
        } else {
            None
        };
        Ok(Self {
            dpk_bytes,
            envelope,
            inclusion_proof,
            checkpoint,
            consistency_proof,
        })
    }

    /// Saves this offline bundle cleanly to `dir`.
    pub fn write_to_dir(&self, dir: &Path) -> Result<()> {
        ensure_dir_tree(dir)?;
        let pkg_path = dir.join("package.dpk");
        fs::write(&pkg_path, &self.dpk_bytes)
            .io_ctx(|| format!("write '{}'", pkg_path.display()))?;
        let env_path = dir.join("envelope.json");
        fs::write(&env_path, serde_json::to_vec_pretty(&self.envelope)?)
            .io_ctx(|| format!("write '{}'", env_path.display()))?;
        let proof_path = dir.join("proof.json");
        fs::write(&proof_path, serde_json::to_vec_pretty(&self.inclusion_proof)?)
            .io_ctx(|| format!("write '{}'", proof_path.display()))?;
        let cp_path = dir.join("checkpoint.json");
        fs::write(&cp_path, serde_json::to_vec_pretty(&self.checkpoint)?)
            .io_ctx(|| format!("write '{}'", cp_path.display()))?;
        if let Some(cp) = &self.consistency_proof {
            let cons_path = dir.join("consistency.json");
            fs::write(&cons_path, serde_json::to_vec_pretty(cp)?)
                .io_ctx(|| format!("write '{}'", cons_path.display()))?;
        }
        Ok(())
    }
}

/// Output of full cryptographic + Merkle verification of a `.dpk` package.
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    pub archive: DpkArchive,
    pub dpk_blake3: [u8; 32],
    pub raw_dpk_bytes: Vec<u8>,
    pub envelope: PackageSignatureEnvelope,
    pub checkpoint: Checkpoint,
}

/// Verifies `.dpk` integrity, Ed25519 Publisher + Registry dual signature, signed Checkpoint,
/// Merkle `InclusionProof`, and optional `ConsistencyProof` against a pinned checkpoint.
pub fn verify_dpk_full(
    dpk_bytes: &[u8],
    envelope: &PackageSignatureEnvelope,
    inclusion_proof: &InclusionProof,
    checkpoint: &Checkpoint,
    consistency_proof: Option<&ConsistencyProof>,
    trust: &TrustStore,
) -> Result<VerifiedPackage> {
    let archive = DpkArchive::from_dpk_bytes(dpk_bytes)?;
    let dpk_blake3 = *blake3::hash(dpk_bytes).as_bytes();

    let pub_pk = trust.resolve_publisher_pubkey(
        &envelope.publisher.publisher_key_id,
        &envelope.publisher.ed25519_pubkey,
    )?;

    let reg = envelope.registry.as_ref().ok_or_else(|| {
        ClientError::Verification("missing required registry counter-signature".to_owned())
    })?;
    let reg_pk = trust.resolve_registry_pubkey(&reg.registry_key_id, &reg.ed25519_pubkey)?;

    envelope.verify_dual(&archive.manifest, &archive.archive_blake3, &pub_pk, &reg_pk)?;
    checkpoint.verify(&reg_pk)?;

    if inclusion_proof.leaf_index != reg.log_index {
        return Err(ClientError::Verification(format!(
            "inclusion proof leaf_index ({}) does not match counter-signature log_index ({})",
            inclusion_proof.leaf_index, reg.log_index
        )));
    }
    if inclusion_proof.tree_size != checkpoint.tree_size {
        return Err(ClientError::Verification(format!(
            "inclusion proof tree_size ({}) does not match checkpoint tree_size ({})",
            inclusion_proof.tree_size, checkpoint.tree_size
        )));
    }
    inclusion_proof.verify_inclusion_hash(&envelope.log_leaf_hash, &checkpoint.root_hash)?;

    if let Some(prev) = &trust.pinned_checkpoint {
        if checkpoint.tree_size < prev.tree_size {
            return Err(ClientError::Verification(format!(
                "checkpoint tree_size regressed ({} < {})",
                checkpoint.tree_size, prev.tree_size
            )));
        }
        if checkpoint.tree_size == prev.tree_size && checkpoint.root_hash != prev.root_hash {
            return Err(ClientError::Verification(
                "checkpoint equivocation detected: same tree_size with different root_hash"
                    .to_owned(),
            ));
        }
        if checkpoint.tree_size > prev.tree_size {
            let cp = consistency_proof.ok_or_else(|| {
                ClientError::Verification(
                    "missing consistency proof between pinned checkpoint and newer checkpoint"
                        .to_owned(),
                )
            })?;
            prev.verify_extension(checkpoint, cp, &reg_pk)?;
        }
    }

    Ok(VerifiedPackage {
        archive,
        dpk_blake3,
        raw_dpk_bytes: dpk_bytes.to_vec(),
        envelope: envelope.clone(),
        checkpoint: checkpoint.clone(),
    })
}

/// Applies a chunked Zstd `DeltaPatch` onto `base_dpk_bytes` and performs full verification
/// on the reconstructed target `.dpk`.
pub fn apply_delta_and_verify(
    base_dpk_bytes: &[u8],
    delta_bytes: &[u8],
    envelope: &PackageSignatureEnvelope,
    inclusion_proof: &InclusionProof,
    checkpoint: &Checkpoint,
    consistency_proof: Option<&ConsistencyProof>,
    trust: &TrustStore,
) -> Result<VerifiedPackage> {
    let patch = DeltaPatch::from_bytes(delta_bytes)?;
    let target_dpk = patch.apply(base_dpk_bytes)?;
    verify_dpk_full(
        &target_dpk,
        envelope,
        inclusion_proof,
        checkpoint,
        consistency_proof,
        trust,
    )
}

fn find_dpk_in_dir(dir: &Path) -> Result<std::path::PathBuf> {
    let canonical = dir.join("package.dpk");
    if canonical.is_file() {
        return Ok(canonical);
    }
    for entry in fs::read_dir(dir).io_ctx(|| format!("read_dir '{}'", dir.display()))? {
        let entry = entry.io_ctx(|| format!("read_dir entry in '{}'", dir.display()))?;
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("dpk") {
            return Ok(p);
        }
    }
    Err(ClientError::NotFound(format!(
        "no .dpk archive found in bundle directory '{}'",
        dir.display()
    )))
}

fn decode_32_hex(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| ClientError::Verification(format!("invalid hex pubkey: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::Verification("Ed25519 pubkey must be 32 bytes".to_owned()))
}
