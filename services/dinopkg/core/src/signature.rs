use serde::{Deserialize, Serialize};

pub use crate::ed25519::{
    Signature, SigningKey, VerifyingKey, generate_keypair, key_id_from_pubkey,
    parse_verifying_key, serde_hex, verify_ed25519_strict,
};
use crate::error::{DinopkgError, Result};
use crate::manifest::PackageManifest;
use crate::merkle::hash_leaf;

/// Publisher Ed25519 signature over canonical package manifest, archive BLAKE3, and log leaf hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherSignature {
    pub publisher_key_id: String,
    #[serde(with = "serde_hex")]
    pub ed25519_pubkey: [u8; 32],
    #[serde(with = "serde_hex")]
    pub sig: [u8; 64],
}

/// Registry transparency-log Ed25519 counter-signature binding `log_index` and `issued_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCounterSignature {
    pub registry_key_id: String,
    #[serde(with = "serde_hex")]
    pub ed25519_pubkey: [u8; 32],
    #[serde(with = "serde_hex")]
    pub sig: [u8; 64],
    pub log_index: u64,
    pub issued_at: u64,
}

/// Dual-signature envelope binding canonical `PackageManifest` + `archive_blake3` + `log_leaf_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSignatureEnvelope {
    #[serde(with = "serde_hex")]
    pub manifest_blake3: [u8; 32],
    #[serde(with = "serde_hex")]
    pub archive_blake3: [u8; 32],
    #[serde(with = "serde_hex")]
    pub log_leaf_hash: [u8; 32],
    pub publisher: PublisherSignature,
    #[serde(default)]
    pub registry: Option<RegistryCounterSignature>,
}

/// Alias for ergonomics across hub/cli callers.
pub type SignedPackageEnvelope = PackageSignatureEnvelope;

/// Builds the canonical transparency log leaf payload for a package release.
pub fn canonical_log_leaf_payload(
    manifest: &PackageManifest,
    manifest_blake3: &[u8; 32],
    archive_blake3: &[u8; 32],
    publisher_key_id: &str,
    publisher_pubkey: &[u8; 32],
) -> Result<Vec<u8>> {
    manifest.validate()?;
    let mut buf = Vec::new();
    buf.extend_from_slice(b"DINOPKG-LEAF-V1\0");
    push_len_prefixed(&mut buf, manifest.name.as_bytes());
    push_len_prefixed(&mut buf, manifest.version.to_string().as_bytes());
    push_len_prefixed(&mut buf, manifest.arch.as_str().as_bytes());
    push_len_prefixed(&mut buf, manifest.publisher_id.as_bytes());
    buf.extend_from_slice(manifest_blake3);
    buf.extend_from_slice(archive_blake3);
    push_len_prefixed(&mut buf, publisher_key_id.as_bytes());
    buf.extend_from_slice(publisher_pubkey);
    Ok(buf)
}

/// Computes the domain-separated RFC 6962 BLAKE3 leaf hash for a package release.
pub fn compute_log_leaf_hash(
    manifest: &PackageManifest,
    manifest_blake3: &[u8; 32],
    archive_blake3: &[u8; 32],
    publisher_key_id: &str,
    publisher_pubkey: &[u8; 32],
) -> Result<[u8; 32]> {
    let payload = canonical_log_leaf_payload(
        manifest,
        manifest_blake3,
        archive_blake3,
        publisher_key_id,
        publisher_pubkey,
    )?;
    Ok(hash_leaf(&payload))
}

/// Canonical domain-separated transcript signed by the package publisher.
pub fn publisher_signing_transcript(
    manifest_blake3: &[u8; 32],
    archive_blake3: &[u8; 32],
    log_leaf_hash: &[u8; 32],
    publisher_key_id: &str,
    publisher_pubkey: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(160);
    msg.extend_from_slice(b"DINOPKG-PUB-SIG-V1\0");
    msg.extend_from_slice(manifest_blake3);
    msg.extend_from_slice(archive_blake3);
    msg.extend_from_slice(log_leaf_hash);
    push_len_prefixed(&mut msg, publisher_key_id.as_bytes());
    msg.extend_from_slice(publisher_pubkey);
    msg
}

/// Canonical domain-separated transcript counter-signed by the registry transparency log.
pub fn registry_signing_transcript(
    manifest_blake3: &[u8; 32],
    archive_blake3: &[u8; 32],
    log_leaf_hash: &[u8; 32],
    publisher: &PublisherSignature,
    registry_key_id: &str,
    registry_pubkey: &[u8; 32],
    log_index: u64,
    issued_at: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(288);
    msg.extend_from_slice(b"DINOPKG-REG-SIG-V1\0");
    msg.extend_from_slice(manifest_blake3);
    msg.extend_from_slice(archive_blake3);
    msg.extend_from_slice(log_leaf_hash);
    push_len_prefixed(&mut msg, publisher.publisher_key_id.as_bytes());
    msg.extend_from_slice(&publisher.ed25519_pubkey);
    msg.extend_from_slice(&publisher.sig);
    push_len_prefixed(&mut msg, registry_key_id.as_bytes());
    msg.extend_from_slice(registry_pubkey);
    msg.extend_from_slice(&log_index.to_le_bytes());
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg
}

impl PackageSignatureEnvelope {
    /// Creates a publisher-signed envelope binding `manifest`, `archive_blake3`, and `log_leaf_hash`.
    pub fn sign_publisher(
        manifest: &PackageManifest,
        archive_blake3: [u8; 32],
        publisher_key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let manifest_blake3 = manifest.blake3_digest()?;
        let publisher_key_id = publisher_key_id.into();
        if publisher_key_id.trim().is_empty() {
            return Err(DinopkgError::Signature(
                "publisher_key_id must not be empty".to_owned(),
            ));
        }
        let ed25519_pubkey = signing_key.verifying_key().to_bytes();
        let _ = parse_verifying_key(&ed25519_pubkey)?;

        let log_leaf_hash = compute_log_leaf_hash(
            manifest,
            &manifest_blake3,
            &archive_blake3,
            &publisher_key_id,
            &ed25519_pubkey,
        )?;
        let transcript = publisher_signing_transcript(
            &manifest_blake3,
            &archive_blake3,
            &log_leaf_hash,
            &publisher_key_id,
            &ed25519_pubkey,
        );
        let sig = signing_key.sign(&transcript).to_bytes();

        Ok(Self {
            manifest_blake3,
            archive_blake3,
            log_leaf_hash,
            publisher: PublisherSignature {
                publisher_key_id,
                ed25519_pubkey,
                sig,
            },
            registry: None,
        })
    }

    /// Attaches a registry Ed25519 counter-signature after verifying the publisher signature first.
    pub fn countersign_registry(
        &mut self,
        manifest: &PackageManifest,
        registry_key_id: impl Into<String>,
        registry_signing_key: &SigningKey,
        log_index: u64,
        issued_at: u64,
    ) -> Result<()> {
        self.verify_publisher(manifest, &self.archive_blake3, None)?;
        let registry_key_id = registry_key_id.into();
        if registry_key_id.trim().is_empty() {
            return Err(DinopkgError::Signature(
                "registry_key_id must not be empty".to_owned(),
            ));
        }
        let ed25519_pubkey = registry_signing_key.verifying_key().to_bytes();
        let _ = parse_verifying_key(&ed25519_pubkey)?;

        let transcript = registry_signing_transcript(
            &self.manifest_blake3,
            &self.archive_blake3,
            &self.log_leaf_hash,
            &self.publisher,
            &registry_key_id,
            &ed25519_pubkey,
            log_index,
            issued_at,
        );
        let sig = registry_signing_key.sign(&transcript).to_bytes();

        self.registry = Some(RegistryCounterSignature {
            registry_key_id,
            ed25519_pubkey,
            sig,
            log_index,
            issued_at,
        });
        Ok(())
    }

    /// Verifies the publisher signature and payload/leaf bindings (before or without registry sig).
    pub fn verify_publisher(
        &self,
        manifest: &PackageManifest,
        expected_archive_blake3: &[u8; 32],
        trusted_publisher_pubkey: Option<&[u8; 32]>,
    ) -> Result<()> {
        let actual_manifest_b3 = manifest.blake3_digest()?;
        if actual_manifest_b3 != self.manifest_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.manifest_blake3),
                actual: hex::encode(actual_manifest_b3),
            });
        }
        if expected_archive_blake3 != &self.archive_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.archive_blake3),
                actual: hex::encode(expected_archive_blake3),
            });
        }
        if self.publisher.publisher_key_id.trim().is_empty() {
            return Err(DinopkgError::Signature(
                "empty publisher_key_id".to_owned(),
            ));
        }
        if let Some(expected_pk) = trusted_publisher_pubkey
            && expected_pk != &self.publisher.ed25519_pubkey
        {
            return Err(DinopkgError::Signature(
                "publisher Ed25519 public key does not match trusted key".to_owned(),
            ));
        }

        let expected_leaf = compute_log_leaf_hash(
            manifest,
            &self.manifest_blake3,
            &self.archive_blake3,
            &self.publisher.publisher_key_id,
            &self.publisher.ed25519_pubkey,
        )?;
        if expected_leaf != self.log_leaf_hash {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(expected_leaf),
                actual: hex::encode(self.log_leaf_hash),
            });
        }

        let transcript = publisher_signing_transcript(
            &self.manifest_blake3,
            &self.archive_blake3,
            &self.log_leaf_hash,
            &self.publisher.publisher_key_id,
            &self.publisher.ed25519_pubkey,
        );
        verify_ed25519_strict(&self.publisher.ed25519_pubkey, &transcript, &self.publisher.sig)
    }

    /// Strictly verifies BOTH the publisher signature and the required registry counter-signature.
    pub fn verify_dual(
        &self,
        manifest: &PackageManifest,
        expected_archive_blake3: &[u8; 32],
        trusted_publisher_pubkey: &[u8; 32],
        trusted_registry_pubkey: &[u8; 32],
    ) -> Result<()> {
        self.verify_publisher(
            manifest,
            expected_archive_blake3,
            Some(trusted_publisher_pubkey),
        )?;

        let reg = self
            .registry
            .as_ref()
            .ok_or(DinopkgError::MissingCounterSignature)?;
        if reg.registry_key_id.trim().is_empty() {
            return Err(DinopkgError::Signature("empty registry_key_id".to_owned()));
        }
        if &reg.ed25519_pubkey != trusted_registry_pubkey {
            return Err(DinopkgError::Signature(
                "registry Ed25519 public key does not match trusted registry key".to_owned(),
            ));
        }

        let reg_transcript = registry_signing_transcript(
            &self.manifest_blake3,
            &self.archive_blake3,
            &self.log_leaf_hash,
            &self.publisher,
            &reg.registry_key_id,
            &reg.ed25519_pubkey,
            reg.log_index,
            reg.issued_at,
        );
        verify_ed25519_strict(&reg.ed25519_pubkey, &reg_transcript, &reg.sig)
    }
}

fn push_len_prefixed(dst: &mut Vec<u8>, slice: &[u8]) {
    dst.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    dst.extend_from_slice(slice);
}
