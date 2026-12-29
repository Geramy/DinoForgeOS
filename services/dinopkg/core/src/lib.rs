//! `dinopkg-core` — Declarative `.dpk` package format, `Package.toml` schema,
//! BLAKE3 content-addressed Zstd archives, chunked Zstd binary deltas,
//! Ed25519 dual-signature envelopes, and RFC 6962 BLAKE3 Merkle transparency proofs.

pub mod archive;
mod archive_codec;
pub mod delta;
mod delta_codec;
pub mod ecdsa_nist;
mod ed25519;
pub mod error;
pub mod manifest;
mod manifest_validate;
pub mod merkle;
mod merkle_proofs;
pub mod signature;
pub mod x509_pki;
pub mod zstd_ffi;

pub use archive::{
    ArchiveEntry, DPK_FORMAT_VERSION, DPK_HEADER_LEN, DPK_MAGIC, DpkArchive, DpkBuilder, FileEntry,
    compute_root_tree_blake3, validate_symlink_target,
};
pub use delta::{
    ChunkingConfig, DELTA_FORMAT_VERSION, DELTA_MAGIC, DeltaOp, DeltaPatch, DeltaStats, cdc_chunks,
};
pub use error::{DinopkgError, Result};
pub use manifest::{
    CAP_CAMERA, CAP_DISPLAY, CAP_DMA, CAP_FS, CAP_GPU, CAP_INPUT, CAP_IPC, CAP_MIC, CAP_NET,
    CAP_NFC, CAP_PROC, CAP_SECURITY, DevicePermissions, EntrypointDecl, FsPermissions,
    IpcPermissions, LoomShaderDecl, LoomShaderStage, NetPermissions, PackageArch, PackageManifest,
    PackagePermissions, ServicePowerClass, ServiceRestartPolicy, ServiceUnitDecl,
    ServiceVisibility,
};
pub use merkle::{
    Checkpoint, ConsistencyProof, InclusionProof, MerkleTree, empty_tree_root, hash_leaf,
    hash_node,
};
pub use signature::{
    PackageSignatureEnvelope, PublisherSignature, RegistryCounterSignature, Signature,
    SignedPackageEnvelope, SigningKey, VerifyingKey, canonical_log_leaf_payload,
    compute_log_leaf_hash, generate_keypair, key_id_from_pubkey, parse_verifying_key,
    publisher_signing_transcript, registry_signing_transcript, verify_ed25519_strict,
};
pub use x509_pki::{
    ArtifactClass, BasicConstraints, DINOFORGE_ROOT_CA_CN, KeyUsageBits, OID_DINOFORGE_TIER_0,
    OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4,
    OID_KP_CLIENT_AUTH, OID_KP_CODE_SIGNING, OID_KP_SERVER_AUTH, PkiTier, PkiTrustStore, TlsUsage,
    VerifiedChain, X509Certificate, X509Crl, parse_pem_blocks,
};
pub use zstd_ffi::{compress_zstd, compress_zstd_level, decompress_zstd};
