use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub use crate::archive_codec::{compute_root_tree_blake3, validate_symlink_target};
use crate::archive_codec::{decode_canonical_payload, encode_canonical_payload, ensure_dir_tree};
use crate::error::{DinopkgError, Result};
use crate::manifest::{PackageManifest, validate_relative_pkg_path};
use crate::zstd_ffi::{compress_zstd, decompress_zstd};

/// Magic header for DinoForgeOS `.dpk` v1 archives (`"DPK1"`).
pub const DPK_MAGIC: [u8; 4] = *b"DPK1";
pub const DPK_FORMAT_VERSION: u16 = 1;
pub const DPK_HEADER_LEN: usize = 80;
pub const MAX_UNCOMPRESSED_DPK_BYTES: usize = 256 * 1024 * 1024;

/// Content-addressed metadata record for a single entry in a `.dpk` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub mode: u32,
    pub blake3: [u8; 32],
    pub size: u64,
    pub is_exec: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
}

impl FileEntry {
    /// Returns the lowercase hexadecimal BLAKE3 digest of this entry.
    pub fn blake3_hex(&self) -> String {
        hex::encode(self.blake3)
    }
}

/// An archived entry paired with its raw file bytes (empty for symlinks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub meta: FileEntry,
    pub data: Vec<u8>,
}

/// Deterministic, content-addressed, Zstd-compressed `.dpk` package archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpkArchive {
    pub manifest: PackageManifest,
    pub manifest_blake3: [u8; 32],
    pub archive_blake3: [u8; 32],
    pub entries: Vec<ArchiveEntry>,
}

impl DpkArchive {
    /// Returns an iterator over all [`FileEntry`] descriptors in canonical sorted order.
    pub fn file_entries(&self) -> impl Iterator<Item = &FileEntry> {
        self.entries.iter().map(|e| &e.meta)
    }

    /// Looks up an archived entry by relative path.
    pub fn get(&self, path: &str) -> Option<&ArchiveEntry> {
        self.entries
            .binary_search_by(|e| e.meta.path.as_str().cmp(path))
            .ok()
            .map(|idx| &self.entries[idx])
    }

    /// Serializes the archive deterministically and compresses the canonical payload with Zstd.
    pub fn to_dpk_bytes(&self) -> Result<Vec<u8>> {
        self.verify()?;
        let canonical_manifest = self.manifest.canonical_bytes()?;
        let payload = encode_canonical_payload(&canonical_manifest, &self.entries)?;
        let uncompressed_len = u64::try_from(payload.len())
            .map_err(|_| DinopkgError::ArchiveFormat("archive payload too large".to_owned()))?;
        let compressed = compress_zstd(&payload)?;

        let mut out = Vec::with_capacity(DPK_HEADER_LEN + compressed.len());
        out.extend_from_slice(&DPK_MAGIC);
        out.extend_from_slice(&DPK_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&uncompressed_len.to_le_bytes());
        out.extend_from_slice(&self.manifest_blake3);
        out.extend_from_slice(&self.archive_blake3);
        out.extend_from_slice(&compressed);
        Ok(out)
    }

    /// Parses, decompresses, and cryptographically verifies a `.dpk` byte stream.
    pub fn from_dpk_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < DPK_HEADER_LEN {
            return Err(DinopkgError::ArchiveFormat(
                "truncated .dpk header".to_owned(),
            ));
        }
        if bytes[0..4] != DPK_MAGIC {
            return Err(DinopkgError::ArchiveFormat(
                "invalid .dpk magic (expected DPK1)".to_owned(),
            ));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != DPK_FORMAT_VERSION {
            return Err(DinopkgError::ArchiveFormat(format!(
                "unsupported .dpk version {version}"
            )));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(DinopkgError::ArchiveFormat(format!(
                "unsupported non-zero .dpk header flags {flags:#x}"
            )));
        }
        let declared_uncompressed = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if declared_uncompressed > MAX_UNCOMPRESSED_DPK_BYTES as u64 {
            return Err(DinopkgError::ArchiveFormat(format!(
                "declared uncompressed size {declared_uncompressed} exceeds limit"
            )));
        }
        let header_manifest_b3: [u8; 32] = bytes[16..48].try_into().unwrap();
        let header_archive_b3: [u8; 32] = bytes[48..80].try_into().unwrap();

        let payload = decompress_zstd(&bytes[DPK_HEADER_LEN..], MAX_UNCOMPRESSED_DPK_BYTES)?;
        if payload.len() as u64 != declared_uncompressed {
            return Err(DinopkgError::ArchiveFormat(format!(
                "uncompressed size mismatch: header declared {declared_uncompressed}, got {}",
                payload.len()
            )));
        }

        let (manifest, entries) = decode_canonical_payload(&payload)?;
        let actual_manifest_b3 = manifest.blake3_digest()?;
        if actual_manifest_b3 != header_manifest_b3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(header_manifest_b3),
                actual: hex::encode(actual_manifest_b3),
            });
        }

        let archive = Self {
            manifest,
            manifest_blake3: actual_manifest_b3,
            archive_blake3: header_archive_b3,
            entries,
        };
        archive.verify()?;
        Ok(archive)
    }

    /// Re-verifies manifest invariants, path safety, symlink containment, entry digests, and root tree BLAKE3.
    pub fn verify(&self) -> Result<()> {
        self.manifest.validate()?;
        let computed_manifest_b3 = self.manifest.blake3_digest()?;
        if computed_manifest_b3 != self.manifest_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.manifest_blake3),
                actual: hex::encode(computed_manifest_b3),
            });
        }

        let mut prev_path: Option<&str> = None;
        for entry in &self.entries {
            validate_relative_pkg_path(&entry.meta.path)?;
            if let Some(prev) = prev_path {
                match prev.cmp(entry.meta.path.as_str()) {
                    core::cmp::Ordering::Equal => {
                        return Err(DinopkgError::DuplicatePath(entry.meta.path.clone()));
                    }
                    core::cmp::Ordering::Greater => {
                        return Err(DinopkgError::ArchiveFormat(
                            "archive entries are not in canonical sorted order".to_owned(),
                        ));
                    }
                    core::cmp::Ordering::Less => {}
                }
            }
            prev_path = Some(&entry.meta.path);

            if entry.meta.is_symlink {
                let target = entry.meta.symlink_target.as_deref().ok_or_else(|| {
                    DinopkgError::ArchiveFormat(format!(
                        "symlink '{}' missing target",
                        entry.meta.path
                    ))
                })?;
                validate_symlink_target(&entry.meta.path, target)?;
                if !entry.data.is_empty() {
                    return Err(DinopkgError::ArchiveFormat(format!(
                        "symlink '{}' must have empty file data",
                        entry.meta.path
                    )));
                }
                if entry.meta.size != target.len() as u64 {
                    return Err(DinopkgError::ArchiveFormat(format!(
                        "symlink '{}' size mismatch",
                        entry.meta.path
                    )));
                }
                let actual_b3 = *blake3::hash(target.as_bytes()).as_bytes();
                if actual_b3 != entry.meta.blake3 {
                    return Err(DinopkgError::DigestMismatch {
                        expected: entry.meta.blake3_hex(),
                        actual: hex::encode(actual_b3),
                    });
                }
            } else {
                if entry.meta.symlink_target.is_some() {
                    return Err(DinopkgError::ArchiveFormat(format!(
                        "regular file '{}' has unexpected symlink target",
                        entry.meta.path
                    )));
                }
                if entry.meta.size != entry.data.len() as u64 {
                    return Err(DinopkgError::ArchiveFormat(format!(
                        "file '{}' size mismatch",
                        entry.meta.path
                    )));
                }
                let actual_b3 = *blake3::hash(&entry.data).as_bytes();
                if actual_b3 != entry.meta.blake3 {
                    return Err(DinopkgError::DigestMismatch {
                        expected: entry.meta.blake3_hex(),
                        actual: hex::encode(actual_b3),
                    });
                }
            }
        }

        let computed_tree = compute_root_tree_blake3(&self.manifest_blake3, &self.entries);
        if computed_tree != self.archive_blake3 {
            return Err(DinopkgError::DigestMismatch {
                expected: hex::encode(self.archive_blake3),
                actual: hex::encode(computed_tree),
            });
        }
        Ok(())
    }

    /// Safely unpacks all entries into `dest_root` after verifying integrity and path containment.
    pub fn unpack_to_dir(&self, dest_root: &Path) -> Result<()> {
        self.verify()?;
        ensure_dir_tree(dest_root)?;

        for entry in &self.entries {
            let rel = &entry.meta.path;
            let full_path = dest_root.join(rel);
            if let Some(parent) = full_path.parent() {
                ensure_dir_tree(parent)?;
            }
            if entry.meta.is_symlink {
                let target = entry.meta.symlink_target.as_deref().unwrap_or("");
                validate_symlink_target(rel, target)?;
                #[cfg(unix)]
                {
                    if full_path.exists() || full_path.symlink_metadata().is_ok() {
                        fs::remove_file(&full_path)?;
                    }
                    if let Err(e) = std::os::unix::fs::symlink(target, &full_path) {
                        if e.kind() == std::io::ErrorKind::Unsupported
                            || e.raw_os_error() == Some(38)
                        {
                            fs::write(&full_path, target.as_bytes())?;
                        } else {
                            return Err(e.into());
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    fs::write(&full_path, target.as_bytes())?;
                }
            } else {
                fs::write(&full_path, &entry.data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = fs::Permissions::from_mode(entry.meta.mode & 0o777);
                    fs::set_permissions(&full_path, perms)?;
                }
            }
        }
        Ok(())
    }
}

/// Deterministic builder for `.dpk` archives.
#[derive(Debug)]
pub struct DpkBuilder {
    manifest: PackageManifest,
    entries: BTreeMap<String, ArchiveEntry>,
}

impl DpkBuilder {
    pub fn new(manifest: PackageManifest) -> Result<Self> {
        manifest.validate()?;
        Ok(Self {
            manifest,
            entries: BTreeMap::new(),
        })
    }

    /// Adds a regular file entry after validating its relative path.
    pub fn add_file(
        &mut self,
        path: impl Into<String>,
        mode: u32,
        is_exec: bool,
        data: Vec<u8>,
    ) -> Result<&mut Self> {
        let path = path.into();
        validate_relative_pkg_path(&path)?;
        if self.entries.contains_key(&path) {
            return Err(DinopkgError::DuplicatePath(path));
        }
        let normalized_mode = if is_exec {
            (mode & 0o777) | 0o111
        } else {
            mode & 0o666
        };
        let digest = *blake3::hash(&data).as_bytes();
        let meta = FileEntry {
            path: path.clone(),
            mode: normalized_mode,
            blake3: digest,
            size: data.len() as u64,
            is_exec,
            is_symlink: false,
            symlink_target: None,
        };
        self.entries.insert(path, ArchiveEntry { meta, data });
        Ok(self)
    }

    /// Adds a symlink entry after verifying both its path and target stay within the package root.
    pub fn add_symlink(
        &mut self,
        path: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<&mut Self> {
        let path = path.into();
        let target = target.into();
        validate_relative_pkg_path(&path)?;
        validate_symlink_target(&path, &target)?;
        if self.entries.contains_key(&path) {
            return Err(DinopkgError::DuplicatePath(path));
        }
        let digest = *blake3::hash(target.as_bytes()).as_bytes();
        let meta = FileEntry {
            path: path.clone(),
            mode: 0o777,
            blake3: digest,
            size: target.len() as u64,
            is_exec: false,
            is_symlink: true,
            symlink_target: Some(target),
        };
        self.entries.insert(
            path,
            ArchiveEntry {
                meta,
                data: Vec::new(),
            },
        );
        Ok(self)
    }

    /// Finalizes the deterministic [`DpkArchive`] and computes `manifest_blake3` and `archive_blake3`.
    pub fn build(self) -> Result<DpkArchive> {
        let manifest_blake3 = self.manifest.blake3_digest()?;
        let entries: Vec<ArchiveEntry> = self.entries.into_values().collect();
        let archive_blake3 = compute_root_tree_blake3(&manifest_blake3, &entries);
        let archive = DpkArchive {
            manifest: self.manifest,
            manifest_blake3,
            archive_blake3,
            entries,
        };
        archive.verify()?;
        Ok(archive)
    }
}
