use std::collections::BTreeMap;
use std::path::PathBuf;

use dinopkg_core::{PackageArch, PackageSignatureEnvelope};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::loom_specialize::LoomCacheReport;

/// Immutable store directory format `<blake3>-<name>-<ver>`.
pub fn store_dir_name(archive_blake3: &[u8; 32], name: &str, version: &Version) -> String {
    format!("{}-{name}-{version}", hex::encode(archive_blake3))
}

/// Metadata persisted inside `/store/packages/<blake3>-<name>-<ver>/store_entry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreEntryRecord {
    pub store_id: String,
    pub name: String,
    pub version: Version,
    pub arch: PackageArch,
    pub publisher_id: String,
    pub manifest_blake3: String,
    pub archive_blake3: String,
    pub dpk_blake3: String,
    pub dependencies: BTreeMap<String, String>,
    pub provides: Vec<String>,
    pub installed_at_ns: u64,
    pub loom_target_isa: Option<String>,
}

/// Generation state persisted in `/store/generations/gen-<N>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub generation: u64,
    pub created_at_ns: u64,
    pub reason: String,
    /// Map of `package_name` -> `StoreEntryRecord` active in this generation.
    pub packages: BTreeMap<String, StoreEntryRecord>,
}

/// Report returned by [`crate::store::PackageStore::install_verified`].
#[derive(Debug, Clone)]
pub struct InstallReport {
    pub store_id: String,
    pub store_path: PathBuf,
    pub generation: u64,
    pub reused_existing_store: bool,
    pub loom_cache: LoomCacheReport,
}

/// Report returned by [`crate::store::PackageStore::rollback`] or [`crate::store::PackageStore::remove`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationSwitchReport {
    pub from_generation: u64,
    pub to_generation: u64,
    pub elapsed_us: u128,
}

/// Report returned by [`crate::store::PackageStore::gc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub removed_generations: Vec<u64>,
    pub removed_store_ids: Vec<String>,
    pub retained_store_ids: usize,
}

pub(super) struct MaterializedEntry {
    pub store_id: String,
    pub store_path: PathBuf,
    pub reused_existing_store: bool,
    pub loom_cache: LoomCacheReport,
    pub record: StoreEntryRecord,
    pub envelope_present: bool,
}

impl MaterializedEntry {
    pub fn from_existing(
        store_id: String,
        store_path: PathBuf,
        loom_cache: LoomCacheReport,
        record: StoreEntryRecord,
        envelope: Option<&PackageSignatureEnvelope>,
    ) -> Self {
        Self {
            store_id,
            store_path,
            reused_existing_store: true,
            loom_cache,
            record,
            envelope_present: envelope.is_some(),
        }
    }
}
