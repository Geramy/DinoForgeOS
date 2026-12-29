use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::error::{DinopkgError, Result};
pub(crate) use crate::manifest_validate::validate_relative_pkg_path;
use crate::manifest_validate::{reject_forbidden_keys, validate_manifest};

// Capability bitmasks aligned 1:1 with `runtime/app-registry/src/spec.rs` (`elf_audit`).
pub const CAP_FS: u64 = 1 << 0;
pub const CAP_NET: u64 = 1 << 1;
pub const CAP_GPU: u64 = 1 << 2;
pub const CAP_IPC: u64 = 1 << 3;
pub const CAP_CAMERA: u64 = 1 << 4;
pub const CAP_MIC: u64 = 1 << 5;
pub const CAP_NFC: u64 = 1 << 6;
pub const CAP_DISPLAY: u64 = 1 << 7;
pub const CAP_INPUT: u64 = 1 << 8;
pub const CAP_SECURITY: u64 = 1 << 9;
pub const CAP_PROC: u64 = 1 << 10;
pub const CAP_DMA: u64 = 1 << 11;

/// Supported DinoForgeOS target architectures for `.dpk` packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageArch {
    Aarch64,
    X86_64,
    Any,
}

impl PackageArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
            Self::Any => "any",
        }
    }
}

/// Net capability permissions declared in `Package.toml` (`[permissions.net]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetPermissions {
    pub allow: bool,
    pub outbound_ports: Vec<u16>,
    pub listen_ports: Vec<u16>,
    pub allow_hosts: Vec<String>,
}

/// Filesystem capability permissions declared in `Package.toml` (`[permissions.fs]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FsPermissions {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub max_vmo_mib: Option<u32>,
}

/// Device capability permissions declared in `Package.toml` (`[permissions.device]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DevicePermissions {
    pub allow_devices: Vec<String>,
}

/// IPC capability permissions declared in `Package.toml` (`[permissions.ipc]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IpcPermissions {
    pub requested_services: Vec<String>,
    pub exposed_services: Vec<String>,
}

/// Declarative sandbox capabilities aligned with DinoForgeOS `manifest.toml` / `elf_audit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PackagePermissions {
    pub net: NetPermissions,
    pub fs: FsPermissions,
    pub device: DevicePermissions,
    pub ipc: IpcPermissions,
}

impl PackagePermissions {
    /// Derives the `CAP_*` bitmask implied by the declared permissions (matching `elf_audit`).
    pub fn implied_caps(&self) -> u64 {
        let mut caps = 0u64;
        if self.net.allow
            || !self.net.outbound_ports.is_empty()
            || !self.net.listen_ports.is_empty()
            || !self.net.allow_hosts.is_empty()
        {
            caps |= CAP_NET;
        }
        if !self.fs.read_paths.is_empty() || !self.fs.write_paths.is_empty() {
            caps |= CAP_FS;
        }
        if !self.ipc.requested_services.is_empty() || !self.ipc.exposed_services.is_empty() {
            caps |= CAP_IPC;
        }
        for dev in &self.device.allow_devices {
            let lower = dev.to_ascii_lowercase();
            if lower.contains("gpu") || lower.contains("accel") {
                caps |= CAP_GPU;
            }
            if lower.contains("cam") || lower.contains("isp") {
                caps |= CAP_CAMERA;
            }
            if lower.contains("mic") || lower.contains("audio") {
                caps |= CAP_MIC;
            }
            if lower.contains("nfc") {
                caps |= CAP_NFC;
            }
            if lower.contains("display") || lower.contains("gfx") {
                caps |= CAP_DISPLAY;
            }
            if lower.contains("input") || lower.contains("hid") {
                caps |= CAP_INPUT;
            }
            if lower.contains("dma") {
                caps |= CAP_DMA;
            }
            if lower.contains("sec") || lower.contains("tpm") || lower.contains("se") {
                caps |= CAP_SECURITY;
            }
        }
        caps
    }
}

/// Target Loom shader pipeline stage for install-time GPU specialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoomShaderStage {
    Compute,
    Vertex,
    Fragment,
    Compositor,
    Npu,
}

/// Declarative `.loom` source shader entry compiled at install time for host silicon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoomShaderDecl {
    pub name: String,
    pub source: String,
    pub stage: LoomShaderStage,
    pub entry: String,
}

/// Declarative application or binary entrypoint inside the package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrypointDecl {
    pub id: String,
    pub name: String,
    pub exec: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub pin_dock: bool,
}

/// Power policy class aligned with `runtime/service-mgr/src/unit.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePowerClass {
    Critical,
    Interactive,
    Background,
    Opportunistic,
}

/// Restart supervision policy aligned with `runtime/service-mgr/src/unit.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRestartPolicy {
    Always,
    OnFailure,
    Never,
}

/// Service IPC isolation policy aligned with `runtime/service-mgr/src/unit.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceVisibility {
    SystemOnly,
    UserIsolated,
    SamePublisher,
    CrossUserPrompt,
}

/// Declarative service unit shipped in a `.dpk` package (no inline scripts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceUnitDecl {
    pub name: String,
    #[serde(default)]
    pub service_id: Option<String>,
    pub exec: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_power_class")]
    pub power_class: ServicePowerClass,
    #[serde(default = "default_restart_policy")]
    pub restart_policy: ServiceRestartPolicy,
    #[serde(default = "default_visibility")]
    pub visibility: ServiceVisibility,
    #[serde(default)]
    pub required_caps: u64,
    #[serde(default = "default_quota_pct")]
    pub cpu_quota_pct: u8,
    #[serde(default = "default_wake_interval_ms")]
    pub wake_interval_ms: u32,
}

const fn default_true() -> bool {
    true
}

const fn default_power_class() -> ServicePowerClass {
    ServicePowerClass::Interactive
}

const fn default_restart_policy() -> ServiceRestartPolicy {
    ServiceRestartPolicy::OnFailure
}

const fn default_visibility() -> ServiceVisibility {
    ServiceVisibility::UserIsolated
}

const fn default_quota_pct() -> u8 {
    100
}

const fn default_wake_interval_ms() -> u32 {
    1_000
}

/// Strictly declarative `Package.toml` schema for DinoForgeOS `.dpk` packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    pub name: String,
    pub version: Version,
    pub arch: PackageArch,
    pub abi_version: u32,
    pub license: String,
    pub description: String,
    pub publisher_id: String,
    #[serde(default)]
    pub dependencies: BTreeMap<String, VersionReq>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub permissions: PackagePermissions,
    #[serde(default)]
    pub loom_shaders: Vec<LoomShaderDecl>,
    #[serde(default)]
    pub entrypoints: Vec<EntrypointDecl>,
    #[serde(default)]
    pub service_units: Vec<ServiceUnitDecl>,
}

impl PackageManifest {
    /// Parses and strictly validates a declarative `Package.toml` string.
    ///
    /// Rejects any imperative install/uninstall script keys (`postinst`, `preinst`, `scripts`,
    /// `hooks`, etc.), unknown keys, invalid semver, or unsafe paths.
    pub fn parse_toml(src: &str) -> Result<Self> {
        let raw_value: toml::Value = toml::from_str(src)?;
        reject_forbidden_keys(&raw_value)?;
        let manifest: Self = raw_value.try_into()?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Serializes this manifest to canonical TOML text.
    pub fn to_toml_string(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| DinopkgError::InvalidManifest {
            field: "manifest",
            reason: e.to_string(),
        })
    }

    /// Returns the deterministic canonical byte representation bound into `.dpk` signatures.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }

    /// Computes the BLAKE3 digest of [`Self::canonical_bytes`].
    pub fn blake3_digest(&self) -> Result<[u8; 32]> {
        let bytes = self.canonical_bytes()?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }

    /// Returns the lowercase hex BLAKE3 digest of [`Self::canonical_bytes`].
    pub fn blake3_hex(&self) -> Result<String> {
        Ok(hex::encode(self.blake3_digest()?))
    }

    /// Validates all declarative invariants on an already-constructed manifest.
    pub fn validate(&self) -> Result<()> {
        validate_manifest(self)
    }
}
