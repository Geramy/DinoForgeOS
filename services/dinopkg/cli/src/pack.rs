use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::{
    DeltaPatch, DpkArchive, DpkBuilder, PackageArch, PackageManifest, PackageSignatureEnvelope,
};
use runtime_app_registry::inspect_elf_app;
use semver::Version;
use serde::Serialize;

use crate::check::resolve_manifest_path;
use crate::error::{CliError, Result};
use crate::keys::{default_private_key_path, load_signing_key};

const IGNORED_DIRS: &[&str] = &["target", "build", ".git", ".cargo", "dpk_stage", "node_modules"];

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub root_dir: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub delta_from: Option<PathBuf>,
    pub delta_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeltaStatsSummary {
    pub copy_ops: usize,
    pub literal_ops: usize,
    pub bytes_copied_from_base: u64,
    pub literal_raw_bytes: u64,
    pub literal_zstd_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackResult {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub out_path: PathBuf,
    pub size_bytes: usize,
    pub manifest_blake3: String,
    pub archive_blake3: String,
    pub sig_path: Option<PathBuf>,
    pub envelope: Option<PackageSignatureEnvelope>,
    pub delta_path: Option<PathBuf>,
    pub delta_bytes: Option<usize>,
    pub delta_stats: Option<DeltaStatsSummary>,
}

pub fn run_pack(opts: PackOptions) -> Result<PackResult> {
    let (archive, dpk_bytes) =
        pack_directory_in_memory(&opts.root_dir, opts.manifest_path.as_deref())?;

    let out_path = opts.out_path.unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}-{}-{}.dpk",
            archive.manifest.name,
            archive.manifest.version,
            archive.manifest.arch.as_str()
        ))
    });
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_path, &dpk_bytes)?;

    let effective_key = match opts.key_path {
        Some(p) => Some(p),
        None => {
            let def = default_private_key_path();
            if def.is_file() { Some(def) } else { None }
        }
    };

    let (sig_path, envelope) = if let Some(kp) = effective_key {
        let (sk, key_id, _) = load_signing_key(&kp)?;
        let env = PackageSignatureEnvelope::sign_publisher(
            &archive.manifest,
            archive.archive_blake3,
            key_id,
            &sk,
        )?;
        let sp = PathBuf::from(format!("{}.sig.json", out_path.display()));
        fs::write(&sp, serde_json::to_vec_pretty(&env)?)?;
        (Some(sp), Some(env))
    } else {
        (None, None)
    };

    let (delta_path, delta_bytes, delta_stats) = if let Some(base_dpk) = opts.delta_from {
        let old_bytes = fs::read(&base_dpk)?;
        let _ = DpkArchive::from_dpk_bytes(&old_bytes)?;
        let patch = DeltaPatch::create(&old_bytes, &dpk_bytes)?;
        let stats = patch.stats();
        let patch_bytes = patch.to_bytes()?;
        let dp = opts
            .delta_out
            .unwrap_or_else(|| PathBuf::from(format!("{}.dpkd", out_path.display())));
        if let Some(parent) = dp.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dp, &patch_bytes)?;
        (
            Some(dp),
            Some(patch_bytes.len()),
            Some(DeltaStatsSummary {
                copy_ops: stats.copy_ops,
                literal_ops: stats.literal_ops,
                bytes_copied_from_base: stats.bytes_copied_from_base,
                literal_raw_bytes: stats.literal_raw_bytes,
                literal_zstd_bytes: stats.literal_zstd_bytes,
            }),
        )
    } else {
        (None, None, None)
    };

    Ok(PackResult {
        package_name: archive.manifest.name,
        version: archive.manifest.version.to_string(),
        arch: archive.manifest.arch.as_str().to_owned(),
        out_path,
        size_bytes: dpk_bytes.len(),
        manifest_blake3: hex::encode(archive.manifest_blake3),
        archive_blake3: hex::encode(archive.archive_blake3),
        sig_path,
        envelope,
        delta_path,
        delta_bytes,
        delta_stats,
    })
}

pub fn pack_directory_in_memory(
    root_dir: &Path,
    manifest_path: Option<&Path>,
) -> Result<(DpkArchive, Vec<u8>)> {
    let mp = resolve_manifest_path(root_dir, manifest_path);
    let manifest_src = fs::read_to_string(&mp).map_err(|e| {
        CliError::InvalidArg(format!("cannot read Package.toml at '{}': {e}", mp.display()))
    })?;
    let manifest = PackageManifest::parse_toml(&manifest_src)?;

    let mut declared_execs = BTreeSet::new();
    for ep in &manifest.entrypoints {
        declared_execs.insert(ep.exec.clone());
    }
    for unit in &manifest.service_units {
        declared_execs.insert(unit.exec.clone());
    }

    let mut builder = DpkBuilder::new(manifest)?;
    walk_dir_deterministic(root_dir, root_dir, &declared_execs, &mut builder)?;

    let archive = builder.build()?;
    let bytes = archive.to_dpk_bytes()?;
    Ok((archive, bytes))
}

/// Wraps a raw ELF64 binary into a verified `.dpk` archive in memory.
pub fn wrap_binary_in_memory(
    bin_path: &Path,
    manifest_path: Option<&Path>,
    fallback_publisher_id: Option<&str>,
) -> Result<(DpkArchive, Vec<u8>)> {
    let bytes = fs::read(bin_path)?;
    let bin_name = bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::InvalidArg("binary path has invalid filename".into()))?;
    let rel_exec = format!("bin/{bin_name}");

    let sibling_manifest = bin_path
        .parent()
        .map(|p| p.join("Package.toml"))
        .filter(|p| p.is_file());
    let resolved_manifest = manifest_path.map(Path::to_path_buf).or(sibling_manifest);

    let manifest = if let Some(mp) = resolved_manifest {
        let src = fs::read_to_string(&mp)?;
        PackageManifest::parse_toml(&src)?
    } else {
        synthesize_manifest_from_elf(&bytes, bin_name, &rel_exec, fallback_publisher_id)?
    };

    let mut builder = DpkBuilder::new(manifest)?;
    builder.add_file(rel_exec, 0o755, true, bytes)?;
    let archive = builder.build()?;
    let dpk_bytes = archive.to_dpk_bytes()?;
    Ok((archive, dpk_bytes))
}

fn synthesize_manifest_from_elf(
    elf_bytes: &[u8],
    bin_name: &str,
    rel_exec: &str,
    fallback_publisher_id: Option<&str>,
) -> Result<PackageManifest> {
    let app = inspect_elf_app(elf_bytes, rel_exec);
    let sanitized_name: String = bin_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = if sanitized_name.is_empty() {
        "app".to_owned()
    } else {
        sanitized_name
    };

    let arch = if elf_bytes.len() >= 20 && &elf_bytes[0..4] == b"\x7fELF" {
        match u16::from_le_bytes([elf_bytes[18], elf_bytes[19]]) {
            183 => PackageArch::Aarch64,
            62 => PackageArch::X86_64,
            _ => PackageArch::Any,
        }
    } else {
        PackageArch::Any
    };

    let publisher_id = if app.has_elf_meta && !app.publisher_str().is_empty() {
        app.publisher_str().to_owned()
    } else if let Some(p) = fallback_publisher_id
        && !p.trim().is_empty()
    {
        p.trim().to_owned()
    } else {
        "org.dinoforge.dev".to_owned()
    };

    let mut manifest = PackageManifest {
        name: name.clone(),
        version: Version::new(0, 1, 0),
        arch,
        abi_version: 1,
        license: "MIT".to_owned(),
        description: format!("DinoForgeOS packaged binary '{name}'"),
        publisher_id,
        dependencies: Default::default(),
        provides: Vec::new(),
        permissions: Default::default(),
        loom_shaders: Vec::new(),
        entrypoints: vec![dinopkg_core::EntrypointDecl {
            id: format!("org.dinoforge.{name}"),
            name: if app.has_elf_meta && !app.display_name_str().is_empty() {
                app.display_name_str().to_owned()
            } else {
                name.clone()
            },
            exec: rel_exec.to_owned(),
            args: Vec::new(),
            category: Some("utilities".to_owned()),
            icon: None,
            pin_dock: app.is_pinned_dock(),
        }],
        service_units: Vec::new(),
    };

    // Map ELF-audited/declared caps cleanly into declarative permissions.
    let caps = app.effective_caps;
    if (caps & dinopkg_core::CAP_NET) != 0 {
        manifest.permissions.net.allow = true;
    }
    if (caps & dinopkg_core::CAP_FS) != 0 {
        manifest
            .permissions
            .fs
            .read_paths
            .push("/workspace".to_owned());
    }
    if (caps & dinopkg_core::CAP_GPU) != 0 {
        manifest
            .permissions
            .device
            .allow_devices
            .push("gpu0".to_owned());
    }
    if (caps & dinopkg_core::CAP_IPC) != 0 {
        manifest
            .permissions
            .ipc
            .requested_services
            .push("ipc".to_owned());
    }

    manifest.validate()?;
    Ok(manifest)
}

fn walk_dir_deterministic(
    root: &Path,
    dir: &Path,
    declared_execs: &BTreeSet<String>,
    builder: &mut DpkBuilder,
) -> Result<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    children.sort();

    for path in children {
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let rel_path = path
            .strip_prefix(root)
            .map_err(|_| CliError::InvalidArg("path escapes package root".into()))?;
        let rel_str = rel_path
            .to_str()
            .ok_or_else(|| CliError::InvalidArg("non-UTF8 path inside package".into()))?
            .replace('\\', "/");

        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            let target_str = target.to_string_lossy().into_owned();
            builder.add_symlink(rel_str, target_str)?;
            continue;
        }

        if meta.is_dir() {
            if IGNORED_DIRS.contains(&fname) {
                continue;
            }
            walk_dir_deterministic(root, &path, declared_execs, builder)?;
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        if rel_str == "Package.toml"
            || fname.ends_with(".dpk")
            || fname.ends_with(".dpkd")
            || fname.ends_with(".sig.json")
        {
            continue;
        }

        let data = fs::read(&path)?;
        let mode = file_mode(&meta);
        let is_exec = (mode & 0o111) != 0
            || declared_execs.contains(&rel_str)
            || rel_str.starts_with("bin/");
        builder.add_file(rel_str, mode, is_exec, data)?;
    }

    Ok(())
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}
