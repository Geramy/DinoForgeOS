//! Local pre-flight verification (`Package.toml`, ELF64 W^X + capabilities, 5-tier PKI, Loom).

mod elf;

use std::fs;
use std::path::{Path, PathBuf};

use dinopkg_core::PackageManifest;
use runtime_loom_compiler::{
    LoomCodeObjectHeader, SUPPORTED_TARGETS, compile_loom_source, parse_loom_source,
};
use serde::Serialize;

use crate::error::{CliError, Result};
use crate::pki::{is_x509_cert_file, parse_artifact_class, verify_x509_for_artifact};

pub use elf::{BinaryCheckReport, check_binary_bytes, format_cap_names};

pub const DEFAULT_LOOM_ISAS: &[&str] = &[
    "gfx1151",
    "apple-m5-max-gpu",
    "adreno_810",
    "adreno_830",
    "gm20b",
];

#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    pub root_dir: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub target_isas: Option<Vec<String>>,
    pub cert_path: Option<PathBuf>,
    pub pki_dir: Option<PathBuf>,
    pub hub_url: Option<String>,
    pub tier: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PkiCheckReport {
    pub subject_cn: Option<String>,
    pub serial_hex: String,
    pub tier_oid: String,
    pub code_signing_eku: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShaderCheckReport {
    pub name: String,
    pub source: String,
    pub entry: String,
    pub compiled_isas: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub manifest_blake3: String,
    pub implied_caps: u64,
    pub binaries: Vec<BinaryCheckReport>,
    pub shaders: Vec<ShaderCheckReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pki: Option<PkiCheckReport>,
}

pub fn resolve_manifest_path(root: &Path, explicit: Option<&Path>) -> PathBuf {
    match explicit {
        Some(p) => p.to_path_buf(),
        None => root.join("Package.toml"),
    }
}

pub fn run_check(opts: &CheckOptions) -> Result<CheckReport> {
    let manifest_path = resolve_manifest_path(&opts.root_dir, opts.manifest_path.as_deref());
    let manifest_src = fs::read_to_string(&manifest_path).map_err(|e| {
        CliError::CheckFailed(format!(
            "cannot read Package.toml at '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let manifest = PackageManifest::parse_toml(&manifest_src)?;
    let manifest_blake3 = manifest.blake3_hex()?;

    let mut implied_caps = manifest.permissions.implied_caps();
    for unit in &manifest.service_units {
        implied_caps |= unit.required_caps;
    }

    let mut exec_paths: Vec<String> = Vec::new();
    for ep in &manifest.entrypoints {
        if !exec_paths.contains(&ep.exec) {
            exec_paths.push(ep.exec.clone());
        }
    }
    for unit in &manifest.service_units {
        if !exec_paths.contains(&unit.exec) {
            exec_paths.push(unit.exec.clone());
        }
    }

    // Also inspect any compiled ELF binaries under `<root>/bin/`.
    let bin_dir = opts.root_dir.join("bin");
    if bin_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&bin_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                let rel = format!("bin/{name}");
                if !exec_paths.contains(&rel) {
                    exec_paths.push(rel);
                }
            }
        }
    }

    let mut binary_reports = Vec::new();
    for rel_exec in &exec_paths {
        let full_exec = opts.root_dir.join(rel_exec);
        if !full_exec.exists() {
            return Err(CliError::CheckFailed(format!(
                "declared executable '{rel_exec}' does not exist at '{}'",
                full_exec.display()
            )));
        }
        let meta = fs::symlink_metadata(&full_exec)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full_exec)?;
            dinopkg_core::validate_symlink_target(rel_exec, &target.to_string_lossy())?;
        }
        let bytes = fs::read(&full_exec)?;
        let report = check_binary_bytes(&manifest, implied_caps, rel_exec, &bytes)?;
        binary_reports.push(report);
    }

    let mut shader_reports = Vec::new();
    for shader in &manifest.loom_shaders {
        let shader_path = opts.root_dir.join(&shader.source);
        if !shader_path.is_file() {
            return Err(CliError::CheckFailed(format!(
                "declared Loom shader '{}' not found at '{}'",
                shader.source,
                shader_path.display()
            )));
        }
        let src = fs::read_to_string(&shader_path)?;
        let module = parse_loom_source(&src)
            .map_err(|e| CliError::Loom(format!("{}: {e}", shader.source)))?;
        let kernel = module
            .kernels
            .iter()
            .find(|k| k.name == shader.entry)
            .ok_or_else(|| {
                CliError::Loom(format!(
                    "shader '{}' does not define declared entry kernel '@kernel fn {}'",
                    shader.source, shader.entry
                ))
            })?;

        let isas = select_shader_isas(opts.target_isas.as_deref(), &kernel.targets)?;
        let mut compiled_isas = Vec::with_capacity(isas.len());
        for isa in &isas {
            let artifacts = compile_loom_source(&src, isa)
                .map_err(|e| CliError::Loom(format!("{} [{}]: {e}", shader.source, isa)))?;
            for art in &artifacts {
                LoomCodeObjectHeader::parse(&art.code_object).map_err(|e| {
                    CliError::Loom(format!(
                        "{} [{}] kernel '{}': invalid LOOM v1 object: {e}",
                        shader.source, isa, art.name
                    ))
                })?;
            }
            compiled_isas.push(isa.clone());
        }

        shader_reports.push(ShaderCheckReport {
            name: shader.name.clone(),
            source: shader.source.clone(),
            entry: shader.entry.clone(),
            compiled_isas,
        });
    }

    let pki = if let Some(cert_path) = &opts.cert_path {
        if !cert_path.exists() {
            return Err(CliError::CheckFailed(format!(
                "certificate '{}' does not exist",
                cert_path.display()
            )));
        }
        if is_x509_cert_file(cert_path) {
            let artifact_class = parse_artifact_class(opts.tier.as_deref(), Some(&manifest))?;
            let (_, verified) = verify_x509_for_artifact(
                cert_path,
                opts.pki_dir.as_deref(),
                opts.hub_url.as_deref(),
                artifact_class,
            )?;
            Some(PkiCheckReport {
                subject_cn: verified.leaf.subject_cn.clone(),
                serial_hex: verified.leaf.serial_hex(),
                tier_oid: verified.tier.oid_str().to_owned(),
                code_signing_eku: verified.leaf.has_code_signing_eku(),
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok(CheckReport {
        package_name: manifest.name,
        version: manifest.version.to_string(),
        arch: manifest.arch.as_str().to_owned(),
        manifest_blake3,
        implied_caps,
        binaries: binary_reports,
        shaders: shader_reports,
        pki,
    })
}

fn select_shader_isas(
    explicit_isas: Option<&[String]>,
    kernel_targets: &[String],
) -> Result<Vec<String>> {
    let supported: Vec<&str> = SUPPORTED_TARGETS.iter().map(|(isa, _)| *isa).collect();

    if let Some(isas) = explicit_isas {
        if isas.is_empty() {
            return Err(CliError::Loom("ISA list must not be empty".into()));
        }
        for isa in isas {
            if !supported.contains(&isa.as_str()) {
                return Err(CliError::Loom(format!("unsupported Loom target ISA '{isa}'")));
            }
        }
        return Ok(isas.to_vec());
    }

    if kernel_targets.is_empty() {
        return Ok(DEFAULT_LOOM_ISAS.iter().map(|s| (*s).to_owned()).collect());
    }

    let mut chosen = Vec::new();
    for target in kernel_targets {
        if supported.contains(&target.as_str()) && !chosen.contains(target) {
            chosen.push(target.clone());
        }
    }
    if chosen.is_empty() {
        return Ok(DEFAULT_LOOM_ISAS.iter().map(|s| (*s).to_owned()).collect());
    }
    Ok(chosen)
}
