use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use dinopkg_core::{DpkArchive, LoomShaderStage};
use runtime_loom_compiler::{CompiledLoomKernel, LoomIsaFamily, compile_loom_source};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};

/// Default path to active machine device profile on DinoForgeOS.
pub const DEVICES_TOML_REL: &str = "config/devices.toml";
/// Subdirectory inside each immutable `/store/<blake3>-<name>-<ver>/` package dir holding compiled GPU shaders.
pub const LOOM_CACHE_DIR: &str = "loom-cache";

/// Recorded metadata for a single specialized shader object in `loom-cache/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecializedShaderEntry {
    pub name: String,
    pub source_path: String,
    pub stage: LoomShaderStage,
    pub entry: String,
    pub target_isa: String,
    pub isa_family: String,
    pub source_blake3: String,
    pub object_file: String,
    pub object_blake3: String,
    pub used_external_loomc: bool,
}

/// Summary report of install-time `.loom` shader specialization into `/store/.../loom-cache/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoomCacheReport {
    pub target_isa: String,
    pub cache_dir: PathBuf,
    pub shaders: Vec<SpecializedShaderEntry>,
}

/// Resolves the active host machine's Loom GPU/NPU ISA target from `<root>/config/devices.toml`.
pub fn detect_target_isa(root: &Path, explicit_override: Option<&str>) -> String {
    if let Some(ov) = explicit_override
        && !ov.trim().is_empty()
    {
        return ov.trim().to_owned();
    }
    if let Ok(env_isa) = std::env::var("DINO_LOOM_ISA")
        && !env_isa.trim().is_empty()
    {
        return env_isa.trim().to_owned();
    }

    let devices_path = root.join(DEVICES_TOML_REL);
    if let Ok(raw) = fs::read_to_string(&devices_path)
        && let Some(isa) = parse_devices_toml_gpu_isa(&raw)
    {
        return isa;
    }

    // Honest default aligned with target architecture when no hardware GPU descriptor is present.
    if std::env::consts::ARCH == "aarch64" {
        "apple-m5-max-gpu".to_owned()
    } else {
        "gfx1151".to_owned()
    }
}

/// Parses `<root>/config/devices.toml` (supports `[gpu]`, `[machine]`, `loom_isa`, `driver`, `profile`).
pub fn parse_devices_toml_gpu_isa(toml_text: &str) -> Option<String> {
    let val: toml::Value = toml::from_str(toml_text).ok()?;
    let candidates = [
        val.get("gpu").and_then(|g| g.get("loom_isa")),
        val.get("gpu").and_then(|g| g.get("isa")),
        val.get("gpu").and_then(|g| g.get("target")),
        val.get("gpu").and_then(|g| g.get("driver")),
        val.get("gpu").and_then(|g| g.get("chip")),
        val.get("machine").and_then(|m| m.get("gpu_isa")),
        val.get("machine").and_then(|m| m.get("profile")),
        val.get("loom_isa"),
        val.get("profile"),
    ];

    for cand in candidates.into_iter().flatten() {
        if let Some(s) = cand.as_str()
            && let Some(mapped) = map_profile_or_chip_to_isa(s)
        {
            return Some(mapped);
        }
    }
    None
}

fn map_profile_or_chip_to_isa(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("strix") || lower.contains("gfx1151") || lower.contains("rdna3.5") {
        return Some("gfx1151".to_owned());
    }
    if lower.contains("gfx1201") || lower.contains("rdna4") {
        return Some("gfx1201".to_owned());
    }
    if lower.contains("gfx1100") || lower.contains("rdna3") {
        return Some("gfx1100".to_owned());
    }
    if lower.contains("gfx942") || lower.contains("cdna3") {
        return Some("gfx942".to_owned());
    }
    if lower.contains("apple") || lower.contains("m5") || lower.contains("agx") {
        return Some("apple-m5-max-gpu".to_owned());
    }
    if lower.contains("adreno_830") || lower.contains("s25") || lower.contains("8-elite") {
        return Some("adreno_830".to_owned());
    }
    if lower.contains("adreno_810") || lower.contains("edge70") || lower.contains("adreno") {
        return Some("adreno_810".to_owned());
    }
    if lower.contains("switch") || lower.contains("gm20b") || lower.contains("maxwell") || lower.contains("tegra") {
        return Some("gm20b".to_owned());
    }
    if lower.contains("xdna") {
        return Some("amd-xdna2".to_owned());
    }
    if lower.contains("ane") {
        return Some("apple-ane".to_owned());
    }
    if lower.contains("hexagon") {
        return Some("qcom-hexagon-v79".to_owned());
    }
    // Pass through explicit supported ISA names directly.
    if !matches!(LoomIsaFamily::from_isa(&lower), LoomIsaFamily::Generic) {
        return Some(lower);
    }
    None
}

/// Compiles all `manifest.loom_shaders` inside `archive` for `target_isa` and writes
/// the resulting `LOOM` v1 `.lco` binaries into `<store_pkg_dir>/loom-cache/`.
///
/// Uses `/bin/loomc` when present and `use_external_loomc` is enabled, or compiles natively
/// via `runtime-loom-compiler` (`compile_loom_source`).
pub fn specialize_archive_shaders(
    archive: &DpkArchive,
    store_pkg_dir: &Path,
    target_isa: &str,
    loomc_bin: Option<&Path>,
) -> Result<LoomCacheReport> {
    let cache_dir = store_pkg_dir.join(LOOM_CACHE_DIR);
    ensure_dir_tree(&cache_dir)?;

    let mut report = LoomCacheReport {
        target_isa: target_isa.to_owned(),
        cache_dir: cache_dir.clone(),
        shaders: Vec::new(),
    };

    if archive.manifest.loom_shaders.is_empty() {
        let index_bytes = serde_json::to_vec_pretty(&report)?;
        let index_path = cache_dir.join("index.json");
        fs::write(&index_path, index_bytes)
            .io_ctx(|| format!("write '{}'", index_path.display()))?;
        return Ok(report);
    }

    for shader in &archive.manifest.loom_shaders {
        let entry = archive.get(&shader.source).ok_or_else(|| {
            ClientError::LoomCompile(format!(
                "declared .loom shader '{}' missing from .dpk archive",
                shader.source
            ))
        })?;
        let source_text = core::str::from_utf8(&entry.data).map_err(|_| {
            ClientError::LoomCompile(format!(
                ".loom shader '{}' is not valid UTF-8",
                shader.source
            ))
        })?;
        let source_blake3 = hex::encode(entry.meta.blake3);

        let mut used_external = false;
        let obj_bytes = if let Some(bin) = loomc_bin
            && bin.is_file()
        {
            if let Ok(bytes) = compile_via_loomc_binary(bin, &cache_dir, &shader.name, source_text, target_isa) {
                used_external = true;
                bytes
            } else {
                compile_in_process(source_text, target_isa, &shader.entry)?
            }
        } else {
            compile_in_process(source_text, target_isa, &shader.entry)?
        };

        let object_file = format!("{}.lco", shader.name);
        let obj_path = cache_dir.join(&object_file);
        fs::write(&obj_path, &obj_bytes)
            .io_ctx(|| format!("write shader '{}'", obj_path.display()))?;
        let object_blake3 = hex::encode(blake3::hash(&obj_bytes).as_bytes());

        report.shaders.push(SpecializedShaderEntry {
            name: shader.name.clone(),
            source_path: shader.source.clone(),
            stage: shader.stage,
            entry: shader.entry.clone(),
            target_isa: target_isa.to_owned(),
            isa_family: format!("{:?}", LoomIsaFamily::from_isa(target_isa)),
            source_blake3,
            object_file,
            object_blake3,
            used_external_loomc: used_external,
        });
    }

    let index_bytes = serde_json::to_vec_pretty(&report)?;
    let index_path = cache_dir.join("index.json");
    fs::write(&index_path, index_bytes)
        .io_ctx(|| format!("write '{}'", index_path.display()))?;
    Ok(report)
}

fn compile_in_process(source_text: &str, target_isa: &str, entry_hint: &str) -> Result<Vec<u8>> {
    let compiled: Vec<CompiledLoomKernel> = compile_loom_source(source_text, target_isa)
        .map_err(|e| ClientError::LoomCompile(e.to_string()))?;

    if let Some(matched) = compiled.iter().find(|k| k.name == entry_hint) {
        return Ok(matched.code_object.clone());
    }
    compiled
        .into_iter()
        .next()
        .map(|k| k.code_object)
        .ok_or_else(|| ClientError::LoomCompile("compiler produced zero kernels".to_owned()))
}

fn compile_via_loomc_binary(
    loomc_bin: &Path,
    cache_dir: &Path,
    shader_name: &str,
    source_text: &str,
    target_isa: &str,
) -> Result<Vec<u8>> {
    let src_tmp = cache_dir.join(format!(".{shader_name}.loom.tmp"));
    let out_tmp = cache_dir.join(format!(".{shader_name}.lco.tmp"));
    fs::write(&src_tmp, source_text.as_bytes())
        .io_ctx(|| format!("write '{}'", src_tmp.display()))?;
    let status = Command::new(loomc_bin)
        .arg("--target")
        .arg(target_isa)
        .arg("--out")
        .arg(&out_tmp)
        .arg(&src_tmp)
        .status();
    let _ = fs::remove_file(&src_tmp);
    match status {
        Ok(s) if s.success() && out_tmp.is_file() => {
            let bytes = fs::read(&out_tmp).io_ctx(|| format!("read '{}'", out_tmp.display()))?;
            let _ = fs::remove_file(&out_tmp);
            Ok(bytes)
        }
        _ => {
            let _ = fs::remove_file(&out_tmp);
            Err(ClientError::LoomCompile(
                "external /bin/loomc invocation failed".to_owned(),
            ))
        }
    }
}
