use anyhow::{Context, Result, bail};
use runtime_abi::sysconfig::{
    SYSCONFIG_ABI_VERSION, SYSCONFIG_SCHEMA_FIELDS, SysConfigBlob, SysConfigFieldKind,
    SysConfigFieldMeta,
};
use std::fs;
use std::path::{Path, PathBuf};
use toml::Value;

use super::query_edit::toml_table_to_blob;

#[derive(Debug, Clone)]
pub struct MergedSysConfig {
    pub blob: SysConfigBlob,
    pub target_ram_bytes: u64,
    pub machine_id: String,
    pub merged_table: toml::map::Map<String, Value>,
    pub overlay_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiffEntry {
    pub path: String,
    pub before: String,
    pub after: String,
}

/// Loads `base_toml` and overlays all `*.toml` files in `conf_d_dir` in strict
/// lexicographical filename order, enforcing types, bounds, and security invariants.
pub fn load_and_merge_sysconfig(
    base_toml: &Path,
    conf_d_dir: Option<&Path>,
    ram_override_bytes: Option<u64>,
    release_mode: bool,
) -> Result<MergedSysConfig> {
    let base_raw = fs::read_to_string(base_toml)
        .with_context(|| format!("failed to read base sysconfig {}", base_toml.display()))?;
    let base_val: Value = toml::from_str(&base_raw)
        .with_context(|| format!("invalid TOML in {}", base_toml.display()))?;
    let mut merged = base_val
        .as_table()
        .cloned()
        .context("sysconfig root must be a TOML table")?;

    validate_toml_table_structure(&merged, base_toml, release_mode)?;

    let mut overlay_files = Vec::new();
    if let Some(dir) = conf_d_dir
        && dir.exists()
    {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(dir)
            .with_context(|| format!("failed to read conf.d directory {}", dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("toml") {
                entries.push(path);
            }
        }
        entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

        for overlay_path in entries {
            let raw = fs::read_to_string(&overlay_path)
                .with_context(|| format!("failed to read overlay {}", overlay_path.display()))?;
            let val: Value = toml::from_str(&raw)
                .with_context(|| format!("invalid TOML in overlay {}", overlay_path.display()))?;
            let tbl = val
                .as_table()
                .with_context(|| format!("overlay {} must be a table", overlay_path.display()))?;

            validate_toml_table_structure(tbl, &overlay_path, release_mode)?;
            merge_overlay_checked(&mut merged, tbl, &overlay_path)?;
            overlay_files.push(overlay_path);
        }
    }

    let meta_tbl = merged.get("meta").and_then(|v| v.as_table());
    let machine_id = meta_tbl
        .and_then(|m| m.get("machine_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let target_ram_bytes = ram_override_bytes
        .or_else(|| {
            meta_tbl
                .and_then(|m| m.get("target_ram_bytes"))
                .and_then(|v| v.as_integer())
                .and_then(|n| u64::try_from(n).ok())
        })
        .context("missing target_ram_bytes in [meta] and no --ram-bytes provided")?;

    let blob = toml_table_to_blob(&merged, &machine_id, release_mode)?;
    if let Err(err) = blob.validate_bounds_and_ram_with_release(target_ram_bytes, release_mode) {
        bail!("sysconfig validation failed for '{machine_id}' ({target_ram_bytes} B): {err:?}");
    }

    Ok(MergedSysConfig {
        blob,
        target_ram_bytes,
        machine_id,
        merged_table: merged,
        overlay_files,
    })
}

pub(crate) fn find_field_meta(section: &str, key: &str) -> Option<&'static SysConfigFieldMeta> {
    SYSCONFIG_SCHEMA_FIELDS
        .iter()
        .find(|f| f.section.as_str() == section && f.key == key)
}

fn validate_toml_table_structure(
    table: &toml::map::Map<String, Value>,
    source: &Path,
    release_mode: bool,
) -> Result<()> {
    for (sec_name, sec_val) in table {
        let sec_tbl = sec_val.as_table().with_context(|| {
            format!("{}: section '{}' must be a TOML table", source.display(), sec_name)
        })?;
        if sec_name == "meta" {
            for k in sec_tbl.keys() {
                if !matches!(
                    k.as_str(),
                    "machine_id"
                        | "form_factor"
                        | "abi_version"
                        | "generation"
                        | "flags"
                        | "target_ram_bytes"
                        | "min_ram_bytes"
                        | "estimated_ram_bytes"
                        | "payload_sha256"
                ) {
                    bail!("{}: unknown [meta] key '{}'", source.display(), k);
                }
            }
            continue;
        }

        if !matches!(sec_name.as_str(), "net" | "mm" | "sched" | "fs" | "security") {
            bail!("{}: unknown sysconfig section [{}]", source.display(), sec_name);
        }

        for (key, val) in sec_tbl {
            let meta = find_field_meta(sec_name, key).with_context(|| {
                format!("{}: unknown key [{sec_name}].{key}", source.display())
            })?;
            validate_value_against_meta(meta, val, source, release_mode)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_value_against_meta(
    meta: &SysConfigFieldMeta,
    val: &Value,
    source: &Path,
    release_mode: bool,
) -> Result<u64> {
    match meta.kind {
        SysConfigFieldKind::Bool => {
            let b = val.as_bool().with_context(|| {
                format!("{}: [{}.{}] must be a boolean", source.display(), meta.section.as_str(), meta.key)
            })?;
            let n = u64::from(b);
            if meta.non_downgradeable && (n < meta.min || n > meta.max) {
                if meta.key == "allow_unsigned_blob" && !release_mode {
                    return Ok(n);
                }
                bail!(
                    "{}: security downgrade rejected on [{}.{}] = {}",
                    source.display(),
                    meta.section.as_str(),
                    meta.key,
                    b
                );
            }
            Ok(n)
        }
        SysConfigFieldKind::U32 => {
            let raw = val.as_integer().with_context(|| {
                format!("{}: [{}.{}] must be an integer", source.display(), meta.section.as_str(), meta.key)
            })?;
            let u = u32::try_from(raw).with_context(|| {
                format!("{}: [{}.{}] = {} out of u32 range", source.display(), meta.section.as_str(), meta.key, raw)
            })?;
            check_numeric_bounds(meta, u64::from(u), source)
        }
        SysConfigFieldKind::U64 => {
            let raw = val.as_integer().with_context(|| {
                format!("{}: [{}.{}] must be an integer", source.display(), meta.section.as_str(), meta.key)
            })?;
            let n = u64::try_from(raw).with_context(|| {
                format!("{}: [{}.{}] = {} must be non-negative", source.display(), meta.section.as_str(), meta.key, raw)
            })?;
            check_numeric_bounds(meta, n, source)
        }
    }
}

fn check_numeric_bounds(meta: &SysConfigFieldMeta, n: u64, source: &Path) -> Result<u64> {
    if n < meta.min || n > meta.max {
        if meta.non_downgradeable && n < meta.min {
            bail!(
                "{}: security downgrade rejected on [{}.{}] = {} (min {})",
                source.display(),
                meta.section.as_str(),
                meta.key,
                n,
                meta.min
            );
        }
        bail!(
            "{}: [{}.{}] = {} out of bounds [{}..={}]",
            source.display(),
            meta.section.as_str(),
            meta.key,
            n,
            meta.min,
            meta.max
        );
    }
    Ok(n)
}

fn merge_overlay_checked(
    base: &mut toml::map::Map<String, Value>,
    overlay: &toml::map::Map<String, Value>,
    overlay_path: &Path,
) -> Result<()> {
    for (sec_name, sec_val) in overlay {
        let overlay_sec = sec_val.as_table().context("section must be table")?;
        if sec_name == "meta" {
            let base_sec = base
                .entry(sec_name.clone())
                .or_insert_with(|| Value::Table(toml::map::Map::new()))
                .as_table_mut()
                .context("base [meta] must be table")?;
            for (k, v) in overlay_sec {
                if k == "abi_version" && v.as_integer() != Some(i64::from(SYSCONFIG_ABI_VERSION)) {
                    bail!("{}: cannot override meta.abi_version", overlay_path.display());
                }
                base_sec.insert(k.clone(), v.clone());
            }
            continue;
        }

        let base_sec = base
            .entry(sec_name.clone())
            .or_insert_with(|| Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .context("base section must be table")?;

        for (k, v) in overlay_sec {
            let meta = find_field_meta(sec_name, k).context("validated key")?;
            if meta.non_downgradeable
                && let Some(prev) = base_sec.get(k)
            {
                let prev_num = value_as_u64(prev).unwrap_or(0);
                let next_num = value_as_u64(v).unwrap_or(0);
                if meta.key == "allow_unsigned_blob" {
                    if next_num > prev_num {
                        bail!("{}: overlay cannot weaken [security].allow_unsigned_blob", overlay_path.display());
                    }
                } else if next_num < prev_num {
                    bail!(
                        "{}: overlay cannot weaken non-downgradeable [{}.{}] ({} -> {})",
                        overlay_path.display(),
                        sec_name,
                        k,
                        prev_num,
                        next_num
                    );
                }
            }
            base_sec.insert(k.clone(), v.clone());
        }
    }
    Ok(())
}

fn value_as_u64(val: &Value) -> Option<u64> {
    if let Some(b) = val.as_bool() {
        Some(u64::from(b))
    } else {
        val.as_integer().and_then(|n| u64::try_from(n).ok())
    }
}
