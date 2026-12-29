use anyhow::{Context, Result};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub fn resolve_profile(repo_root: &Path, profile: &str) -> PathBuf {
    let p = Path::new(profile);
    if p.exists() {
        p.to_path_buf()
    } else if repo_root.join(p).exists() {
        repo_root.join(p)
    } else {
        let sub_path = repo_root
            .join("dinoforge/forge/profiles")
            .join(format!("{profile}.toml"));
        if sub_path.exists() {
            sub_path
        } else {
            repo_root
                .join("forge/profiles")
                .join(format!("{profile}.toml"))
        }
    }
}

pub fn cmd_probe(repo_root: &Path, cache: PathBuf, refresh: bool, print: bool) -> Result<()> {
    let cache_path = if cache.is_relative() {
        repo_root.join(&cache)
    } else {
        cache
    };
    let hit_cache = !refresh && cache_path.exists();
    let manifest: MachineManifest =
        forge_probe::probe_or_load_cached_manifest(&cache_path, refresh)?;
    println!(
        "[xtask] {} hardware descriptor at {}",
        if hit_cache {
            "Loaded cached"
        } else {
            "Probed & cached"
        },
        cache_path.display()
    );
    println!(
        "[xtask] Machine '{}' ({}, target_cpu={}, cores={}, page_size={}, irq={}, iommu={})",
        manifest.machine.id,
        manifest.machine.arch.as_str(),
        manifest.machine.target_cpu,
        manifest.cpu.cores,
        manifest.cpu.page_size,
        manifest.cpu.irq_chip,
        manifest.cpu.iommu
    );
    println!(
        "[xtask] Detected {} fixed drivers (fingerprint={})",
        manifest.drivers.fixed.len(),
        manifest.machine.fingerprint_blake3
    );
    for drv in &manifest.drivers.fixed {
        println!(
            "  - {:12} driver={:16} bus={:8} base={:?} irq={:?} bdf={:?}",
            drv.name,
            drv.driver,
            drv.bus,
            drv.base.map(|b| format!("0x{b:x}")),
            drv.irq,
            drv.effective_bdf(),
        );
    }
    if print {
        let raw = fs::read_to_string(&cache_path)
            .with_context(|| format!("read {}", cache_path.display()))?;
        println!("\n{raw}");
    }
    Ok(())
}
