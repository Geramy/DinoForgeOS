use anyhow::Result;
use forge_manifest::MachineManifest;
use std::path::Path;

use crate::pki::{is_strict_pki_profile, stage_pki_and_ca_bundle};
use crate::probe::resolve_profile;

pub fn cmd_build(repo_root: &Path, profile: &str) -> Result<()> {
    let profile_path = resolve_profile(repo_root, profile);
    let manifest = MachineManifest::load(&profile_path)?;
    let artifacts = forge_builder::build_profile(repo_root, &profile_path)?;
    let strict_pki = is_strict_pki_profile(&manifest);
    let pki_report = stage_pki_and_ca_bundle(repo_root, &artifacts.rootfs_dir, strict_pki)?;
    println!(
        "[xtask] Staged PKI ({} tier certs, {} CA bundles) into {}",
        pki_report.pki_certs_staged,
        pki_report.ca_bundles_staged,
        artifacts.rootfs_dir.display()
    );
    if let Some(ref payload) = artifacts.switch1_payload {
        println!("[xtask] Switch 1 DinoBoot payload: {}", payload.display());
    }
    if let Some(ref boot_img) = artifacts.android_boot_img {
        println!("[xtask] Android boot.img v4: {}", boot_img.display());
    }
    Ok(())
}
