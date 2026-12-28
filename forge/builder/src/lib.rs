//! Target-specialized DinoForgeOS build pipeline orchestrator.

pub mod android_bootimg;
pub mod boot_images;
pub mod esp_stage;
pub mod kernel_build;
pub mod loom_pipeline;
pub mod userspace_build;

pub use runtime_loom_compiler::maxwell_sm53;

pub use boot_images::{
    pack_arm64_linux_image, should_pack_android_boot_img, should_pack_hekate_arm64_image,
};
pub use kernel_build::kernel_safe_target_features;

use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct BuildArtifacts {
    pub profile_id: String,
    pub esp_dir: PathBuf,
    pub efi_binary: PathBuf,
    pub kernel_elf: PathBuf,
    pub android_boot_img: Option<PathBuf>,
    pub arm64_linux_image: Option<PathBuf>,
}

/// Resolves the kernel/hardware submodule root (`<repo_root>/dinoforge` when using the
/// split `DinoForgeOS` + `DinoForge` submodule layout, or `repo_root` in a flat checkout).
pub fn resolve_kernel_root(repo_root: &Path) -> PathBuf {
    let sub = repo_root.join("dinoforge");
    if sub.join("kernel").is_dir() && sub.join("drivers").is_dir() {
        sub
    } else {
        repo_root.to_path_buf()
    }
}

pub fn build_profile(repo_root: &Path, profile_path: &Path) -> Result<BuildArtifacts> {
    let manifest = MachineManifest::load(profile_path)?;
    let kernel_root = resolve_kernel_root(repo_root);
    let out_dir = repo_root.join("target/forge").join(&manifest.machine.id);
    fs::create_dir_all(&out_dir)?;

    println!(
        "[forge] Generating machine_cfg for '{}' ({}, target-cpu={})",
        manifest.machine.id,
        manifest.machine.arch.as_str(),
        manifest.machine.target_cpu
    );
    let generated = forge_codegen::generate(&manifest, &kernel_root, &out_dir)?;

    let built_efi = kernel_build::build_uefi_stub(&kernel_root, &manifest, &out_dir)?;
    let built_kernel = kernel_build::build_kernel(
        &kernel_root,
        &manifest,
        &generated.kernel_image_dir,
        &out_dir,
    )?;
    let userspace = userspace_build::build_userspace_and_binfs(
        repo_root,
        &manifest,
        &out_dir,
        &generated.generated_include_dir,
        &generated.config_dir,
    )?;

    let staged = esp_stage::stage_esp(
        &manifest,
        profile_path,
        &out_dir,
        built_efi.as_deref(),
        &built_kernel,
        userspace.init_elf.as_deref(),
        &userspace.binfs_pack,
    )?;

    let android_boot_img = boot_images::pack_android_boot_img_if_needed(
        &manifest,
        &built_kernel,
        &userspace.binfs_pack,
        &out_dir,
    )?;
    let arm64_linux_image =
        boot_images::pack_hekate_arm64_image_if_needed(&manifest, &built_kernel, &out_dir)?;

    Ok(BuildArtifacts {
        profile_id: manifest.machine.id,
        esp_dir: staged.esp_dir,
        efi_binary: staged.efi_binary,
        kernel_elf: staged.kernel_elf,
        android_boot_img,
        arm64_linux_image,
    })
}
