use crate::{boot_images, dinofs_pack, esp_stage, kernel_build, switch1_payload, userspace_build};
use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct BuildArtifacts {
    pub profile_id: String,
    pub esp_dir: PathBuf,
    pub efi_binary: PathBuf,
    pub kernel_elf: PathBuf,
    pub rootfs_dir: PathBuf,
    pub android_boot_img: Option<PathBuf>,
    pub arm64_linux_image: Option<PathBuf>,
    pub switch1_payload: Option<PathBuf>,
    pub switch1_sd_dir: Option<PathBuf>,
}

/// Resolves `<repo_root>/dinoforge` in the split submodule layout or `repo_root` when flat.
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

    let generated = forge_codegen::generate(&manifest, &kernel_root, &out_dir)?;
    let built_efi = kernel_build::build_uefi_stub(&kernel_root, &manifest, &out_dir)?;
    let built_kernel =
        kernel_build::build_kernel(&kernel_root, &manifest, &generated.kernel_image_dir, &out_dir)?;
    let userspace = userspace_build::build_userspace_and_binfs(
        repo_root,
        &manifest,
        &out_dir,
        &generated.generated_include_dir,
        &generated.config_dir,
    )?;

    let rootfs_dir = out_dir.join("rootfs");
    if !userspace.binfs_pack.is_empty() {
        let entries = dinofs_pack::unpack_binfs_entries(&userspace.binfs_pack)?;
        dinofs_pack::stage_entries_to_dir(&rootfs_dir, &entries)?;
    }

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
    let switch1_out = switch1_payload::pack_switch1_payload_if_needed(
        &manifest,
        &built_kernel,
        &userspace.binfs_pack,
        &out_dir,
    )?;
    let (switch1_payload, switch1_sd_dir) = match switch1_out {
        Some((p, sd)) => (Some(p), Some(sd)),
        None => (None, None),
    };

    Ok(BuildArtifacts {
        profile_id: manifest.machine.id,
        esp_dir: staged.esp_dir,
        efi_binary: staged.efi_binary,
        kernel_elf: staged.kernel_elf,
        rootfs_dir,
        android_boot_img,
        arm64_linux_image,
        switch1_payload,
        switch1_sd_dir,
    })
}
