use anyhow::{Context, Result};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct StagedEsp {
    pub esp_dir: PathBuf,
    pub efi_binary: PathBuf,
    pub kernel_elf: PathBuf,
}

/// Stages the UEFI EFI System Partition (ESP) directory tree containing the bootloader,
/// fallback `REFORGE.EFI`, `KERNEL.ELF`, `INIT.ELF`, `BINFS.PACK`, and `MACHINE.TOML`.
pub fn stage_esp(
    manifest: &MachineManifest,
    profile_path: &Path,
    out_dir: &Path,
    built_efi: Option<&Path>,
    built_kernel: &Path,
    built_init: Option<&Path>,
    binfs_pack: &[u8],
) -> Result<StagedEsp> {
    let esp_dir = out_dir.join("esp");
    let efi_boot_dir = esp_dir.join("EFI/BOOT");
    let efi_df_dir = esp_dir.join("EFI/DINOFORGE");
    fs::create_dir_all(&efi_boot_dir)?;
    fs::create_dir_all(&efi_df_dir)?;

    let efi_binary = efi_boot_dir.join(manifest.machine.arch.efi_boot_filename());
    let reforge_efi = esp_dir.join("EFI/REFORGE.EFI");
    let kernel_elf = efi_df_dir.join("KERNEL.ELF");
    let init_elf = efi_df_dir.join("INIT.ELF");
    let binfs_pack_path = efi_df_dir.join("BINFS.PACK");
    let sysconfig_bin_path = efi_df_dir.join("SYSCONFIG.BIN");
    let staged_manifest = efi_df_dir.join("MACHINE.TOML");

    if let Some(efi_src) = built_efi {
        fs::copy(efi_src, &efi_binary).with_context(|| {
            format!(
                "failed to copy {} -> {}",
                efi_src.display(),
                efi_binary.display()
            )
        })?;
        // Stage generic fallback recovery image at \EFI\REFORGE.EFI for hardware-swap safety
        fs::copy(efi_src, &reforge_efi).with_context(|| {
            format!(
                "failed to stage recovery fallback {} -> {}",
                efi_src.display(),
                reforge_efi.display()
            )
        })?;
    }
    fs::copy(built_kernel, &kernel_elf).with_context(|| {
        format!(
            "failed to copy {} -> {}",
            built_kernel.display(),
            kernel_elf.display()
        )
    })?;
    if let Some(init_bin) = built_init {
        fs::copy(init_bin, &init_elf).with_context(|| {
            format!(
                "failed to copy {} -> {}",
                init_bin.display(),
                init_elf.display()
            )
        })?;
    }
    if !binfs_pack.is_empty() {
        fs::write(&binfs_pack_path, binfs_pack)
            .with_context(|| format!("failed to stage {}", binfs_pack_path.display()))?;
    } else if binfs_pack_path.exists() {
        let _ = fs::remove_file(&binfs_pack_path);
    }
    let sysconfig_blob = forge_codegen::build_sysconfig_blob(manifest)
        .context("failed to build profile-scaled SysConfigBlob for ESP")?;
    fs::write(&sysconfig_bin_path, sysconfig_blob.as_bytes())
        .with_context(|| format!("failed to stage {}", sysconfig_bin_path.display()))?;
    fs::copy(profile_path, &staged_manifest)?;

    println!("[forge] Staged ESP at {}", esp_dir.display());
    Ok(StagedEsp {
        esp_dir,
        efi_binary,
        kernel_elf,
    })
}
