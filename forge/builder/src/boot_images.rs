use crate::android_bootimg;
use anyhow::{Context, Result, ensure};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};

/// Returns `true` when `manifest` should emit an AOSP Android `boot.img` v4 image
/// (AArch64 DeviceTree targets such as `samsung-s25-ultra-sm-s938w`, `moto-edge70-fusion`,
/// and `qemu-aarch64`).
pub fn should_pack_android_boot_img(manifest: &MachineManifest) -> bool {
    manifest.machine.arch == ArchKind::Aarch64
        && manifest.boot.firmware_table == "devicetree"
        && manifest.machine.id != "apple-m5-max"
        && manifest.machine.id != "nintendo-switch-1"
}

/// Emit a Hekate/L4T `Image` only for a profile with a native L4T boot contract.
/// The current Switch 1 profile uses UEFI and does not provide a BL33 loader.
pub fn should_pack_hekate_arm64_image(manifest: &MachineManifest) -> bool {
    manifest.machine.id == "nintendo-switch-1" && manifest.boot.protocol == "hekate-l4t"
}

/// Packs a standalone ARM64 Linux boot `Image` with a valid 64-byte `ARM\x64` header
/// (`code0 = 0x1400_0010` branch over 64B header, `text_offset = 0x0008_0000`,
/// page-aligned `image_size`, `flags = 0x0A` [LE + 4K pages + anywhere], `magic = 0x644D_5241`
/// at offset `0x38`) prepended onto `kernel_bytes` and writes it to `out_path`.
pub fn pack_arm64_linux_image(kernel_bytes: &[u8], out_path: &Path) -> Result<usize> {
    let image_bytes = android_bootimg::prepend_arm64_image_header(kernel_bytes);
    ensure!(
        image_bytes.len() >= 68 && &image_bytes[64..68] != b"\x7fELF",
        "ARM64 Image entry would execute an ELF header; build a native loader before packaging"
    );
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, &image_bytes).with_context(|| {
        format!(
            "failed to write Hekate/L4T ARM64 Linux Image to {}",
            out_path.display()
        )
    })?;
    Ok(image_bytes.len())
}

/// Packs an AOSP Android `boot.img` v4 image with 64-byte ARM64 `ARMd` header + `BINFS.PACK`
/// ramdisk for `fastboot boot` when applicable to `manifest`.
pub fn pack_android_boot_img_if_needed(
    manifest: &MachineManifest,
    built_kernel: &Path,
    binfs_pack: &[u8],
    out_dir: &Path,
) -> Result<Option<PathBuf>> {
    if !should_pack_android_boot_img(manifest) {
        return Ok(None);
    }
    let kernel_bytes = fs::read(built_kernel).with_context(|| {
        format!(
            "failed to read compiled kernel for Android boot.img v4 at {}",
            built_kernel.display()
        )
    })?;
    let cmdline = format!(
        "console=tty0 earlycon dinoforge.profile={} dinoforge.boot=fastboot_v4",
        manifest.machine.id
    );
    let boot_img_bytes = android_bootimg::pack_boot_img_v4(
        &kernel_bytes,
        binfs_pack,
        &cmdline,
        android_bootimg::DEFAULT_OS_VERSION,
    )
    .context("failed to pack Android boot.img v4")?;
    let boot_img_path = out_dir.join(format!("dinoforge-{}-boot.img", manifest.machine.id));
    fs::write(&boot_img_path, &boot_img_bytes).with_context(|| {
        format!(
            "failed to write Android boot.img v4 to {}",
            boot_img_path.display()
        )
    })?;
    println!(
        "[forge] Packed Android boot.img v4 ({} bytes, fastboot boot ready) at {}",
        boot_img_bytes.len(),
        boot_img_path.display()
    );
    Ok(Some(boot_img_path))
}

/// Packs a standalone Hekate/L4T ARM64 Linux `Image` alongside the ESP when applicable to `manifest`.
pub fn pack_hekate_arm64_image_if_needed(
    manifest: &MachineManifest,
    built_kernel: &Path,
    out_dir: &Path,
) -> Result<Option<PathBuf>> {
    if !should_pack_hekate_arm64_image(manifest) {
        return Ok(None);
    }
    let kernel_bytes = fs::read(built_kernel).with_context(|| {
        format!(
            "failed to read compiled kernel for Hekate/L4T ARM64 Image at {}",
            built_kernel.display()
        )
    })?;
    let image_path = out_dir.join(format!("dinoforge-{}-Image", manifest.machine.id));
    let image_len = pack_arm64_linux_image(&kernel_bytes, &image_path)?;
    println!(
        "[forge] Packed Hekate/L4T ARM64 Image ({image_len} bytes, ARM\\x64 header ready) at {}",
        image_path.display()
    );
    Ok(Some(image_path))
}
