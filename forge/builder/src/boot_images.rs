use crate::android_bootimg;
use anyhow::{Context, Result, bail};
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

/// Returns `true` when `manifest` should emit a standalone Hekate / L4T ARM64 Linux `Image`
/// (`dinoforge-<profile>-Image`) alongside the UEFI ESP.
///
/// Requires `arch = "aarch64"`, `id = "nintendo-switch-1"`, and `boot.protocol = "hekate-l4t"`.
/// Profiles configured with `boot.protocol = "uefi"` emit only the UEFI ESP until the native
/// flat-binary BL33 chainload stage is wired.
pub fn should_pack_hekate_arm64_image(manifest: &MachineManifest) -> bool {
    manifest.machine.arch == ArchKind::Aarch64
        && manifest.machine.id == "nintendo-switch-1"
        && manifest.boot.protocol == "hekate-l4t"
}

/// Validates and packs a flat AArch64 kernel binary (or pre-wrapped `ARMd` Image) with a valid
/// 64-byte ARM64 Linux boot `Image` header (`code0 = 0x1400_0010` branch over 64B header,
/// `text_offset = 0x0008_0000`, page-aligned `image_size`, `flags = 0x0A` [LE + 4K pages +
/// anywhere], `magic = 0x644D_5241` `"ARMd"` at offset `0x38`) and writes it to `out_path`.
///
/// Rejects empty/`< 4`-byte inputs, raw `\x7fELF` / `MZ` PE / all-zero `0x00000000` entry payloads,
/// and malformed pre-wrapped `ARMd` images before allocating or writing `out_path`.
pub fn pack_arm64_linux_image(kernel_bytes: &[u8], out_path: &Path) -> Result<usize> {
    if kernel_bytes.len() < 4 {
        bail!(
            "cannot pack ARM64 Linux Image: kernel binary too small ({} < 4 bytes)",
            kernel_bytes.len()
        );
    }

    let is_prewrapped_armd = kernel_bytes.len() >= android_bootimg::ARM64_IMAGE_HEADER_SIZE
        && u32::from_le_bytes([
            kernel_bytes[56],
            kernel_bytes[57],
            kernel_bytes[58],
            kernel_bytes[59],
        ]) == android_bootimg::ARM64_IMAGE_MAGIC;

    if is_prewrapped_armd {
        if kernel_bytes.len() < android_bootimg::ARM64_IMAGE_HEADER_SIZE + 4 {
            bail!(
                "pre-wrapped ARMd Image too small ({} < 68 bytes)",
                kernel_bytes.len()
            );
        }
        let code0 = u32::from_le_bytes([
            kernel_bytes[0],
            kernel_bytes[1],
            kernel_bytes[2],
            kernel_bytes[3],
        ]);
        if code0 == 0 {
            bail!("pre-wrapped ARMd Image has invalid zero branch instruction (code0 == 0)");
        }
        let entry = &kernel_bytes[64..68];
        if entry == b"\x7fELF" {
            bail!("pre-wrapped ARMd Image payload must be flat AArch64 code, found ELF header");
        }
        if &entry[0..2] == b"MZ" {
            bail!("pre-wrapped ARMd Image payload must be flat AArch64 code, found PE/MZ header");
        }
        if entry == [0, 0, 0, 0] {
            bail!("pre-wrapped ARMd Image has all-zero entry instruction at offset 64");
        }
    } else {
        if &kernel_bytes[0..4] == b"\x7fELF" {
            bail!(
                "cannot pack ARM64 Linux Image from raw ELF binary (flat AArch64 binary required)"
            );
        }
        if &kernel_bytes[0..2] == b"MZ" {
            bail!(
                "cannot pack ARM64 Linux Image from PE/MZ binary (flat AArch64 binary required)"
            );
        }
        if kernel_bytes[0..4] == [0, 0, 0, 0] {
            bail!(
                "cannot pack ARM64 Linux Image with all-zero entry instruction (0x00000000)"
            );
        }
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let image_bytes = android_bootimg::prepend_arm64_image_header(kernel_bytes);
    fs::write(out_path, &image_bytes).with_context(|| {
        format!(
            "failed to write Hekate/L4T ARM64 Linux Image to {}",
            out_path.display()
        )
    })?;
    Ok(image_bytes.len())
}

/// Packs an AOSP Android `boot.img` v4 image wrapping `KERNEL.ELF` + `BINFS.PACK` inside
/// `android_abl_arm64`'s executable `ARM\x64` (`ARMd`) `dinoforge-android-stub` (`DFSTUB01`
/// bundle, real executable AArch64 instructions at offset `0x40` — never raw `\x7fELF`).
pub fn pack_android_boot_img_if_needed(
    manifest: &MachineManifest,
    built_kernel: &Path,
    binfs_pack: &[u8],
    out_dir: &Path,
) -> Result<Option<PathBuf>> {
    let boot_img_path = out_dir.join(format!("dinoforge-{}-boot.img", manifest.machine.id));
    if !should_pack_android_boot_img(manifest) {
        if boot_img_path.exists() {
            let _ = fs::remove_file(&boot_img_path);
        }
        return Ok(None);
    }
    let kernel_bytes = fs::read(built_kernel).with_context(|| {
        format!(
            "failed to read compiled kernel for Android boot.img v4 at {}",
            built_kernel.display()
        )
    })?;

    let efi_df_dir = out_dir.join("esp/EFI/DINOFORGE");
    let kernel_sig = fs::read(efi_df_dir.join("KERNEL.SIG")).ok();
    let init_elf = fs::read(efi_df_dir.join("INIT.ELF")).ok();
    let sysconfig = fs::read(efi_df_dir.join("SYSCONFIG.BIN")).ok();
    let boot_policy = fs::read(efi_df_dir.join("BOOT.POLICY")).ok();

    let arm64_stub = boot_board_android_abl::build_android_arm64_image_stub(
        &boot_board_android_abl::AndroidStubConfig::default(),
        &boot_board_android_abl::StubPayloadInputs {
            kernel_elf: &kernel_bytes,
            kernel_sig: kernel_sig.as_deref(),
            init_elf: init_elf.as_deref(),
            binfs_pack: (!binfs_pack.is_empty()).then_some(binfs_pack),
            sysconfig: sysconfig.as_deref(),
            boot_policy: boot_policy.as_deref(),
        },
    )
    .map_err(|e| anyhow::anyhow!("failed to build android_abl_arm64 Image stub: {e:?}"))?;

    if arm64_stub.len() < 68
        || &arm64_stub[56..60] != b"ARMd"
        || &arm64_stub[0..4] == b"\x7fELF"
        || &arm64_stub[64..68] == b"\x7fELF"
        || &arm64_stub[64..66] == b"MZ"
        || arm64_stub[64..68] == [0, 0, 0, 0]
    {
        bail!("android_abl_arm64 stub failed executable ARM64 Image entry invariant");
    }
    boot_board_android_abl::parse_android_arm64_image_stub(&arm64_stub)
        .map_err(|e| anyhow::anyhow!("android_abl_arm64 stub self-verification failed: {e:?}"))?;

    let cmdline = format!(
        "console=tty0 earlycon dinoforge.profile={} dinoforge.boot=fastboot_v4",
        manifest.machine.id
    );
    let boot_img_bytes = android_bootimg::pack_boot_img_v4(
        &arm64_stub,
        binfs_pack,
        &cmdline,
        android_bootimg::DEFAULT_OS_VERSION,
    )
    .context("failed to pack Android boot.img v4")?;
    fs::write(&boot_img_path, &boot_img_bytes).with_context(|| {
        format!(
            "failed to write Android boot.img v4 to {}",
            boot_img_path.display()
        )
    })?;
    println!(
        "[forge] Packed Android boot.img v4 ({} bytes, executable ARM64 ARMd stub + DFSTUB01) at {}",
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
    let image_path = out_dir.join(format!("dinoforge-{}-Image", manifest.machine.id));
    if !should_pack_hekate_arm64_image(manifest) {
        if image_path.exists() {
            let _ = fs::remove_file(&image_path);
        }
        return Ok(None);
    }
    let kernel_bytes = fs::read(built_kernel).with_context(|| {
        format!(
            "failed to read compiled kernel for Hekate/L4T ARM64 Image at {}",
            built_kernel.display()
        )
    })?;
    let image_len = pack_arm64_linux_image(&kernel_bytes, &image_path)?;
    println!(
        "[forge] Packed Hekate/L4T ARM64 Image ({image_len} bytes, ARM\\x64 header ready) at {}",
        image_path.display()
    );
    Ok(Some(image_path))
}
