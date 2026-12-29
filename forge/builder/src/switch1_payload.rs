use anyhow::{Context, Result, bail};
use boot_board_android_abl::{
    AndroidStubConfig, StubPayloadInputs, build_android_arm64_image_stub,
    parse_android_arm64_image_stub,
};
use boot_board_tegra210_switch1::{
    ARMV4T_BRANCH_OVER_HEADER, PAYLOAD_FLAG_HEKATE_COMPAT, PAYLOAD_FLAG_STANDALONE_RCM,
    SWITCH1_PAYLOAD_MAGIC, Switch1PayloadConfig, build_switch1_payload, parse_switch1_payload,
};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};

/// Tegra210 BPMP IRAM entry point for `payload.bin` (`0x4001_0000`).
pub const SWITCH1_BPMP_IRAM_ENTRY: u32 = 0x4001_0000;
/// Tegra210 BPMP IRAM stack top (`0x4003_F000`).
pub const SWITCH1_BPMP_IRAM_STACK_TOP: u32 = 0x4003_F000;
/// Tegra210 CCPLEX AArch64 Stage-1 load/entry physical address (`0x8008_0000`).
pub const SWITCH1_CCPLEX_STAGE1_PHYS: u64 = 0x8008_0000;
/// Tegra210 Secure Boot (`SB`) base (`0x6000_C200`).
pub const SWITCH1_SB_BASE: u32 = 0x6000_C200;
/// Tegra210 Flow Controller base (`0x6000_7000`).
pub const SWITCH1_FLOW_BASE: u32 = 0x6000_7000;

/// Returns `true` when `manifest` should emit standalone `dinoforge-nintendo-switch-1-payload.bin`
/// and the standalone microSD bundle (`payload.bin` + `EFI/DINOFORGE/...`).
pub fn should_pack_switch1_payload(manifest: &MachineManifest) -> bool {
    manifest.machine.arch == ArchKind::Aarch64 && manifest.machine.id == "nintendo-switch-1"
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let src_p = entry.path();
        let dst_p = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&src_p, &dst_p)?;
        } else if ty.is_file() {
            fs::copy(&src_p, &dst_p)?;
        }
    }
    Ok(())
}

/// Emits `dinoforge-<profile>-payload.bin` (ARM7TDMI/BPMP `0x4001_0000` header + executable
/// AArch64 DinoBoot stage, never `\x7fELF` at entry) and stages `switch1-sdcard/` containing
/// `payload.bin`, `EFI/DINOFORGE/*`, and `README-SWITCH1.txt`.
pub fn pack_switch1_payload_if_needed(
    manifest: &MachineManifest,
    built_kernel: &Path,
    binfs_pack: &[u8],
    out_dir: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let payload_path = out_dir.join(format!("dinoforge-{}-payload.bin", manifest.machine.id));
    if !should_pack_switch1_payload(manifest) {
        if payload_path.exists() {
            let _ = fs::remove_file(&payload_path);
        }
        return Ok(None);
    }

    let kernel_bytes = fs::read(built_kernel).with_context(|| {
        format!(
            "failed to read compiled kernel for Switch 1 payload at {}",
            built_kernel.display()
        )
    })?;
    let efi_df_dir = out_dir.join("esp/EFI/DINOFORGE");
    let kernel_sig = fs::read(efi_df_dir.join("KERNEL.SIG")).ok();
    let init_elf = fs::read(efi_df_dir.join("INIT.ELF")).ok();
    let sysconfig = fs::read(efi_df_dir.join("SYSCONFIG.BIN")).ok();
    let boot_policy = fs::read(efi_df_dir.join("BOOT.POLICY")).ok();

    let stage1_aarch64 = build_android_arm64_image_stub(
        &AndroidStubConfig::default(),
        &StubPayloadInputs {
            kernel_elf: &kernel_bytes,
            kernel_sig: kernel_sig.as_deref(),
            init_elf: init_elf.as_deref(),
            binfs_pack: (!binfs_pack.is_empty()).then_some(binfs_pack),
            sysconfig: sysconfig.as_deref(),
            boot_policy: boot_policy.as_deref(),
        },
    )
    .map_err(|e| anyhow::anyhow!("failed to build Switch 1 AArch64 stage1: {e:?}"))?;

    if stage1_aarch64.len() < 68
        || &stage1_aarch64[0..4] == b"\x7fELF"
        || &stage1_aarch64[64..68] == b"\x7fELF"
        || &stage1_aarch64[64..66] == b"MZ"
        || stage1_aarch64[64..68] == [0, 0, 0, 0]
    {
        bail!("Switch 1 embedded Stage-1 AArch64 binary failed executable entry validation");
    }
    parse_android_arm64_image_stub(&stage1_aarch64)
        .map_err(|e| anyhow::anyhow!("Switch 1 Stage-1 DFSTUB01 self-check failed: {e:?}"))?;

    let car_base = manifest.boot.car_base.unwrap_or(0x6000_6000) as u32;
    let pmc_base = manifest.boot.pmc_base.unwrap_or(0x7000_E400) as u32;
    let payload_bytes = build_switch1_payload(&Switch1PayloadConfig {
        iram_entry: SWITCH1_BPMP_IRAM_ENTRY,
        iram_stack_top: SWITCH1_BPMP_IRAM_STACK_TOP,
        ccplex_entry_phys: SWITCH1_CCPLEX_STAGE1_PHYS,
        sb_base: SWITCH1_SB_BASE,
        car_base,
        pmc_base,
        flow_base: SWITCH1_FLOW_BASE,
        stage1_aarch64: &stage1_aarch64,
        fdt_blob: None,
        flags: PAYLOAD_FLAG_STANDALONE_RCM | PAYLOAD_FLAG_HEKATE_COMPAT,
    })
    .map_err(|e| anyhow::anyhow!("failed to pack Tegra210 BPMP payload: {e}"))?;

    if payload_bytes.len() < 68
        || payload_bytes[0..4] != ARMV4T_BRANCH_OVER_HEADER.to_le_bytes()
        || payload_bytes[4..12] != SWITCH1_PAYLOAD_MAGIC
        || &payload_bytes[0..4] == b"\x7fELF"
        || &payload_bytes[0..2] == b"MZ"
    {
        bail!("Switch 1 BPMP payload failed 0x4001_0000 header invariant");
    }
    let (hdr, parsed_stage1, _) = parse_switch1_payload(&payload_bytes)
        .map_err(|e| anyhow::anyhow!("Switch 1 payload CRC/bounds verification failed: {e}"))?;
    if hdr.iram_entry != SWITCH1_BPMP_IRAM_ENTRY || parsed_stage1[0..4] == *b"\x7fELF" {
        bail!("Switch 1 parsed payload entry/stage1 verification failed");
    }

    fs::write(&payload_path, &payload_bytes)
        .with_context(|| format!("failed to write Switch 1 payload to {}", payload_path.display()))?;

    let sd_dir = out_dir.join("switch1-sdcard");
    if sd_dir.exists() {
        fs::remove_dir_all(&sd_dir)?;
    }
    fs::create_dir_all(&sd_dir)?;
    copy_dir_recursive(&out_dir.join("esp"), &sd_dir)?;
    fs::copy(&payload_path, sd_dir.join("payload.bin"))?;
    fs::write(
        sd_dir.join("README-SWITCH1.txt"),
        "\
DinoForgeOS - Nintendo Switch 1 (HAC-001 T210 / Mariko T210B01) Standalone Bundle
================================================================================
- Root `payload.bin`: ARMv4T/BPMP (0x4001_0000) DinoBoot payload for RCM (`fusee-launcher` / `tegrarcm`),
  modchip SD root boot, or Hekate Payloads chainloading -> AArch64 Stage-1 -> DinoBoot.
- `EFI/DINOFORGE/`: Specialized `KERNEL.ELF`, `KERNEL.SIG` (when CI-signed), `SYSCONFIG.BIN`,
  `BINFS.PACK`, and `MACHINE.TOML`, plus `EFI/BOOT/BOOTAA64.EFI` for U-Boot UEFI boot.
- Includes Tablet UI (`form_factor = \"tablet\"`) and Loom Maxwell sm_53 (`gm20b`) shaders.
",
    )?;

    println!(
        "[forge] Emitted Switch 1 BPMP payload ({} bytes, 0x{:08X} entry) and SD stage at {}",
        payload_bytes.len(),
        hdr.iram_entry,
        payload_path.display()
    );
    Ok(Some((payload_path, sd_dir)))
}
