# Nintendo Switch 1 (`nintendo-switch-1`)

Target profile for **Nintendo Switch 1** (`HAC-001` Erista `T210` & Mariko `T210B01` / `HAC-001(-01)` / OLED `HEG-001` / Lite `HDH-001`).

> **Verification status:** End-to-end `xtask build --profile nintendo-switch-1` compilation, BPMP `payload.bin` header/CRC32C verification, embedded executable Stage-1 `ARMd` stub checks, and `boot-board-tegra210-switch1` mock-MMIO/FAT32 pipeline tests pass in CI. **Physical Erista/Mariko silicon bringup has NOT yet been run on real Switch hardware.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml):

- **SoC / CPU:** NVIDIA Tegra X1 (`T210` 20 nm / `T210B01` 16 nm), 4x ARM Cortex-A57 (`aarch64`, GICv2, ARM Generic Timer, `4096 B` pages)
- **GPU:** NVIDIA GM20B Maxwell (`2` SMs, `256` CUDA cores, `0x5700_0000`) — Loom target **`gm20b`** (`sm_53`)
- **Display:** `1280x720` MIPI-DSI (`DC0` @ `0x5420_0000`, `DSI0` @ `0x5430_0000`, `32 bpp`) + docked HDMI (`DC1` `0x5424_0000`)
- **PMIC / Power:** Maxim `MAX77620` over `PWR_I2C` (`0x7000_D000`, 7-bit I2C addr `0x3C`) + `MAX17050` gauge + `BQ24193` charger + PWM fan
- **Storage:** Tegra210 `SDMMC1` microSDXC (`0x700B_0000`, 4-bit UHS-I, `50 MHz`)
- **Audio / Wireless / Input:** `AHUB`/`I2S1` + `ALC5639`, Broadcom `BCM4356` Wi-Fi 5 (`0x700B_0200`), I2C capacitive touch (`0x7000_C500`), Left/Right Joy-Con rail UARTs (`0x7000_6040`)
- **UI Form Factor:** `"tablet"` (compiled into `/config/devices.toml` -> adaptive full-bleed/split `loom-ui` tablet layout + OSK)

---

## Boot Architecture (`DinoBoot` — Zero Hekate/U-Boot Required)

[`dinoforge/boot/boards/tegra210_switch1`](../../dinoforge/boot/boards/tegra210_switch1) builds a standalone Tegra X1 **`payload.bin`** (`dinoforge-nintendo-switch-1-payload.bin`):

1. **BPMP Entry (`0x4001_0000`, `ARMv4T` / `ARM7TDMI`):**
   - Starts with `ARMV4T_BRANCH_OVER_HEADER` (`0xEA00_000E`, never `\x7fELF`) followed by the 60-byte `DFSW1PL\0` header (`CRC32C`, `iram_entry = 0x4001_0000`, `stage1_offset`, `ccplex_entry_phys = 0x8008_0000`).
   - Masks IRQ/FIQ, sets SVC stack (`0x4003_F000`), self-relocates to `0x4001_0000` if needed, copies the embedded AArch64 Stage-1 to `0x8008_0000`, programs `SB_AA64_RESET_LOW`, releases CCPLEX Core 0 via `CAR`, and halts the BPMP.
2. **AArch64 Stage-1 & `Tegra210Board` (`BootStageCore`):**
   - Brings up `CAR`/`PMC`, `MAX77620` PMIC rails (`0x3C`), `MC`/`EMC` LPDDR4/LPDDR4X timing training from the profile-generated `BOOT_CFG` + `RAM_PROFILES`, `SDMMC1` + `FAT32`, and `DC0` + `MIPI-DSI`.
   - Verifies `/EFI/DINOFORGE/KERNEL.ELF` + `KERNEL.SIG` (Tier-0 ECDSA P-384), loads `SYSCONFIG.BIN` (Tier-1 `DFSPKI1\0`), `INIT.ELF`, `BINFS.PACK`, and jumps into higher-half `kernel-core`.
3. **Optional Hekate / U-Boot Compatibility:**
   - **No Hekate or U-Boot is required** for RCM (`fusee-launcher` / `tegrarcm`) or modchip `payload.bin` at microSD root.
   - If you already run Hekate to dual-boot Horizon OS / emuMMC, place `payload.bin` in `/bootloader/payloads/dinoforge.bin` and launch it directly from Hekate's **Payloads** menu.
   - Note: `nintendo-switch-1.toml` keeps `[boot].protocol = "uefi"` for the UEFI development ESP (`EFI/BOOT/BOOTAA64.EFI`); native `hekate-l4t` `Image` + `bl31.bin`/`bl33.bin` packaging remains strictly gated in `forge/builder` and `.github/workflows/release.yml` on `protocol = "hekate-l4t"`.

### Manifest-Driven RAM Straps & Timings (`[[boot.ram_profiles]]`)

Rather than hardcoding Switch board tables inside bootloader code, [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml) declares `[boot.memory_training]`, controller bases (`car_base = 0x60006000`, `pmc_base = 0x7000E400`, `mc_base = 0x70019000`, `emc_base = 0x7001B000`, `dc_base = 0x54200000`, `dsi_base = 0x54300000`), and **6 `[[boot.ram_profiles]]` entries** (Erista `T210` `LPDDR4` straps `0, 1, 2` and Mariko `T210B01` `LPDDR4X` straps `4, 5, 6` across `Samsung`, `Hynix`, and `Micron`, `204000` -> `1600000` kHz, `4096 MiB`). `forge/codegen/src/emitters/boot.rs` compiles only these active tables into `BOOT_CFG` and `RAM_PROFILES`.

---

## Building, Verifying & Deploying to microSD

```bash
# 1. Build kernel, userspace, Loom Maxwell sm_53 shaders, ESP, payload.bin, and switch1-sdcard/
cargo run -p xtask -- build --profile nintendo-switch-1

# 2. Verify host & builder tests
RUSTFLAGS="-D warnings" cargo test -p forge-builder
RUSTFLAGS="-D warnings" cargo test --manifest-path dinoforge/boot/boards/tegra210_switch1/Cargo.toml
```

Build outputs under `target/forge/nintendo-switch-1/`:
- `dinoforge-nintendo-switch-1-payload.bin` — Standalone BPMP payload (`0x4001_0000`)
- `switch1-sdcard/` — Ready-to-copy FAT32 microSD tree containing:
  - `payload.bin` (at SD root, plus `payload.bin.sig` in CI releases)
  - `EFI/DINOFORGE/{KERNEL.ELF, INIT.ELF, SYSCONFIG.BIN, BINFS.PACK, MACHINE.TOML}` (plus `KERNEL.SIG` in CI releases)
  - `EFI/BOOT/BOOTAA64.EFI` & `EFI/REFORGE.EFI`
  - `README-SWITCH1.txt`

### Deploying

1. Format a microSD card as **FAT32** (do not overwrite existing Horizon/Hekate folders if dual-booting; back up `emuMMC` / `NAND` first).
2. Copy `switch1-sdcard/*` (or unpack `dinoforge-nintendo-switch-1-sdcard-<tag>.zip`) onto the microSD root.
3. Boot via:
   - **Standalone modchip (Picofly / Instinct / SX):** Power on with `payload.bin` at SD root.
   - **Unpatched Erista RCM:** Send `dinoforge-nintendo-switch-1-payload.bin` over USB-C (`tegrarcm` / `fusee-launcher`).
   - **Hekate dual-boot:** Copy `payload.bin` to `/bootloader/payloads/dinoforge.bin` and launch from **Payloads**.
4. **Real-hardware bringup caveat:** Switch 1 EMC/MC/DSI training registers in `nintendo-switch-1.toml` encode the profile-driven structural bringup table verified against mock MMIO in host tests; real panel/SDRAM timing calibration on physical Erista/Mariko consoles may require board-specific tuning and UART/framebuffer debugging on UART-A (`0x7000_6000`).
