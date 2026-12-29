# Nintendo Switch 1 (`nintendo-switch-1`)

Target profile for **Nintendo Switch 1** (`HAC-001` Erista `T210` & Mariko `T210B01` / `HAC-001(-01)` / OLED `HEG-001` / Lite `HDH-001`).

> **Verification status:** End-to-end `xtask build --profile nintendo-switch-1` compilation, hard Tegra X1 IRAM-size (`<= 126 KiB`, strictly `< 196,608` B) BPMP `payload.bin` header/CRC32C gates, compiled bare-metal AArch64 `STAGE1.BIN` non-stub gates, and `boot-board-tegra210-switch1` mock-MMIO/FAT32 pipeline tests pass in CI. **Physical Erista/Mariko silicon bringup has NOT yet been run on real Switch hardware.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml):

- **SoC / CPU:** NVIDIA Tegra X1 (`T210` 20 nm / `T210B01` 16 nm), 4x ARM Cortex-A57 (`aarch64`, GICv2, ARM Generic Timer, `4096 B` pages) + BPMP `ARM7TDMI` (`ARMv4T`) with `196,608`-byte usable IRAM (`0x4001_0000..0x4004_0000`)
- **GPU:** NVIDIA GM20B Maxwell (`2` SMs, `256` CUDA cores, `0x5700_0000`) — Loom target **`gm20b`** (`sm_53`)
- **Display:** `1280x720` MIPI-DSI (`DC0` @ `0x5420_0000`, `DSI0` @ `0x5430_0000`, `32 bpp`) + docked HDMI (`DC1` `0x5424_0000`)
- **PMIC / Power:** Maxim `MAX77620` over `PWR_I2C` (`0x7000_D000`, 7-bit I2C addr `0x3C`) + `MAX17050` gauge + `BQ24193` charger + PWM fan
- **Storage:** Tegra210 `SDMMC1` microSDXC (`0x700B_0000`, 4-bit UHS-I, `50 MHz`)
- **Audio / Wireless / Input:** `AHUB`/`I2S1` + `ALC5639`, Broadcom `BCM4356` Wi-Fi 5 (`0x700B_0200`), I2C capacitive touch (`0x7000_C500`), Left/Right Joy-Con rail UARTs (`0x7000_6040`)
- **UI Form Factor:** `"tablet"` (compiled into `/config/devices.toml` -> adaptive full-bleed/split `loom-ui` tablet layout + OSK)

---

## Two-Stage Boot Architecture (`DinoBoot` — Zero Hekate/U-Boot Required)

[`dinoforge/boot/boards/tegra210_switch1`](../../dinoforge/boot/boards/tegra210_switch1) compiles **two real, decoupled bare-metal boot stages** (`bpmp-stage0` for `armv4t-none-eabi` and `stage1-aarch64` for `aarch64-unknown-none`) so `payload.bin` ALWAYS fits comfortably inside Tegra X1's `196,608`-byte IRAM (`0x4001_0000..0x4004_0000`) and NEVER embeds `KERNEL.ELF` or `BINFS.PACK`:

| Boot Stage / Artifact | microSD Path | Architecture / Load Addr | Size Gate & Role |
| :--- | :--- | :--- | :--- |
| **Stage-0 (BPMP)** | `/payload.bin` (also `dinoforge-nintendo-switch-1-payload.bin`) | `ARMv4T` (`ARM7TDMI`) @ `0x4001_0000` (IRAM) | **Hard gate: `<= 126 KiB` (`129,024` B), strictly `< 196,608` B IRAM.** Starts with `0xEA00_000E` (`b +0x40`) + 60-byte `DFSW1PL\0` CRC32C header. Brings up `CAR`/`PMC`, `MAX77620` PMIC rails, LPDDR4/LPDDR4X `MC`/`EMC` DRAM, and `SDMMC1` FAT32; loads `/EFI/DINOFORGE/STAGE1.BIN` into DRAM at `0x8008_0000`, configures `SB_AA64_RESET_LOW`, releases CCPLEX Core 0, and halts the BPMP. |
| **Stage-1 (CCPLEX)** | `/EFI/DINOFORGE/STAGE1.BIN` (+ `STAGE1.BIN.sig` in CI releases) | Bare-metal `AArch64` (`ARM\x64` flat image) @ `0x8008_0000` (DRAM) | **Hard gate: `>= 4096` B, `0x1400_0010` + `ARM\x64` at `+0x38`, non-stub (no `wfe` NOP sled).** Initializes EL3->EL1, PSCI, GICv2, `DC0` + `MIPI-DSI`, verifies `/EFI/DINOFORGE/KERNEL.ELF` + `KERNEL.SIG` (Tier-0 ECDSA P-384) and `SYSCONFIG.BIN` (Tier-1 `DFSPKI1\0`), maps the higher-half direct map (HHDM) + kernel segments, and jumps to `kernel-core` with `BootInfo`. |
| **Kernel & Config** | `/EFI/DINOFORGE/KERNEL.ELF`, `KERNEL.SIG`, `SYSCONFIG.BIN`, `INIT.ELF`, `MACHINE.TOML` | `AArch64` higher-half ELF64 | Target-specialized Tegra X1 kernel with Loom Maxwell `sm_53` (`gm20b`) shaders and sealed `DinoSysConfig`. |
| **Full RootFS Image** | `/EFI/DINOFORGE/ROOTFS.IMG` | `1024 MiB` DinoFS v4 | Full prebuilt DinoForgeOS userspace and dev-ports suite: **Tablet UI**, **Firefox Nightly** (WebRender-on-Loom), **VS Code**, **Node.js**, **LLVM/Clang + LLD + Clangd**, **CMake**, **Ninja**, **Python 3.13**, **Git**, **GitHub CLI (`gh`)**, **OpenSSH** (`sshd` disabled by default), and **LoomC**. |

### Optional Hekate / U-Boot Compatibility

- **No Hekate or U-Boot is required** for RCM (`fusee-launcher` / `tegrarcm`) or modchip `payload.bin` at microSD root.
- If you already run Hekate to dual-boot Horizon OS / emuMMC, place `payload.bin` in `/bootloader/payloads/dinoforge.bin` and launch it directly from Hekate's **Payloads** menu.
- `nintendo-switch-1.toml` keeps `[boot].protocol = "uefi"` for the UEFI development ESP (`EFI/BOOT/BOOTAA64.EFI`); native `hekate-l4t` `Image` packaging remains gated in `forge/builder` and `.github/workflows/release.yml` on `protocol = "hekate-l4t"`.

### Manifest-Driven RAM Straps & Timings (`[[boot.ram_profiles]]`)

Rather than hardcoding Switch board tables inside bootloader code, [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml) declares `[boot.memory_training]`, controller bases (`car_base = 0x60006000`, `pmc_base = 0x7000E400`, `mc_base = 0x70019000`, `emc_base = 0x7001B000`, `dc_base = 0x54200000`, `dsi_base = 0x54300000`), and **6 `[[boot.ram_profiles]]` entries** (Erista `T210` `LPDDR4` straps `0, 1, 2` and Mariko `T210B01` `LPDDR4X` straps `4, 5, 6` across `Samsung`, `Hynix`, and `Micron`, `204000` -> `1600000` kHz, `4096 MiB`). `forge/codegen/src/emitters/boot.rs` compiles only these active tables into `BOOT_CFG` and `RAM_PROFILES`.

---

## Building, Verifying & Deploying to microSD

```bash
# 1. Build kernel, userspace, Loom Maxwell sm_53 shaders, BPMP Stage-0 (<= 126 KiB),
#    AArch64 Stage-1 (STAGE1.BIN), ESP, payload.bin, and switch1-sdcard/
cargo run -p xtask -- build --profile nintendo-switch-1

# 2. Verify host & builder tests (including IRAM ceiling and non-stub Stage-1 gates)
RUSTFLAGS="-D warnings" cargo test -p forge-builder
RUSTFLAGS="-D warnings" cargo test --manifest-path dinoforge/boot/boards/tegra210_switch1/Cargo.toml
```

Build outputs under `target/forge/nintendo-switch-1/`:
- `dinoforge-nintendo-switch-1-payload.bin` — Standalone compiled ARMv4T BPMP Stage-0 payload (`<= 126 KiB`, `0x4001_0000` IRAM entry)
- `esp/EFI/DINOFORGE/STAGE1.BIN` — Compiled bare-metal AArch64 Stage-1 (`ARM\x64`, `0x8008_0000` DRAM entry)
- `switch1-sdcard/` — Ready-to-copy FAT32 microSD tree containing:
  - `payload.bin` (at SD root, plus `payload.bin.sig` in CI releases)
  - `EFI/DINOFORGE/STAGE1.BIN` (plus `STAGE1.BIN.sig` in CI releases)
  - `EFI/DINOFORGE/{KERNEL.ELF, INIT.ELF, SYSCONFIG.BIN, BINFS.PACK, MACHINE.TOML}` (plus `KERNEL.SIG` in CI releases)
  - `EFI/DINOFORGE/ROOTFS.IMG` (packed in release `dinoforge-nintendo-switch-1-sdcard.zip`: full `1024 MiB` DinoFS with Firefox, VS Code, Node, Clang/LLD/Clangd, CMake, Ninja, Python 3.13, Git, `gh`, OpenSSH, LoomC)
  - `EFI/BOOT/BOOTAA64.EFI` & `EFI/REFORGE.EFI`
  - `README-SWITCH1.txt`

### Deploying

1. Format a microSD card as **FAT32** (do not overwrite existing Horizon/Hekate folders if dual-booting; back up `emuMMC` / `NAND` first).
2. Copy `switch1-sdcard/*` (or unpack `dinoforge-nintendo-switch-1-sdcard.zip`) onto the microSD root.
3. Boot via:
   - **Standalone modchip (Picofly / Instinct / SX):** Power on with `payload.bin` at SD root.
   - **Unpatched Erista RCM:** Send `dinoforge-nintendo-switch-1-payload.bin` over USB-C (`tegrarcm` / `fusee-launcher`).
   - **Hekate dual-boot:** Copy `payload.bin` to `/bootloader/payloads/dinoforge.bin` and launch from **Payloads**.
4. **Real-hardware bringup caveat:** Switch 1 EMC/MC/DSI training registers in `nintendo-switch-1.toml` encode the profile-driven structural bringup table verified against mock MMIO in host tests; real panel/SDRAM timing calibration on physical Erista/Mariko consoles may require board-specific tuning and UART/framebuffer debugging on UART-A (`0x7000_6000`).
