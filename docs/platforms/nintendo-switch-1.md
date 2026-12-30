# Nintendo Switch 1 (`nintendo-switch-1`)

Target profile for **Nintendo Switch 1** (`HAC-001` Erista `T210` & Mariko `T210B01` / `HAC-001(-01)` / OLED `HEG-001` / Lite `HDH-001`).

> **Verification status:** End-to-end `xtask build --profile nintendo-switch-1` compilation, hard Tegra X1 IRAM-size (`<= 126 KiB`, strictly `< 196,608` B) BPMP `payload.bin` header/CRC32C + ARMv4T disassembly gates, compiled bare-metal AArch64 `STAGE1.BIN` (`msr vbar_el3` + MMU/handoff) non-stub gates, `boot-board-tegra210-switch1` mock-MMIO/FAT32 pipeline tests, and the full end-to-end **`yellows8/tegra_qemu` (`-machine tegrax1`) multi-block FAT32 (`-s 8`, `spc >= 8`) boot gate** (BPMP -> `STAGE1.BIN` -> higher-half `KERNEL.ELF` -> Tegra X1 GICv2 + live ARM Generic Timer IRQs -> live `TegraSdmmc1` DinoFS -> resident `VBAR_EL3` PSCI SMP -> Ring-3 `INIT.ELF`) run in CI. **Physical Erista/Mariko silicon bringup has NOT yet been run on real Switch hardware.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml):

- **SoC / CPU:** NVIDIA Tegra X1 (`T210` 20 nm / `T210B01` 16 nm), 4x ARM Cortex-A57 (`aarch64`, GICv2 `GICD` @ `0x5004_1000` / `GICC` @ `0x5004_2000`, ARM Generic Timer `CNTFRQ_EL0 = 19.2 MHz`, `4096 B` pages) + BPMP `ARM7TDMI` (`ARMv4T`) with `196,608`-byte usable IRAM (`0x4001_0000..0x4004_0000`)
- **Early / Kernel Console:** Tegra210 32-bit strided NS16550 UART-A (`0x7000_6000`, 4-byte register stride)
- **GPU:** NVIDIA GM20B Maxwell (`2` SMs, `256` CUDA cores, `0x5700_0000`) — Loom target **`gm20b`** (`sm_53`)
- **Display & Backlight:** `1280x720` MIPI-DSI (`DC0` @ `0x5420_0000`, `DSI0` @ `0x5430_0000`, `32 bpp`) with `TPS65132` dual LCD rail PMIC (`+/-5.4 V`), full MIPI-DSI DCS panel init sequence, and `LM36922` I2C / Tegra PWM backlight controller + docked HDMI (`DC1` `0x5424_0000`)
- **PMIC / Power:** Maxim `MAX77620` over `PWR_I2C` (`0x7000_D000`, 7-bit I2C addr `0x3C`) + `MAX17050` gauge + `BQ24193` charger + PWM fan
- **Storage:** Tegra210 `SDMMC1` microSDXC (`0x700B_0000`, pad pinmux + `GPIO_E4` SD power rail, 4-bit UHS-I, `50 MHz`, multi-block `CMD18` transfers)
- **Audio / Wireless / Input:** `AHUB`/`I2S1` + `ALC5639`, Broadcom `BCM4356` Wi-Fi 5 (`0x700B_0200`), I2C capacitive touch (`0x7000_C500`), Left/Right Joy-Con rail UARTs (`0x7000_6040`)
- **UI Form Factor:** `"tablet"` (compiled into `/config/devices.toml` -> adaptive full-bleed/split `loom-ui` tablet layout + OSK)

---

## Two-Stage Boot Architecture (`DinoBoot` — Zero Hekate/U-Boot Required)

[`dinoforge/boot/boards/tegra210_switch1`](../../dinoforge/boot/boards/tegra210_switch1) compiles **two real, decoupled bare-metal boot stages** (`bpmp-stage0` for `armv4t-none-eabi` and `stage1-aarch64` for `aarch64-unknown-none`) so `payload.bin` ALWAYS fits comfortably inside Tegra X1's `196,608`-byte IRAM (`0x4001_0000..0x4004_0000`) and NEVER embeds `KERNEL.ELF` or `BINFS.PACK`:

| Boot Stage / Artifact | microSD Path | Architecture / Load Addr | Size Gate & Role |
| :--- | :--- | :--- | :--- |
| **Stage-0 (BPMP)** | `/payload.bin` (also `dinoforge-nintendo-switch-1-payload.bin`) | `ARMv4T` (`ARM7TDMI`) @ `0x4001_0000` (IRAM) | **Hard gate: `<= 126 KiB` (`129,024` B), strictly `< 196,608` B IRAM.** Starts with `0xEA00_000E` (`b +0x40`) + 60-byte `DFSW1PL\0` CRC32C header. Brings up `CAR`/`PMC`, `MAX77620` PMIC rails, full cold-boot LPDDR4/LPDDR4X `MC`/`EMC` DRAM training (Erista `T210` & Mariko `T210B01` straps), `SDMMC1` pad pinmux + `GPIO_E4` SD rail power, and multi-block `CMD18` FAT32 reads; loads `/EFI/DINOFORGE/STAGE1.BIN` into DRAM at `0x8008_0000`, configures `SB_AA64_RESET_LOW`, releases CCPLEX Core 0, and halts the BPMP. |
| **Stage-1 (CCPLEX)** | `/EFI/DINOFORGE/STAGE1.BIN` (+ `STAGE1.BIN.sig` in CI releases) | Bare-metal `AArch64` (`ARM\x64` flat image) @ `0x8008_0000` (DRAM) | **Hard gate: `>= 4096` B, `0x1400_0010` + `ARM\x64` at `+0x38`, `msr vbar_el3` + MMU/handoff insns, non-stub (no `wfe` NOP sled).** Installs the **resident `VBAR_EL3` PSCI 1.0 SMC monitor at `0x8000_0000`** (zero external `bl31.bin` needed), configures GICv2 Group-1 NS interrupts, brings up `TPS65132` + `DC0`/`MIPI-DSI` DCS + `LM36922`/PWM backlight, verifies `/EFI/DINOFORGE/KERNEL.ELF` + `KERNEL.SIG` (Tier-0 ECDSA P-384) and `SYSCONFIG.BIN` (Tier-1 `DFSPKI1\0`), loads `INIT.ELF`, maps the higher-half direct map (HHDM) + kernel segments, drops EL3->EL1, and jumps to `kernel-core` with `BootInfo`. |
| **Kernel & Config** | `/EFI/DINOFORGE/KERNEL.ELF`, `KERNEL.SIG`, `SYSCONFIG.BIN`, `INIT.ELF`, `MACHINE.TOML` | `AArch64` higher-half ELF64 | Target-specialized Tegra X1 kernel: 32-bit strided NS16550 UART-A (`0x7000_6000`), real Tegra X1 **GICv2** (`GICD` `0x5004_1000` / `GICC` `0x5004_2000`) + ARM Generic Timer live IRQs, resident `VBAR_EL3` PSCI `smc #0` SMP bringup, live MMIO **`TegraSdmmc1`** (`0x700B_0000`) with FAT32-hosted `EFI/DINOFORGE/ROOTFS.IMG` extent mapping into DinoFS, Loom Maxwell `sm_53` (`gm20b`) shaders, and sealed `DinoSysConfig`. |
| **Full RootFS Image** | `/EFI/DINOFORGE/ROOTFS.IMG` | `1024 MiB` DinoFS v4 | Mounted directly from FAT32 via `TegraSdmmc1` extent mapping. Full prebuilt DinoForgeOS userspace and dev-ports suite: **Tablet UI**, **Firefox Nightly** (WebRender-on-Loom), **VS Code**, **Node.js**, **LLVM/Clang + LLD + Clangd**, **CMake**, **Ninja**, **Python 3.13**, **Git**, **GitHub CLI (`gh`)**, **OpenSSH** (`sshd` disabled by default), and **LoomC**. |

### Optional Hekate / U-Boot Compatibility

- **No Hekate or U-Boot is required** for RCM (`fusee-launcher` / `tegrarcm`) or modchip `payload.bin` at microSD root.
- If you already run Hekate to dual-boot Horizon OS / emuMMC, place `payload.bin` in `/bootloader/payloads/dinoforge.bin` and launch it directly from Hekate's **Payloads** menu.
- `nintendo-switch-1.toml` keeps `[boot].protocol = "uefi"` for the UEFI development ESP (`EFI/BOOT/BOOTAA64.EFI`); native `hekate-l4t` `Image` packaging remains gated in `forge/builder` and `.github/workflows/release.yml` on `protocol = "hekate-l4t"`.

### Manifest-Driven RAM Straps & Timings (`[[boot.ram_profiles]]`)

Rather than hardcoding Switch board tables inside bootloader code, [`dinoforge/forge/profiles/nintendo-switch-1.toml`](../../dinoforge/forge/profiles/nintendo-switch-1.toml) declares `[boot.memory_training]`, controller bases (`car_base = 0x60006000`, `pmc_base = 0x7000E400`, `mc_base = 0x70019000`, `emc_base = 0x7001B000`, `dc_base = 0x54200000`, `dsi_base = 0x54300000`), and **6 `[[boot.ram_profiles]]` entries** (Erista `T210` `LPDDR4` straps `0, 1, 2` and Mariko `T210B01` `LPDDR4X` straps `4, 5, 6` across `Samsung`, `Hynix`, and `Micron`, `204000` -> `1600000` kHz, `4096 MiB`). `forge/codegen/src/emitters/boot.rs` compiles only these active tables into `BOOT_CFG` and `RAM_PROFILES`.

---

## Full End-to-End `qemu-t210` Multi-Block FAT32 CI Boot Gate

Both [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (`switch1-tegra-qemu`) and [`.github/workflows/release.yml`](../../.github/workflows/release.yml) run [`scripts/verify-switch1-boot.py`](../../scripts/verify-switch1-boot.py) with `--require-tegra-kernel --timeout 90 --verbose` against `yellows8/tegra_qemu` (`-machine tegrax1`):

1. **Static Binary & Disassembly Gates:**
   - Stage-0 `payload.bin`: `<= 126 KiB` (`< 196,608` B IRAM), valid `DFSW1PL\0` header, zero embedded ELF binaries, ARMv4T disassembly with entry prologue + compiled subroutines + all 8 Tegra210 MMIO bases (`CAR`, `PMC`, `I2C5`, `EMC`, `MC`, `SDMMC1`, `SB`, `FLOW`).
   - Stage-1 `EFI/DINOFORGE/STAGE1.BIN`: `>= 4096` B, valid `ARMd` header, zero `wfe` NOP-sled stubs, AArch64 disassembly verifying `TTBR0_EL1`, `TTBR1_EL1`, `SCTLR_EL1`, `MAIR_EL1`, `TCR_EL1`, **`VBAR_EL3`** (resident EL3 PSCI monitor), `br xN`, and `eret`.
2. **Multi-Block FAT32 SD Image (`mkfs.vfat -F 32 -s 8`):**
   - Assembles a power-of-2 sparse MBR+FAT32 SD card image (`512 MiB` minimum, scaling up dynamically when a `1024 MiB` `ROOTFS.IMG` is present) formatted explicitly with `-s 8` (8 sectors / `4 KiB` per cluster) and verifies BPB offset `0x0D` (`sectors_per_cluster >= 8`) so every cluster read exercises multi-block SDMMC1 `CMD18`.
   - Supports both `--forge-dir` and `--sdcard-zip` (extracting all `EFI/DINOFORGE/*` release artifacts into the SD image).
3. **Full Event-Driven Live Tegra X1 UART-A Chain (Zero Early Exit, Zero Blind Sleeps):**
   - `tegra_iram_accepted`: `tegrax1` accepts `payload.bin` into IRAM.
   - `tegra_bpmp_uart_banner`: BPMP Stage-0 emits `[DINOBOOT-BPMP]` on UART-A.
   - `tegra_multiblock_fat32_stage1`: BPMP reads `STAGE1.BIN` via multi-block `CMD18` FAT32 (`spc >= 8`) and CCPLEX emits `[DINOBOOT-STAGE1]`.
   - `tegra_kernel_entry`: Higher-half `KERNEL.ELF` executes after HHDM MMU handoff and emits `DinoForgeOS v2.1` on 32-bit strided Tegra UART-A (`0x7000_6000`).
   - `tegra_kernel_gicv2`: Kernel initializes real Tegra X1 GICv2 (`[irq]` with `chip=gicv2`).
   - `tegra_kernel_timer_irqs`: Hard check parsing `[sched] ... timer_ticks=N hook_ticks=M` — **fails CI** unless `timer_ticks > 0` AND `hook_ticks > 0` (zero-IRQ / zero-tick boots never pass).
   - `tegra_kernel_dinofs`: Kernel mounts DinoFS via live MMIO `TegraSdmmc1` (`[dinofs]   OK`).
   - `tegra_kernel_psci_smp`: Resident `VBAR_EL3` PSCI `smc #0` monitor brings up secondary Cortex-A57 cores (`[smp]      cores_online=`) with zero EL3 crashes.
   - `tegra_kernel_init_user`: Kernel loads and enters Ring-3 `INIT.ELF` (`[user]     Loaded INIT.ELF`), then terminates `tegra_qemu` immediately with zero stray `qemu-system-*` processes.

---

## Building, Verifying & Deploying to microSD

```bash
# 1. Build kernel, userspace, Loom Maxwell sm_53 shaders, BPMP Stage-0 (<= 126 KiB),
#    AArch64 Stage-1 (STAGE1.BIN), ESP, payload.bin, and switch1-sdcard/
cargo run -p xtask -- build --profile nintendo-switch-1

# 2. Verify host & builder tests (including IRAM ceiling and non-stub Stage-1 gates)
RUSTFLAGS="-D warnings" cargo test -p forge-builder
RUSTFLAGS="-D warnings" cargo test --manifest-path dinoforge/boot/boards/tegra210_switch1/Cargo.toml

# 3. Run the full end-to-end Tegra X1 multi-block FAT32 boot gate (requires yellows8/tegra_qemu, dosfstools, mtools)
python3 scripts/verify-switch1-boot.py \
  --forge-dir target/forge/nintendo-switch-1 \
  --tegra-qemu "$HOME/.cache/tegra-qemu/qemu-system-aarch64" \
  --require-tegra-kernel \
  --timeout 90 \
  --verbose
```

Build outputs under `target/forge/nintendo-switch-1/`:
- `dinoforge-nintendo-switch-1-payload.bin` — Standalone compiled ARMv4T BPMP Stage-0 payload (`<= 126 KiB`, `0x4001_0000` IRAM entry)
- `esp/EFI/DINOFORGE/STAGE1.BIN` — Compiled bare-metal AArch64 Stage-1 (`ARM\x64`, `0x8008_0000` DRAM entry, resident `VBAR_EL3` PSCI monitor at `0x8000_0000`)
- `switch1-sdcard/` — Ready-to-copy FAT32 microSD tree containing:
  - `payload.bin` (at SD root, plus `payload.bin.sig` in CI releases)
  - `EFI/DINOFORGE/STAGE1.BIN` (plus `STAGE1.BIN.sig` in CI releases)
  - `EFI/DINOFORGE/{KERNEL.ELF, INIT.ELF, SYSCONFIG.BIN, BINFS.PACK, MACHINE.TOML}` (plus `KERNEL.SIG` in CI releases)
  - `EFI/DINOFORGE/ROOTFS.IMG` (packed in release `dinoforge-nintendo-switch-1-sdcard.zip`: full `1024 MiB` DinoFS mounted via `TegraSdmmc1` FAT32 extent mapping, containing Firefox, VS Code, Node, Clang/LLD/Clangd, CMake, Ninja, Python 3.13, Git, `gh`, OpenSSH, LoomC)
  - `EFI/BOOT/BOOTAA64.EFI` & `EFI/REFORGE.EFI`
  - `README-SWITCH1.txt`

### Deploying

1. Format a microSD card as **FAT32** (do not overwrite existing Horizon/Hekate folders if dual-booting; back up `emuMMC` / `NAND` first).
2. Copy `switch1-sdcard/*` (or unpack `dinoforge-nintendo-switch-1-sdcard.zip`) onto the microSD root.
3. Boot via:
   - **Standalone modchip (Picofly / Instinct / SX):** Power on with `payload.bin` at SD root.
   - **Unpatched Erista RCM:** Send `dinoforge-nintendo-switch-1-payload.bin` over USB-C (`tegrarcm` / `fusee-launcher`).
   - **Hekate dual-boot:** Copy `payload.bin` to `/bootloader/payloads/dinoforge.bin` and launch from **Payloads**.
4. **Real-hardware bringup caveat:** While the complete BPMP -> multi-block FAT32 -> Stage-1 (`VBAR_EL3` PSCI + GICv2 + DSI/backlight) -> higher-half kernel -> live GICv2 timer IRQs -> `TegraSdmmc1` DinoFS -> Ring-3 `INIT.ELF` chain is verified end-to-end in `yellows8/tegra_qemu` CI, physical Erista/Mariko silicon calibration (EMC/MC SDRAM training margins, DSI panel/backlight timing across LCD/OLED revisions) has not yet been tested on real console hardware and should be debugged with UART-A (`0x7000_6000`).
