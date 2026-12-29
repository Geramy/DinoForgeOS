# Supported Hardware Platforms

DinoForgeOS targets **2015+ 64-bit hardware** across `x86_64`, `aarch64`, and `riscv64` with **compile-at-install specialization** (`forge/probe` -> `forge/manifest` -> `forge/codegen` -> `forge/builder`) and a universal `#![no_std]` CRTP bootloader framework (**`DinoBoot`**, `dinoforge/boot/stage-core` + `dinoforge/boot/boards/*`).

Every profile lives in [`dinoforge/forge/profiles/`](../../dinoforge/forge/profiles/).

---

## Platform Matrix

| Platform Profile | Arch / CPU | GPU / NPU | Loom Target ISA | Form Factor | Boot Path | Verification Status | Guide |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`qemu-aarch64`** | `aarch64` (`cortex-a72`) | `rocjitsu-sim` + VirtIO-GPU | `gfx1151` | `desktop` | UEFI ESP (`BOOTAA64.EFI`) | Live QEMU (`-accel hvf`/`kvm`), PKI, Firefox, VS Code, benchmarks verified | [qemu.md](qemu.md) |
| **`qemu-x86_64`** | `x86_64` (`x86-64-v3`) | `rocjitsu-sim` + VirtIO-GPU | `gfx1151` | `desktop` | UEFI ESP (`BOOTX64.EFI`) | Cross-build, ELF/W^X, PKI, and CI QEMU/host checks verified | [qemu.md](qemu.md) |
| **`qemu-riscv64`** | `riscv64` (`generic-rv64`) | None (serial console) | `—` | `desktop` | OpenSBI / `Sv48` (`sbi_riscv64`) + `KERNEL.ELF` | Host `boot-board-sbi-riscv64` & `codegen` tests verified; live RV64 hardware untested | [qemu.md](qemu.md) |
| **`nintendo-switch-1`** | `aarch64` Tegra X1 `T210` / `T210B01` (`cortex-a57`) | NVIDIA GM20B Maxwell | `gm20b` (`sm_53`) | `tablet` | Standalone BPMP `payload.bin` (`0x4001_0000`, `tegra210_switch1`) + UEFI ESP (`BOOTAA64.EFI`) | Full `xtask build`, BPMP payload header/CRC checks & mock-MMIO tests verified; **real Switch hardware untested** | [nintendo-switch-1.md](nintendo-switch-1.md) |
| **`apple-m5-max`** | `aarch64` Apple M5 Max (`18` cores, `16 KiB` pages) | 40-core AGX + 16-core ANE | `apple-m5-max-gpu`, `apple-ane` | `desktop` | `apple_m1n1` (`DinoBoot` ADT) + UEFI ESP (`m1n1` + U-Boot) | Cross-build & `boot-board-apple-m1n1` ADT/board tests verified; **bare-metal M5 Max untested** | [apple-m5-max.md](apple-m5-max.md) |
| **`amd-strix-halo-395`** | `x86_64` Zen 5 (`znver5`, `32` threads, AVX-512) | Radeon 8060S (`gfx1151`), optional RDNA 4 (`gfx1201`), XDNA 2 NPU | `gfx1151`, `gfx1201`, `amd-xdna2` | `desktop` | UEFI ESP (`BOOTX64.EFI`) + Secure Boot | Cross-build & `codegen`/`loomc` tests verified; **bare-metal Strix Halo untested** | [amd-strix-halo-395.md](amd-strix-halo-395.md) |
| **`samsung-s25-ultra-sm-s938w`** | `aarch64` Snapdragon 8 Elite `SM8750-AC` (`cortex-a720` `-sve,-sve2`) | Adreno 830 + Hexagon v79 | `adreno_830`, `qcom-hexagon-v79` | `phone` | `android_abl_arm64` `ARMd` stub in `boot.img` v4 (`fastboot`) + UEFI ESP | Full `xtask build`, `boot.img` v4 `ARMd` + `DFSTUB01` checks & board tests verified; **physical device untested** (`SM-S938W` locked S-Boot, `SM-S938B` unlockable) | [samsung-s25-ultra.md](samsung-s25-ultra.md) |
| **`moto-edge70-fusion`** | `aarch64` Snapdragon 7s Gen 3 `SM7635` (`cortex-a720` `-sve,-sve2`) | Adreno 810 | `adreno_810` | `phone` | `android_abl_arm64` `ARMd` stub in `boot.img` v4 (`fastboot`) + UEFI ESP | Full `xtask build`, `boot.img` v4 `ARMd` + `DFSTUB01` checks & board tests verified; **physical device untested** | [moto-edge70-fusion.md](moto-edge70-fusion.md) |
| **`android-arm64-phone`** | `aarch64` generic (`cortex-a76`) | `rocjitsu-sim` | `—` | `desktop` (default) | UEFI ESP (`BOOTAA64.EFI`) | Reference DTB phone template (`manifest`/`codegen` tests verified) | [../NEW_PLATFORM.md](../NEW_PLATFORM.md) |

---

## Honest Verification Scope

- **Verified in automated CI & local QEMU:** Host unit/integration suites (`RUSTFLAGS="-D warnings"`), `forge/manifest` / `forge/codegen` / `forge/builder` artifact generation, `DinoBoot` `stage-core` & board crate mock-MMIO/FDT/ADT/FAT32 tests, Tier-0/1/2/3/4 5-tier ECDSA P-384 PKI verification, and live `qemu-aarch64` (`-accel hvf`) runs covering kernel, DinoFS v4, `loom-ui`, Firefox, and VS Code.
- **Not yet tested on physical bare metal:** Nintendo Switch 1, Apple M5 Max, AMD Ryzen AI Max+ PRO 395, Samsung Galaxy S25 Ultra (`SM-S938B`), and Motorola Edge 70 Fusion builds compile end-to-end and pass automated binary/header checks, but have **not** yet been flashed or booted on physical retail devices. Keep backups and test non-destructively (`fastboot boot`, RCM one-shot injection, USB live ESP) first.

See [**`docs/BUILDING_AND_DEPLOYING.md`**](../BUILDING_AND_DEPLOYING.md) for toolchain prerequisites, PKI signing, and release verification.
