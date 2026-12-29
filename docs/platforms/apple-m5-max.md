# Apple MacBook Pro M5 Max (`apple-m5-max`)

Target profile for **Apple Silicon M5 Max** (`aarch64`, 16 KiB pages, Apple Interrupt Controller, Apple DART IOMMU).

> **Verification status:** Full `xtask build --profile apple-m5-max` cross-compilation, `loomc` AGX/ANE codegen smoke tests, and `boot-board-apple-m1n1` ADT/MMIO unit tests pass. **Bare-metal execution on physical M5 Max hardware has NOT yet been tested.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/apple-m5-max.toml`](../../dinoforge/forge/profiles/apple-m5-max.toml) (for a live Mac, prefer `xtask probe` to discover exact ADT/PCIe paths):

- **SoC / CPU:** Apple M5 Max (`aarch64`, `target_cpu = "apple-m4"`, `18` cores: `[0..=3]` kernel + `[4..=17]` user, `16384 B` pages, `128 B` cache lines, `32m` hugepages, `apple-aic`, `apple-dart`)
- **GPU & NPU:** 40-core Apple AGX GPU (`apple-m5-gpu`, Loom target `apple-m5-max-gpu`) + 16-core Apple Neural Engine (`apple-ane`, RTKit v12, Loom target `apple-ane`)
- **Platform Coprocessors (`drivers/sec/apple-sep`, `drivers/storage/nvme`, etc.):**
  - `apple-ans2`: Internal NVMe (RTKit v12 NVMMU)
  - `apple-dcp`: Liquid Retina XDR 120 Hz display coprocessor
  - `apple-mca`, `apple-smc`, `apple-spi-hid`, `apple-isp`, `apple-touch-id`, `apple-n1` (Wi-Fi 7), `usb4` (Thunderbolt 5 / USB4 v2)
- **UI Form Factor:** `"desktop"`

---

## Boot Architecture (`apple_m1n1` + `m1n1`/U-Boot UEFI ESP)

- **`dinoforge/boot/boards/apple_m1n1` (`AppleM1n1Board`):**
  - Parses Apple Device Tree (`ADT`, `adt_parse.rs`), `AppleBootArgs`, `AppleBootVideo` simple framebuffer, `AicEarlyController`, `DartEarlyController`, and `AppleS5lUart`.
  - Configures 16 KiB `TCR_EL1` (`apple_tcr_el1` / `APPLE_16K_PAGE_SIZE`) and hands `BootInfo` to `kernel-core` (`TargetArch = Aarch64Arch<16384>`).
- **UEFI ESP (`target/forge/apple-m5-max/esp/`):**
  - Standard deployment on Apple Silicon uses **Asahi `m1n1` + U-Boot UEFI** (or direct `m1n1` chainload), loading `EFI/BOOT/BOOTAA64.EFI` -> signed `EFI/DINOFORGE/KERNEL.ELF` + `KERNEL.SIG` + `BINFS.PACK` + `SYSCONFIG.BIN`.

---

## Building & Deploying

```bash
# Auto-probe local Apple Silicon ADT / PCIe topology on macOS:
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --print
cargo run -p xtask -- build --profile target/forge/host-machine.toml

# Or build the reference M5 Max profile directly:
cargo run -p xtask -- build --profile apple-m5-max

# Run Apple board-leaf unit tests:
RUSTFLAGS="-D warnings" cargo test --manifest-path dinoforge/boot/boards/apple_m1n1/Cargo.toml
```

### Deploying to an Apple Silicon Mac (Non-Destructive Partition Setup)

1. Use the Asahi installer / `diskutil` to create an auxiliary APFS stub container + FAT32 EFI System Partition without modifying your primary macOS volume.
2. Install `m1n1` + U-Boot into the stub partition via `kmutil` in macOS Recovery (`1TR` Permissive Security — never disable SIP globally without understanding the risks).
3. Copy `target/forge/apple-m5-max/esp/*` (or unpack `dinoforge-apple-m5-max-esp-<tag>.tar.gz`) onto the dedicated FAT32 ESP.
4. Select the DinoForgeOS boot volume from the macOS Startup Options picker (`hold Power button`).
