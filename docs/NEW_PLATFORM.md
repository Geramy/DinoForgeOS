# Porting DinoForgeOS to a New Platform

DinoForgeOS can target any 64-bit `x86_64`, `aarch64`, or `riscv64` PC, laptop, handheld, or smartphone. How you generate your initial machine manifest depends on whether your device enumerates hardware dynamically (PC / Mac) or relies on a fixed SoC DeviceTree (phone / handheld).

---

## Path A: PCs, Laptops, Servers & Apple Silicon Macs (Auto-Probe & Cache)

On non-phone machines with PCIe/ACPI or Apple Device Tree (ADT), **do not hand-write BAR addresses or IRQs**. Let `forge/probe` inspect the live hardware and cache a deterministic manifest:

```bash
# 1. Auto-probe PCIe/ACPI/ADT and cache the descriptor
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --print

# 2. Build a hardware-specialized image straight from the cached manifest
cargo run -p xtask -- build --profile target/forge/host-machine.toml
```

### What `xtask probe` Captures Automatically
- Target ISA (`x86_64` / `aarch64`), `-C target-cpu`, core count, page size (`4096` vs `16384` on Apple Silicon), IRQ controller (`x2apic`, `gicv3`, `apple-aic`), and IOMMU (`intel-vtd`, `amd-vi`, `smmuv3`, `apple-dart`).
- Every matched PCIe/ACPI/ADT device's `driver`, `bus`, `base` (BAR0), `irq`, `bdf`, and `max_rebar_mib`.
- A BLAKE3 hardware fingerprint (`machine.fingerprint_blake3`) used by the UEFI bootloader to detect hardware swaps and trigger `/efi/reforge.efi`.

If you later add a new GPU, NIC, or NVMe drive—or want to promote your probed machine into a reusable reference profile under `forge/profiles/<board>.toml`—re-run with `--refresh`:
```bash
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --refresh
```

---

## Path B: Phones & Handhelds (DeviceTree / DTB Probing)

Mobile SoCs (Qualcomm Snapdragon, NVIDIA Tegra, MediaTek, Exynos) wire integrated peripherals to fixed physical MMIO addresses described in a firmware **DeviceTree Blob (DTB)** rather than PCIe ECAM.

### 1. Extract the Device's DTB / Hardware Inventory
- **Android phones (unlocked bootloader / ADB):** Extract `/sys/firmware/fdt` (or unpack the stock `boot.img` / `dtbo.img`) and decompile it with `dtc -I dtb -O dts` to read exact `reg` physical bases, `interrupts`, `compatible` strings, and memory sizes.
- **Nintendo Switch / Tegra handhelds:** Extract the Hekate/L4T DTB (`tegra210-icosa.dtb` / `tegra210b01-mariko.dtb`) for GPU (`0x5700_0000`), display (`0x5420_0000`), SDMMC (`0x700B_0000`), AHUB/I2S, I2C PMIC/touch, and Joy-Con UART rails.
- Check CPU MIDR/features (`cat /proc/cpuinfo`) to choose the right `target_cpu` and `extra_target_features` (for example, disabling `-sve,-sve2` on ARMv9.2 cores that omit SVE).

### 2. Author `forge/profiles/<board>.toml`
Create a new schema v1 manifest modeled after an existing board profile (such as [`samsung-s25-ultra-sm-s938w.toml`](../forge/profiles/samsung-s25-ultra-sm-s938w.toml), [`moto-edge70-fusion.toml`](../forge/profiles/moto-edge70-fusion.toml), or [`nintendo-switch-1.toml`](../forge/profiles/nintendo-switch-1.toml)):

```toml
schema_version = 1

[machine]
id = "my-new-board"
arch = "aarch64"              # "x86_64" | "aarch64" | "riscv64"
target_cpu = "cortex-a720"    # Passed directly to rustc -C target-cpu=...
form_factor = "phone"         # "desktop" | "tablet" | "phone"
extra_target_features = "-sve,-sve2"
fingerprint_mode = "relaxed"  # "relaxed" on bare metal, "off" on QEMU
fingerprint_blake3 = ""

[cpu]
cores = 8
cache_line_bytes = 64
page_size = 4096              # 16384 on Apple Silicon
paging_levels = 4
hugepages = ["2m"]
timer = "arm-generic"         # "tsc-deadline" | "arm-generic" | "sbi"
irq_chip = "gicv3"            # "x2apic" | "gicv2" | "gicv3" | "apple-aic" | "plic"
iommu = "smmuv3"              # "intel-vtd" | "amd-vi" | "smmuv3" | "apple-dart" | "none"

[cpu.topology]
kernel_cores = [0]
user_cores = [1, 2, 3, 4, 5, 6, 7]
allow_exclusive_pinning = true

[memory]
numa_nodes = 1
dma_coherent = true

[boot]
protocol = "uefi"
firmware_table = "devicetree" # "acpi" | "devicetree"
console = ["serial", "gop"]

[pcie]
rebar_sparse_aperture = false
virtual_mmio_bridge = true

[[drivers.fixed]]
name = "serial0"
driver = "pl011-uart"
bus = "mmio"
base = 0x00A84000

[[drivers.fixed]]
name = "gop0"
driver = "uefi-gop"
bus = "firmware"
```

Add `[[drivers.fixed]]` entries for each present silicon block (GPU, NPU, display, storage, Wi-Fi/modem, audio, camera, power/PMIC, touch/HID, security/biometrics). If a chip is not yet supported, follow [`docs/DRIVERS.md`](DRIVERS.md) to add a real-silicon leaf under `drivers/<domain>/.../src/devices/` and wire its emitter in `forge/codegen/src/emitters/`.

---

## Choosing `form_factor`

Set `[machine].form_factor` accurately—it is compiled into `/config/devices.toml` and determines the adaptive `loom-ui` shell layout at boot (with zero runtime mode-switch buttons):

| `form_factor` | Target Devices | UI Shell Experience |
| :--- | :--- | :--- |
| `"desktop"` | Desktops, workstations, laptops (e.g., Apple M5 Max, AMD Strix Halo, QEMU) | Floating Liquid Glass windows, top menu bar, dock, cursor, full keyboard/trackpad shortcuts |
| `"tablet"` | Tablets & handheld gaming consoles (e.g., Nintendo Switch 1) | Adaptive full-bleed / split tablet layout, touch + controller navigation, auto-suppressed OSK when docked with a keyboard |
| `"phone"` | Smartphones (e.g., Galaxy S25 Ultra, Moto Edge 70 Fusion) | Mobile portrait shell, gesture bar, lock screen, OOBE wizard, keyboard avoidance, dedicated OSK `Hide` key |

---

## Boot Output Formats (`forge/builder`)

Running `cargo run -p xtask -- build --profile <board>` automatically stages the right bootable artifacts under `target/forge/<id>/`:

### 1. UEFI EFI System Partition (ESP) — All Platforms
- **Location:** `target/forge/<id>/esp/`
  - `\EFI\BOOT\BOOTX64.EFI` (x86_64) or `\EFI\BOOT\BOOTAA64.EFI` (aarch64)
  - `\EFI\DINOFORGE\KERNEL.ELF` (specialized `#![no_std]` kernel)
  - `\EFI\DINOFORGE\INIT.ELF` & BinFS root payload
- **Usage:** Copy the `esp/` tree onto a FAT32 EFI System Partition on PCs/laptops, Apple Silicon (`m1n1` + U-Boot UEFI), Switch U-Boot, or boot directly via QEMU (`xtask run --profile <board>`).

### 2. Android `boot.img` v4 — Smartphones (`form_factor = "phone"`)
- **Generated by:** `forge/builder/src/android_bootimg.rs` (`should_pack_android_boot_img`)
- **Output:** `target/forge/<id>/dinoforge-<id>-boot.img` (AOSP Boot Image Header v4 packaging the ARM64 kernel + BinFS ramdisk)
- **Usage (unlocked bootloaders):**
  ```bash
  # Test-boot without flashing permanently first
  fastboot boot target/forge/<id>/dinoforge-<id>-boot.img

  # Or flash to the active slot once verified
  fastboot flash boot target/forge/<id>/dinoforge-<id>-boot.img
  ```

### 3. Native Hekate / L4T boot — Nintendo Switch 1 (in progress)
Hekate loads `bl31.bin` and `bl33.bin`; it does not load DinoForge's kernel ELF or construct `BootInfo`. The current Switch 1 profile uses UEFI, so the builder emits a development ESP but withholds the native `Image` and Hekate SD bundle. A native BL33 loader must load the kernel, establish its memory map and page tables, and pass a valid `BootInfo` to `_start`. The release pipeline requires the boot stages and rejects an `Image` whose entry branches into ELF data before it packages a native SD bundle.

---

## Verification Checklist for New Ports

1. **Build cleanly with zero warnings:**
   ```bash
   RUSTFLAGS="-D warnings" cargo test
   cargo run -p xtask -- build --profile <my-new-board>
   ```
2. **Inspect generated `machine_cfg`:** Check `target/forge/<my-new-board>/machine_cfg/src/lib.rs` to verify every expected driver, BAR base, IRQ, page size, and `form_factor` was emitted with zero unused crates.
3. **Validate in QEMU first (if applicable):** Use `cargo run -p xtask -- run --profile qemu-aarch64 --headless --timeout 15` (or `qemu-x86_64`) to verify kernel/userspace/UI changes before flashing hardware. Always ensure no QEMU processes remain running afterward.
