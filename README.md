# DinoForgeOS

**DinoForgeOS** is a `#![no_std]`, pure-Rust, modular-monolithic operating system that compiles itself specifically for your machine's exact hardware.

Traditional operating systems ship one giant generic kernel bundled with thousands of unused drivers, runtime device-probing loops, and indirect virtual-function tables (`dyn` traits or C function-pointer structs) on every hot path. DinoForgeOS flips that model around: during installation (or cross-build), its **Forge** toolchain probes your exact CPU, bus topology, PCIe/ACPI/ADT or DeviceTree devices, caches a deterministic machine manifest, and generates a specialized kernel containing **only the drivers and instructions your silicon actually has**—linked together with static CRTP dispatch, fat LTO, and full `-C target-cpu` SIMD codegen.

Out of the box, DinoForgeOS brings together:
- **Zero runtime bloat & zero `dyn` driver hot paths** — shared driver engines live once as zero-cost generic CRTP cores in `kernel/driver-kit`, monomorphized over thin, real-silicon device leaves.
- **Native Loom GPU & NPU compute/graphics compilation** — ahead-of-time shader and compute kernels compiled directly for AMD RDNA 3.5 / RDNA 4 (`amdgcn-hsaco`), Apple AGX, Qualcomm Adreno 810/830, NVIDIA Tegra Maxwell (`sm_53` GM20B), and NPUs (AMD XDNA 2, Apple ANE, Qualcomm Hexagon).
- **Hardware-offloaded networking with VPP fallback** — NIC hardware offloads (RSS, TSO/GSO/GRO, inline TLS/IPsec, flow tables) paired with a SIMD-tuned Vector Packet Processing (VPP) graph and native Protocol Studio L7 inspection.
- **4-Class File-Based Encryption (FBE) & strict sandboxing** — hardware-rooted encryption classes (`Class D` Device-Protected, `Class S` Per-Service, `Class C` After-First-Unlock, `Class A` Complete Protection Vault zeroized on lock) backed by `DinoFS` and non-auto-approving user consent queues.
- **One unified adaptive Liquid Glass UI (`loom-ui`)** — a single `#![no_std]` compositor and UI shell that adapts cleanly to **Desktop**, **Laptop**, **Tablet / Switch 1**, and **Phone** form factors directly from the compiled hardware profile.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Stage1["1. Hardware Discovery & Manifest"]
        HW["Target Hardware (PCIe / ACPI / Apple ADT / DTB)"]
        PROBE["forge/probe (Auto-Detect BAR0, IRQ, BDF, IDs)"]
        MANIFEST["forge/manifest (Cached machine.toml / forge/profiles/*.toml)"]
        HW --> PROBE --> MANIFEST
    end

    subgraph Stage2["2. Compile-at-Install Toolchain"]
        CODEGEN["forge/codegen (CRTP emitters/ -> machine_cfg)"]
        BUILDER["forge/builder (Kernel + Userspace + Loom GPU/NPU Compiler)"]
        MANIFEST --> CODEGEN
        MANIFEST --> BUILDER
        CODEGEN --> BUILDER
    end

    subgraph Stage3["3. Specialized no_std Kernel (Ring 0 / EL1)"]
        CORE["kernel/core (Scheduler, MM, Capabilities, Sandbox, DinoFS, VPP Net)"]
        DKIT["kernel/driver-kit (CRTP Base Cores: *_crtp.rs)"]
        DEVS["drivers/*/src/devices/*.rs (Thin Real-Silicon Leaves)"]
        BUILDER --> CORE
        CORE <--> DKIT
        DKIT <--> DEVS
    end

    subgraph Stage4["4. Ring-3 Userspace & Unified Adaptive UI"]
        INIT["user/init + sessiond + /bin/* + Firefox Port"]
        UI["runtime/loom-ui (Adaptive Liquid Glass: Desktop / Tablet / Phone)"]
        CORE <--> INIT
        CORE <--> UI
        INIT <--> UI
    end
```

---

## How It Works

### 1. Hardware Probing & Caching (`forge/probe` → `forge/manifest`)
On PCs, laptops, and Apple Silicon Macs, `xtask probe` walks PCIe ECAM/sysfs, ACPI, and Apple Device Tree (ADT) metadata to extract exact BAR0 physical addresses, IRQ lines, BDF coordinates, CPU topology, and vendor/device IDs. The result is cached to `target/forge/host-machine.toml` (with a BLAKE3 hardware fingerprint) so subsequent builds skip redundant probes. For fixed-SoC phones and handhelds whose firmware exposes a DeviceTree Blob (DTB), a board profile under `forge/profiles/<board>.toml` captures the probed SoC layout.

### 2. CRTP Base Cores + Real-Silicon `devices/` Leaves
Instead of copying ring-buffer, DMA, power-state, or RTKit mailbox logic across dozens of vendor drivers, DinoForgeOS implements every shared driver engine once inside [`kernel/driver-kit/src/`](kernel/driver-kit/src/) (such as `accel_crtp.rs`, `audio_crtp.rs`, `block_crtp.rs`, `camera_crtp.rs`, `display_crtp.rs`, `eth_ring_crtp.rs`, `hid_crtp.rs`, `power_crtp.rs`, `rtkit_crtp.rs`, and `sec_crtp.rs`).

Each concrete chip lives in a small, self-contained leaf under `drivers/<domain>/.../src/devices/<chip>.rs` that provides **only** that silicon's real register offsets, bringup sequence, and wire protocol. `forge/codegen/src/emitters/` wires only the devices present in your manifest directly into `MachineDevices`—leaving zero unused drivers and zero vtable indirection in the final kernel.

### 3. Loom Shader & Compute Pipeline (`forge/builder` + `runtime/loom-gfx`)
DinoForgeOS uses **Loom** (`forge/builder/src/loom_pipeline.rs` and `maxwell_sm53.rs`) for **both compute kernels and graphics/compositor shaders**, compiling native GPU/NPU binaries tailored to your target profile at build time:
- **AMD RDNA 3.5 / RDNA 4** (`gfx1151`, `gfx1201`) → native `amdgcn-hsaco` code objects + XDNA 2 AIE2P NPU graphs
- **Apple Silicon** (M5 Max) → Apple AGX CDM compute/render command streams + Apple Neural Engine (ANE) over RTKit v12
- **Qualcomm Adreno** (810 / 830) → PM4 command packets + SMMU mappings + Hexagon NPU FastRPC/NSP
- **NVIDIA Tegra X1** (GM20B Maxwell) → native `sm_53` SASS compute/graphics shaders

> **Extending Loom for new GPUs:** New GPU *vendor families* (e.g., AMD RDNA, Apple AGX, Qualcomm Adreno, NVIDIA Maxwell, Intel Xe) add a vendor ISA backend branch to Loom, while newer generations *within an existing family* (e.g., Adreno 810 → 830 → 850, RDNA 3 → 3.5 → 4, M4 → M5 AGX) extend the existing backend and driver in place with incremental deltas—never duplicate forks or crates.

### 4. Unified Adaptive UI (`runtime/loom-ui`)
One `#![no_std]` compositor and Liquid Glass shell drives every screen size without runtime bloat or top-bar mode toggles. The active form factor (`desktop`, `tablet`, or `phone`) is resolved at boot from the compiled hardware profile (`config/devices.toml`):
- **Desktop / Laptop:** Floating translucent Liquid Glass windows, menu bar, dock, hardware cursor, multi-window shortcuts, and full keyboard/trackpad ergonomics.
- **Tablet / Handheld (e.g., Nintendo Switch 1):** Full-bleed adaptive split/docked layout, touch gestures, Joy-Con rail input, and automatic physical-keyboard OSK suppression.
- **Phone:** Edge-to-edge mobile shell, gesture navigation, lock screen, first-boot OOBE wizard, iOS/Android-style keyboard avoidance, and a dedicated on-screen keyboard `Hide` button.

---

## Supported Languages & Compilers

| Language | Compiler / Toolchain | Role in DinoForgeOS |
| :--- | :--- | :--- |
| **Rust** (`nightly`, `#![no_std]`) | `rustc` / `cargo` (`-Z build-std=core,alloc`) | Kernel, CRTP drivers, `loom-ui` / `syslib` runtime, and static ELF64 userspace binaries & services |
| **C / C++20 / C++23** | **Clang / LLVM** (`clang` / `clang++` + `ld.lld` via [`tools/dinoforge-c++`](tools/dinoforge-c++)) | Freestanding native apps against `runtime/sdk/libdino` + generated `<dinoforge/devices.hpp>` — powers `/bin/hello-cpp` and `ports/firefox` (Mozilla Gecko) |
| **Loom** | **`loomc`** ([`forge/builder/src/bin/loomc.rs`](forge/builder/src/bin/loomc.rs)) + vendor ISA backends | Unified **GPU compute + graphics/compositor shader language** targeting AMD RDNA/CDNA (`amdgcn-hsaco`), Apple AGX CDM/USC, Qualcomm Adreno 810/830, NVIDIA Maxwell `sm_53` GM20B SASS, AMD XDNA 2, Apple ANE, and Qualcomm Hexagon |
| **Protocol Studio** | `dinoforge/kernel/net` (`protocol_studio.rs` + `offload_compiler.rs`) | Declarative networking & L7 routing rules compiled directly to NIC hardware offloads with automatic kernel VPP fallback |

```bash
# Loom GPU/NPU compiler (`loomc`)
cargo run --bin loomc -- --list-targets
cargo run --bin loomc -- --target gm20b --input runtime/sdk/loom/dinoforge.loom --out ./loom-out --inspect

# Clang C++23 freestanding app compiler (`dinoforge-c++`)
./tools/dinoforge-c++ --arch aarch64 --profile qemu-aarch64 user/cpp/hello_cpp.cpp -o hello-cpp.elf

# Full OS + Rust #![no_std] kernel, userspace, Loom shaders & /sdk/ bundle
cargo run -p xtask -- build --profile nintendo-switch-1
```

See [**`docs/APPS_AND_SERVICES.md`**](docs/APPS_AND_SERVICES.md) for full compiler flags, release SDK usage, and complete Rust / C++23 / UI / Service examples.

---

## Supported Target Platforms

| Platform | SoC / CPU | GPU / NPU | Form Factor | Boot Output | Profile |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Apple MacBook Pro (M5 Max)** | 18-core Apple M5 Max (`aarch64`, 16 KiB pages, AIC, DART) | 40-core Apple AGX + 16-core ANE | `desktop` | `apple_m1n1` / UEFI ESP (`m1n1` + U-Boot) | [`apple-m5-max.toml`](dinoforge/forge/profiles/apple-m5-max.toml) |
| **AMD Ryzen AI Max+ PRO 395** | 16C/32T Zen 5 Strix Halo (`x86_64`, AVX-512, x2APIC, AMD-Vi) | Radeon 8060S (`gfx1151`) / RDNA 4 (`gfx1201`) + XDNA 2 NPU | `desktop` | UEFI ESP (`BOOTX64.EFI`) + Secure Boot | [`amd-strix-halo-395.toml`](dinoforge/forge/profiles/amd-strix-halo-395.toml) |
| **Nintendo Switch 1** | 4x Cortex-A57 Tegra X1 (`T210` / `T210B01`, `aarch64`, GICv2) | NVIDIA GM20B Maxwell (`sm_53`, 256 CUDA cores) | `tablet` | Standalone `DinoBoot` BPMP `payload.bin` + UEFI ESP | [`nintendo-switch-1.toml`](dinoforge/forge/profiles/nintendo-switch-1.toml) |
| **Samsung Galaxy S25 Ultra** (`SM-S938W` / `SM-S938B`) | 8-core Snapdragon 8 Elite (`SM8750-AC` Oryon, `aarch64`, GICv3) | Qualcomm Adreno 830 + Hexagon v79 NPU | `phone` | `android_abl_arm64` `boot.img` v4 + UEFI ESP | [`samsung-s25-ultra-sm-s938w.toml`](dinoforge/forge/profiles/samsung-s25-ultra-sm-s938w.toml) |
| **Motorola Edge 70 Fusion** | 8-core Snapdragon 7s Gen 3 (`SM7635`, `aarch64`, GICv3) | Qualcomm Adreno 810 | `phone` | `android_abl_arm64` `boot.img` v4 + UEFI ESP | [`moto-edge70-fusion.toml`](dinoforge/forge/profiles/moto-edge70-fusion.toml) |
| **QEMU ARM64 / x86_64 / RISC-V64** | Virtual `cortex-a72` / `x86-64-v3` / `rv64gc` | VirtIO-GPU + `rocjitsu-sim` | `desktop` | UEFI ESP (EDK2 / AAVMF) & OpenSBI/`Sv48` | [`qemu-aarch64.toml`](dinoforge/forge/profiles/qemu-aarch64.toml), [`qemu-x86_64.toml`](dinoforge/forge/profiles/qemu-x86_64.toml), [`qemu-riscv64.toml`](dinoforge/forge/profiles/qemu-riscv64.toml) |

> **Note on Samsung Galaxy S25 Ultra:** North American `SM-S938W` units ship with a locked S-Boot bootloader; the international `SM-S938B` shares identical `SM8750-AC` silicon and boots the generated AOSP `boot.img` v4 image when unlocked.

---

## Quick Start

### Prerequisites & Repository Layout
DinoForgeOS is split cleanly into two repositories:
- [**`Geramy/DinoForge`**](https://github.com/Geramy/DinoForge) (Git submodule at [`dinoforge/`](dinoforge/)) — Standalone `#![no_std]` kernel, CRTP driver-kit, real-silicon `drivers/`, `boot/`, shared `runtime/{abi,loom-gfx}`, and `forge/{manifest,probe,codegen,profiles}`.
- [**`Geramy/DinoForgeOS`**](https://github.com/Geramy/DinoForgeOS) (this repo) — Unified Adaptive Liquid Glass UI (`runtime/loom-ui`), userspace runtime & SDK (`runtime/{syslib,loom-rt,sdk}`), Ring-3 apps & services (`user/`), Firefox port (`ports/firefox`), Loom/OS builder (`forge/builder`), and `xtask`.

```bash
git clone --recurse-submodules https://github.com/Geramy/DinoForgeOS.git
cd DinoForgeOS
```

- Rust nightly toolchain (automatically selected via [`rust-toolchain.toml`](rust-toolchain.toml)) with `rust-src` and `llvm-tools`
- QEMU + EDK2/OVMF/AAVMF firmware (optional, for local VM testing)

### 1. Auto-Probe Your Host Hardware (and Cache the Manifest)
```bash
# Probe local PCIe / ACPI / Apple ADT hardware and cache to target/forge/host-machine.toml
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --print

# Force a fresh hardware rescan later
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --refresh
```

### 2. Build a Hardware-Specialized OS Image
```bash
# Build for your cached host manifest
cargo run -p xtask -- build --profile target/forge/host-machine.toml

# Or build any bundled platform profile
cargo run -p xtask -- build --profile qemu-x86_64
cargo run -p xtask -- build --profile qemu-aarch64
cargo run -p xtask -- build --profile amd-strix-halo-395
cargo run -p xtask -- build --profile apple-m5-max
cargo run -p xtask -- build --profile nintendo-switch-1
cargo run -p xtask -- build --profile samsung-s25-ultra-sm-s938w
cargo run -p xtask -- build --profile moto-edge70-fusion
```

### 3. Boot in QEMU (with Automatic Timeout)
```bash
# Headless serial boot verification
cargo run -p xtask -- run --profile qemu-x86_64 --headless --timeout 15

# Graphical Liquid Glass UI boot
cargo run -p xtask -- run --profile qemu-aarch64
```

### 4. Run the Full Workspace Test Suite (Warnings Denied)
```bash
RUSTFLAGS="-D warnings" cargo test
```

---

## Documentation

- [**`AGENTS.md`**](AGENTS.md) — Authoritative engineering constitution, architectural invariants, UI rules, and PR checklist for AI agents and human contributors.
- [**`CLAUDE.md`**](CLAUDE.md) — Quick-start entry point for agent sessions pointing to `AGENTS.md` and driver guides.
- [**`docs/BUILDING_AND_DEPLOYING.md`**](docs/BUILDING_AND_DEPLOYING.md) — Complete guide to prerequisites, probing, building, `DinoBoot`, native ports, `DinoSysConfig`, 5-Tier ECDSA P-384 PKI, `DinoPkg`, and verifying `v0.2.0` release assets.
- [**`docs/platforms/README.md`**](docs/platforms/README.md) — Platform matrix and per-device deployment guides ([Switch 1](docs/platforms/nintendo-switch-1.md), [Apple M5 Max](docs/platforms/apple-m5-max.md), [AMD Strix Halo](docs/platforms/amd-strix-halo-395.md), [Samsung S25 Ultra](docs/platforms/samsung-s25-ultra.md), [Moto Edge 70 Fusion](docs/platforms/moto-edge70-fusion.md), [QEMU](docs/platforms/qemu.md)).
- [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) — Deep dive into the Forge pipeline, Kernel & HAL, CRTP Driver-Kit, Loom GPU/NPU compiler, VPP networking, 4-class FBE, DinoFS, and Adaptive Loom-UI.
- [**`docs/APPS_AND_SERVICES.md`**](docs/APPS_AND_SERVICES.md) — DinoForgeOS OS API reference (`runtime/syslib`, `runtime/abi`, `runtime/sdk/libdino`), supported languages/compilers, and complete examples for Rust CLI apps, Liquid Glass UI apps, `/services/*` IPC daemons, and C++23 binaries.
- [**`docs/DRIVERS.md`**](docs/DRIVERS.md) — Step-by-step guide to writing a new real-silicon CRTP device driver, auto-probe rule, emitter arm, and mock-MMIO test suite.
- [**`docs/NEW_PLATFORM.md`**](docs/NEW_PLATFORM.md) — Porting DinoForgeOS to a new PC, laptop, handheld, or smartphone (probing, profile authoring, form factor selection, and boot image packaging).
