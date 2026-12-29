# Building, Signing & Deploying DinoForgeOS

This guide covers building DinoForgeOS from source, probing host hardware, configuring `DinoBoot` and `DinoSysConfig`, using native ports, publishing `DinoPkg` packages, and verifying release signatures.

---

## 1. Prerequisites

- **Rust `nightly` toolchain** (auto-selected by [`rust-toolchain.toml`](../rust-toolchain.toml)) with:
  - Components: `rust-src`, `llvm-tools-preview`
  - Targets: `x86_64-unknown-uefi`, `x86_64-unknown-none`, `aarch64-unknown-uefi`, `aarch64-unknown-none` (plus `riscv64gc-unknown-none-elf` for RISC-V builds)
- **Host compiler & system libraries:**
  - Ubuntu / Debian: `sudo apt-get install -y clang lld zip libssl-dev libsqlite3-dev libzstd-dev pkg-config`
  - macOS (Apple Silicon): Xcode Command Line Tools + Homebrew (`brew install llvm lld openssl@3 zstd sqlite pkg-config qemu`)
- **QEMU + EDK2/OVMF/AAVMF firmware** (optional, for local VM E2E runs)

Clone with submodules initialized:
```bash
git clone --recurse-submodules https://github.com/Geramy/DinoForgeOS.git
cd DinoForgeOS
```

---

## 2. Probing & Building Images (`xtask` + `forge`)

### Auto-Probe & Cache Non-Phone Hardware
Desktops, laptops, servers, and Apple Silicon Macs discover PCIe BAR0 bases, IRQs, BDFs, ACPI tables, and Apple Device Tree (`ADT`) blocks automatically:
```bash
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --print
cargo run -p xtask -- build --profile target/forge/host-machine.toml
```

### Build Any Reference Profile
```bash
cargo run -p xtask -- build --profile qemu-aarch64
cargo run -p xtask -- build --profile qemu-x86_64
cargo run -p xtask -- build --profile qemu-riscv64
cargo run -p xtask -- build --profile nintendo-switch-1
cargo run -p xtask -- build --profile apple-m5-max
cargo run -p xtask -- build --profile amd-strix-halo-395
cargo run -p xtask -- build --profile samsung-s25-ultra-sm-s938w
cargo run -p xtask -- build --profile moto-edge70-fusion
```

Every build stages:
- `target/forge/<profile>/esp/` — UEFI ESP (`BOOT*.EFI`, `REFORGE.EFI`, `KERNEL.ELF`, `INIT.ELF`, `BINFS.PACK`, `SYSCONFIG.BIN`, `MACHINE.TOML`)
- `target/forge/<profile>/boot_cfg/` — Profile-specialized `BOOT_CFG` + `RAM_PROFILES` (`DinoBoot`)
- `target/forge/<profile>/machine_cfg/` — Zero-`dyn` `MachineDevices` + probed constants
- Board-specific deployable outputs:
  - `dinoforge-nintendo-switch-1-payload.bin` + `switch1-sdcard/` (Nintendo Switch 1)
  - `dinoforge-<phone>-boot.img` (AOSP `boot.img` v4 for unlocked Snapdragon phones)

See [**`docs/platforms/README.md`**](platforms/README.md) for per-device deployment steps.

---

## 3. `DinoBoot` Manifest-Driven Boot Architecture

Bootloader stages (`dinoforge/boot/stage-core/` and `dinoforge/boot/boards/{tegra210_switch1,android_abl_arm64,apple_m1n1,sbi_riscv64}/`) share one `#![no_std]` CRTP `PlatformBootBoard` core (`BootStageCore`) and consume **compile-time constants emitted strictly for the active target profile**:

- **Manifest Schema (`dinoforge/forge/manifest/src/boot.rs`):** Declares optional `#[serde(default)]` `[boot.memory_training]`, `[[boot.ram_profiles]]` (strap ID, `soc_rev`, vendor, `dram_type`, `init_khz`/`target_khz`, `size_mib`, `emc_timings`, `mc_timings`), `[boot.display]`, `[boot.pmic]`, `[boot.storage]`, and SoC controller bases (`car_base`, `pmc_base`, `mc_base`, `emc_base`, `dc_base`, `dsi_base`, etc.).
- **Zero Dead Board Tables (`dinoforge/forge/codegen/src/emitters/boot.rs`):** Generates `pub const BOOT_CFG: BootStageConfig` and `pub const RAM_PROFILES: &[RamProfile]` exclusively for the built profile (`RAM_PROFILES = &[]` on UEFI/desktop/phone machines; full Erista/Mariko LPDDR4/4X tables only on `nintendo-switch-1`).

---

## 4. Native Developer Ports (`ports/*`)

DinoForgeOS ships adapted upstream toolchains and flagship apps linked against `ports/musl` (`ld-dino` demand-paged ELF64 loader + zero-copy `sendfile`/`mmap`):

| Component | Path | Notes |
| :--- | :--- | :--- |
| **Mozilla Firefox + WebRender-on-Loom** | [`ports/firefox/`](../ports/firefox/README.md) | Gecko widget, `cubeb_dinoforge`, `webrender-loom` multi-ISA shaders, per-page SpiderMonkey W^X |
| **VS Code `1.152.0` + `dinoforge-vscode-host`** | [`ports/vscode/`](../ports/vscode/README.md) | Upstream workbench over Gecko/WebRender-on-Loom + `node-pty`/DinoFS watcher bridges + `.loom`/`clangd`/`svctl` extension |
| **LLVM / Clang / LLD / Clangd** | `ports/llvm-clang/` | Native C/C++23 toolchain + `--dinoforge-sched-hints` safe-point pass |
| **CMake & Ninja** | `ports/cmake/`, `ports/ninja/` | `libuv` (`df_epoll`/`df_eventfd`/`posix_spawn`) + `DinoForgePackage.cmake` |
| **Git, OpenSSH, Go, GitHub CLI (`gh`), Python, Node** | `ports/{git,openssh,go,gh,python,node}/` | Zero-fork `posix_spawn`, opt-in `sshd`, `dinoforge-loom-py` FFI |

---

## 5. `DinoSysConfig` Runtime Configuration (`dinocfgc` & `dinoctl`)

Resource ceilings (`MAX_SOCKETS`, RX/TX rings, IPC/FD caps, zRAM/swap thresholds) are **never** hardcoded compile-time kernel array caps:

1. `forge/codegen` generates baseline `/etc/dinoforge/sysconfig.toml` scaled to platform RAM (`2 GiB` QEMU -> `64 GiB` workstations).
2. Edit `/etc/dinoforge/sysconfig.toml` (or `/etc/dinoforge/sysconfig.d/*.conf`) and compile with **`dinocfgc`** / **`dinoctl tune`**:
   - Validates types, bounds, RAM budget, and non-downgradeable security invariants (`mmap_min_addr`, `fbe_required`, etc.).
   - Signs and compiles to `sysconfig.bin` (`DFSPKI1\0` Tier-1 P-384 container) and read-only `libsysconfig.so`.
   - Swaps the hardware read-only (`R--`) kernel page atomically via RCU, preserving A/B `sysconfig.lkg` fallback (`BOOT_MAX_DIRTY_BOOTS = 2`).
3. Manage opt-in services cleanly via `dinoctl service sshd enable|disable|status`.

---

## 6. 5-Tier ECDSA P-384 PKI, SSH Signing Oracle & Secure Boot

All trust anchors chain to offline **`DinoForgeOS Root CA`** (`secp384r1` / SHA-384) across 5 strict policy-isolated tiers:

| Tier | Policy OID | Role | Key Location |
| :---: | :--- | :--- | :--- |
| **Tier 0** | `1.3.6.1.4.1.61337.1.0` | Bootloader, Kernel (`KERNEL.ELF` + `KERNEL.SIG`), `payload.bin`, OS base images | CI SSH Oracle (`dinoci`) |
| **Tier 1** | `1.3.6.1.4.1.61337.1.1` | Drivers, Firmware manifests, `DinoSysConfig` (`DFSPKI1\0`) | CI SSH Oracle (`dinoci`) |
| **Tier 2** | `1.3.6.1.4.1.61337.1.2` | Core OS Daemons (`userd`, `sessiond`, `serviced`, `sshd`, `dinopkg`), SDK/Source tarballs | CI SSH Oracle (`dinoci`) |
| **Tier 3** | `1.3.6.1.4.1.61337.1.3` | Third-party `.dpk` Publisher & App Certs | `dinopkg-hub` (CRL-checked) |
| **Tier 4** | `1.3.6.1.4.1.61337.1.4` | Network & Service TLS (`serverAuth`/`clientAuth` **only** — zero `codeSigning`) | Strictly offline CA |

Public `.crt` certificates live in [`config/certs/`](../config/certs/). Tagged releases (`v*`) are **fail-closed**: GitHub Actions invokes `dinoci@${DINOFORGE_SIGNER_HOST}` with pinned `known_hosts` via `scripts/ci-sign-esp.py` (in-ESP signing prior to archiving) and `publish-release` (all release tarballs, `.img`, `.zip`, `SHA256SUMS.txt`, and `dinoforge-secureboot-<tag>.tar.gz`). **Zero private keys are ever committed or shipped in OS images or release tarballs.**

---

## 7. `DinoPkg` Package Workflow (`dinopkg` & `DinoForgePackage.cmake`)

Create, verify, pack, and submit `.dpk` packages (`Package.toml` + `zstd` + BLAKE3 + dual Ed25519/X.509 signatures + Merkle transparency proof):

```bash
# Scaffold & keygen
cargo run --manifest-path services/dinopkg/cli/Cargo.toml -- init my-app --template rust
cargo run --manifest-path services/dinopkg/cli/Cargo.toml -- keygen --out ./keys

# Pre-flight SAST, elf_audit W^X, multi-ISA loomc & capability check
dinopkg check ./my-app
dinopkg pack ./my-app --key ./keys/publisher.key --cert ./keys/publisher.crt --out ./my-app.dpk
dinopkg submit ./my-app.dpk --hub https://<hub-host> --watch
```

For CMake apps, include [`ports/cmake/Modules/DinoForgePackage.cmake`](../ports/cmake/Modules/DinoForgePackage.cmake) and call `dinoforge_package(...)` to generate `dpk-check`, `dpk`, and `dpk-submit` targets. See [`services/dinopkg/deploy/README.md`](../services/dinopkg/deploy/README.md) for registry deployment details.

---

## 8. Verifying Downloaded Release Assets (`v0.2.0+`)

Every GitHub release includes public `.crt` certificates, `SHA256SUMS.txt`, and ECDSA P-384 / SHA-384 `.sig` signatures for **every downloadable archive**:

```bash
# 1. Verify the 5-tier CA certificates chain to DinoForgeOS Root CA
openssl verify -CAfile dinoforge-root-ca.crt \
  dinoforge-tier0-kernel-ca.crt \
  dinoforge-tier1-driver-ca.crt \
  dinoforge-tier2-system-ca.crt

# 2. Verify SHA256SUMS.txt and individual release archives against their matching Tier public key
openssl x509 -in dinoforge-tier0-kernel-ca.crt -pubkey -noout > tier0.pub
openssl x509 -in dinoforge-tier1-driver-ca.crt -pubkey -noout > tier1.pub
openssl x509 -in dinoforge-tier2-system-ca.crt -pubkey -noout > tier2.pub

openssl dgst -sha384 -verify tier0.pub -signature SHA256SUMS.txt.sig SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing

# Example archive checks:
openssl dgst -sha384 -verify tier0.pub -signature dinoforge-nintendo-switch-1-payload.bin.sig dinoforge-nintendo-switch-1-payload.bin
openssl dgst -sha384 -verify tier0.pub -signature dinoforge-nintendo-switch-1-sdcard.zip.sig dinoforge-nintendo-switch-1-sdcard.zip
openssl dgst -sha384 -verify tier2.pub -signature dinoforge-sdk-linux-x86_64-v0.2.0.tar.gz.sig dinoforge-sdk-linux-x86_64-v0.2.0.tar.gz

# 3. Verify embedded DFSIG01\0 Tier-0 signature inside KERNEL.ELF (from repo/SDK):
xtask sign-kernel --input KERNEL.ELF --root-ca dinoforge-root-ca.crt --verify-only
```
