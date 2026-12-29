# QEMU Reference Targets (`qemu-aarch64`, `qemu-x86_64`, `qemu-riscv64`)

DinoForgeOS provides three QEMU reference profiles for fast host-accelerated kernel, filesystem, PKI, UI, and ported-app verification:

- **`qemu-aarch64`** (`aarch64`, `cortex-a72`, 4 cores, 2 GiB RAM, `GICv3`, `PL011` UART, VirtIO-Blk, VirtIO-Net, NVMe, VirtIO-GPU + `rocjitsu-sim`, `desktop`)
- **`qemu-x86_64`** (`x86_64`, `x86-64-v3`, 4 cores, 2 GiB RAM, `x2APIC`, `NS16550` serial, VirtIO-Blk, VirtIO-Net, NVMe, `usb-xhci`, VirtIO-GPU + `rocjitsu-sim`, `desktop`)
- **`qemu-riscv64`** (`riscv64`, `generic-rv64`, 4 cores, `Sv48`, `PLIC`, `sbi-timer`, `NS16550` MMIO UART, VirtIO-Blk, VirtIO-Net, OpenSBI/`boot-board-sbi-riscv64` `SbiRiscv64Board`)

---

## Host-Native Acceleration Rule (`AGENTS.md` §10.6)

Always run **live QEMU loops on your host machine's native CPU architecture** (`uname -m`) with hardware acceleration, and verify the non-native architecture via cross-compilation + ELF/W^X audits + host unit tests:

- **Apple Silicon macOS (`arm64`):** Run live QEMU on **`qemu-aarch64`** (`-accel hvf`); verify `qemu-x86_64` via `cargo run -p xtask -- build --profile qemu-x86_64`.
- **`x86_64` Linux / CI:** Run live QEMU on **`qemu-x86_64`** (`-accel kvm`); verify `qemu-aarch64` via `cargo run -p xtask -- build --profile qemu-aarch64`.

---

## Quick Build & Boot

```bash
# Headless serial boot verification (always pass --timeout as a hung-VM watchdog)
cargo run -p xtask -- run --profile qemu-aarch64 --headless --timeout 20

# Graphical Liquid Glass UI boot (QEMU display window)
cargo run -p xtask -- run --profile qemu-aarch64

# Cross-compile check for non-host architectures
cargo run -p xtask -- build --profile qemu-x86_64
cargo run -p xtask -- build --profile qemu-riscv64
```

### Runtime Highlights Exercised on QEMU

- **Memory Reclamation (`DinoZRam` + Encrypted Swap):** 4 KiB SIMD LZ4 zRAM (`mm/zram.rs`) paired with ephemeral-key ChaCha20-Poly1305 AEAD 64 KiB batch-DMA swap onto QEMU NVMe (`nvme0`, `mm/swap_dma.rs`).
- **VirtIO-GPU + `rocjitsu-sim` + Loom:** Native compositor scanout plus Loom shader compilation (`gfx1151` target in QEMU profiles).
- **Opt-In `sshd` Remote Access:** Disabled by default at boot; opt in via the First-Boot OOBE Wizard, **Settings -> Security -> Remote Access**, or `dinoctl service sshd enable --mode keys_only --user admin --pubkey "<ssh-ed25519 ...>"`.

---

## Deterministic Event-Driven E2E Harnesses

All QEMU E2E harnesses react immediately to deterministic serial hooks or QMP events (zero blind `sleep()` timers) and isolate state outside `target/forge/`:

- **5-Tier PKI Verified Boot + Sandbox + UI E2E:**
  ```bash
  python3 scripts/jv4_e2e_qemu.py --arch aarch64 --timeout 90
  ```
- **Firefox + WebRender-on-Loom E2E:**
  ```bash
  python3 ports/firefox/scripts/run-qemu-firefox-e2e.py --arch aarch64 --timeout 120
  ```
- **VS Code 1.152.0 + `dinoforge-vscode-host` + CMake/Ninja/Clangd E2E:**
  ```bash
  python3 ports/vscode/scripts/run-qemu-ide-e2e.py --arch aarch64 --timeout 240
  ```
- **Zero-Copy DMA / Scheduler / Benchmarks:**
  ```bash
  python3 benchmarks/run_ae05_qemu.py --timeout 60
  python3 benchmarks/run_qemu_bench.py --timeout 60
  python3 benchmarks/run_36u6_qemu.py --timeout 60
  ```
