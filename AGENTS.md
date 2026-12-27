# DinoForgeOS Engineering Constitution (`AGENTS.md`)

This document is the authoritative engineering standard for **all AI agents and human PR contributors** working on DinoForgeOS. Every commit and pull request must satisfy these rules before merge.

---

## 1. File Organization & Zero Monolithic Files

- **`lib.rs` is strictly a thin facade/index (~20–80 lines):** Like a clean `main.cpp` or module registry, `lib.rs` declares `pub mod ...;` and re-exports the crate's public surface. Never dump implementation logic, register tables, or test suites into `lib.rs`.
- **Decompose by domain into focused files:**
  - Hardware device implementations belong in `drivers/<domain>/<crate>/src/devices/<chip>.rs`.
  - Codegen emitters belong in `forge/codegen/src/emitters/<domain>.rs`.
  - Reusable UI primitives and components belong in `runtime/loom-ui/src/elements/<component>.rs`.
  - Shell apps and views belong in `runtime/loom-ui/src/shell/apps/<app>.rs` and `runtime/loom-ui/src/shell/<view>.rs`.
- **All tests live in `tests/`:** Keep unit and integration tests in each crate's `tests/` directory (`tests/<feature>_tests.rs`), not bloated inline `#[cfg(test)] mod tests { ... }` blocks inside `src/`.

---

## 2. CRTP Base Cores + Thin Real-Silicon `devices/` Leaves

- **Shared driver engines live once in `kernel/driver-kit/src/*_crtp.rs`:** Ring buffers, DMA descriptor queues, RTKit mailboxes, HID event rings, audio PCM streams, power state machines, camera ISP pipelines, display scanout loops, and security engines belong in `kernel/driver-kit`. Never duplicate an engine inside a vendor driver crate.
- **Per-chip leaves live in `drivers/<domain>/.../src/devices/<chip>.rs`:** Each device file implements **only** the real hardware register map, bringup/reset sequence, doorbell/interrupt ack, and wire protocol for that exact chip.
- **Never fake uniform register layouts:** If two chips have different BAR layouts, CSR offsets, or handshake sequences, give each chip its own real `devices/<chip>.rs` module implementing the shared CRTP trait. Never paper over hardware differences with invented generic offsets.
- **Live MMIO + Detached `None` Test Mode:** Every silicon leaf should support binding to a live `MmioRegion` (or bus transport) on real hardware **and** a detached/mock-MMIO mode (`Option<MmioRegion>` / mock backing buffer) so its real register writes and state transitions are verified deterministically in host `cargo test`.

---

## 3. Auto-Detect & Cache Non-Phone Hardware

- **Never hardcode PCIe/ACPI/ADT addresses for non-phone machines:** Desktops, laptops, servers, and Apple Silicon Macs must auto-probe BAR0 base addresses, IRQ lines, BDF coordinates, and PCI vendor/device IDs during install via `forge/probe` and cache the resulting manifest (`cargo run -p xtask -- probe --cache target/forge/host-machine.toml`).
- **Compile only detected hardware:** `forge/codegen` must emit only the drivers matched in the active machine manifest so unused silicon code is completely absent from the built kernel.
- **Minimal static metadata:** Static tables in drivers or `forge/probe` may only hold facts that silicon cannot self-report (for example: firmware blob filenames, hardware errata/quirk flags, or DTB-only board wiring on phones/handhelds).

---

## 4. Strict `#![no_std]`, Zero `dyn`, Zero `#[cfg(target_arch)]` Leaks

- **Strict `#![no_std]` in kernel, drivers, and runtime:** `kernel/*`, `drivers/*`, `runtime/abi`, `runtime/loom-gfx`, `runtime/loom-rt`, and `runtime/loom-ui` must compile cleanly as `#![no_std]` without pulling in `std`.
- **Zero `dyn` dispatch on hot paths:** Never introduce `dyn Trait` vtables on driver, interrupt, DMA, networking, filesystem, or compositor hot paths. Use static generics (CRTP traits, `EmitterChain`, `MachineDevices`) so LLVM monomorphizes and inlines across the boundary.
- **Zero `#[cfg(target_arch)]` leaks in arch-neutral crates:** `kernel/core`, `kernel/driver-kit`, `drivers/*`, and `runtime/loom-ui` must stay 100% ISA-agnostic. All architecture-specific assembly, paging, CSRs, SIMD intrinsics, and interrupt controllers belong strictly inside `kernel/arch/<isa>` and are exposed via `kernel/hal` traits.

---

## 5. Full Implementations Only (Zero Half-Assed Stubs)

- **Real registers and real wire headers:** Every driver and protocol parser must use actual hardware register definitions, real IEEE/PCI/USB4/NCI/PM4/AQL/RTKit packet formats, and real state machines—no placeholder `Ok(())` no-ops pretending to drive hardware.
- **Real, honest cryptography & attestation:**
  - Passwords and secrets use proper salted cryptographic hashes (e.g., salted SHA-256 / HKDF) and authenticated encryption (ChaCha20-Poly1305 AEAD + 4-class FBE).
  - Hardware attestation must be **honest**: if a platform lacks a hardware root of trust or is running in a mock/VM environment, report that truthfully (`Unattested` / `Software`)—**never** forge signatures, fake hardware keys, or hardcode passing attestation checks.
  - Permission prompts (`PendingConsentQueue`) must **never** silently auto-approve.
- **Zero warnings policy:** Every crate must build and pass tests cleanly under `RUSTFLAGS="-D warnings"`. Do not silence real bugs with broad `#[allow(...)]` attributes.

---

## 6. Memory & Performance Standards

- **Widen aligned DMA & SIMD transfers without wasting RAM:** Default to the largest naturally aligned copy/move widths available on the target ISA (e.g., AVX-512 / AVX2 on x86_64, 128-bit NEON on aarch64, wide burst DMA descriptors) when buffers are aligned—while keeping small structs tightly packed so we never waste memory on metadata or per-object arrays.
- **Interrupt-driven wakeups, not busy-spin loops:** Hardware interrupts (`MSI-X`, `GIC`, `Apple AIC`) must wake waiting tasks in the scheduler rather than burning CPU cycles polling in hot loops.
- **Compositor fast-paths:** `kernel/core/src/compositor.rs`, `runtime/loom-gfx`, and `runtime/loom-ui` must maintain dirty-rect tracking, translate-only / blit-skip fast paths for moving windows, and zero-allocation frame rendering.

---

## 7. Loom Graphics & GPU Architecture Extension Rule

- **One unified compiler for compute and graphics:** DinoForgeOS uses **Loom** (`forge/builder/src/loom_pipeline.rs` + ISA backends) for **both** GPU compute kernels **and** graphics/compositor shaders. Never introduce a separate ad-hoc shader compiler or opaque vendor binary blob when targeting Loom.
- **New GPU vendor family = new Loom ISA backend branch:** Contributors bringing up a brand-new GPU vendor architecture family (e.g., NVIDIA Maxwell, Qualcomm Adreno, Apple AGX, AMD RDNA/CDNA, Intel Xe) fork/branch the Loom compiler toolchain (or request a vendor architecture branch) to implement that family's ISA backend and corresponding kernel driver crate under `drivers/accel/`.
- **Same GPU family generation = extend in place, NEVER fork or duplicate:** When adding a newer generation or SKU within an **existing** GPU family (e.g., Qualcomm Adreno 810 → 830 → 850, AMD RDNA 3 → 3.5 → 4, Apple M4 → M5 AGX), **do NOT create a separate compiler fork or duplicate driver crate**. Instead, extend the existing family backend and driver crate in place with only the incremental deltas:
  - New architecture descriptors / PCI or SoC revision IDs
  - Any missing base types or register definitions
  - New ALU / instruction encodings
  - New command-stream packets (PM4 / CDM / QMD / AQL commands)

---

## 8. Unified Adaptive UI Standards (`runtime/loom-ui`)

- **Form factor is resolved strictly from hardware profile at boot:** The shell mode (`desktop`, `tablet`, or `phone`) comes exclusively from the compiled profile (`[machine].form_factor` → `/config/devices.toml`). **NEVER** add top-bar or debug mode-switcher buttons to flip between Desktop/Tablet/Phone modes at runtime.
- **Component architecture:** Reusable visual widgets and chrome live in `runtime/loom-ui/src/elements/` (e.g., `primitives.rs`, `window_chrome.rs`, `keycap.rs`).
- **Liquid Glass visual quality:**
  - True circular anti-aliased rounded corners (no jagged/stepped pixel corners).
  - Clean frosted Liquid Glass blur and tinting **without** muddy outer halo borders or double-stroke artifacts.
- **Input & On-Screen Keyboard (OSK) ergonomics:**
  - **Automatic physical-keyboard suppression:** When a hardware/HID keyboard is connected or actively delivering keystrokes, automatically suppress the software OSK.
  - **iOS/Android-style keyboard avoidance:** When the OSK is visible, smoothly shift/scroll focused text fields above the keyboard so the active input is never obscured.
  - **Dedicated `Hide` button:** The OSK must always include a clear, dedicated `Hide` key so users can dismiss it at any time.
- **Required system flows:** Preserve and keep functional the **First-Boot OOBE Wizard** (`oobe_view.rs` / `apps/setup.rs`) and the **Lock Screen** (`lock_screen.rs`) across all form factors.

---

## 9. PR Checklist & Testing Hygiene

Before marking any task or pull request complete:

1. **Zero-warning host test suite:**
   ```bash
   RUSTFLAGS="-D warnings" cargo test
   ```
   Also run crate-specific tests for every touched `kernel/`, `drivers/`, or `runtime/` crate (outside the root workspace) with `RUSTFLAGS="-D warnings"`.
2. **Multi-profile `xtask build` verification:** Verify affected architectures and form factors compile end-to-end (for example: `qemu-x86_64`, `qemu-aarch64`, `amd-strix-halo-395`, `apple-m5-max`, `nintendo-switch-1`, `samsung-s25-ultra-sm-s938w`, `moto-edge70-fusion`):
   ```bash
   cargo run -p xtask -- build --profile qemu-x86_64
   cargo run -p xtask -- build --profile qemu-aarch64
   ```
3. **Architecture & hygiene audit:**
   - Confirm no `#[cfg(target_arch)]` leaked into arch-neutral crates.
   - Confirm no `dyn` traits were added on driver/compositor hot paths.
   - Confirm `lib.rs` files remain thin facades and new tests live in `tests/`.
   - Confirm no personal usernames or hardcoded machine paths were committed (`config/users.toml` defaults to `admin`).
4. **NEVER leave QEMU processes running in the background:** Always pass `--timeout <seconds>` when invoking `xtask run` in automated checks, and verify no stray `qemu-system-*` processes remain alive when your run finishes.
