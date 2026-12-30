# DinoForgeOS Engineering Constitution (`AGENTS.md`)

This document is the authoritative engineering standard for **all AI agents and human PR contributors** working on DinoForgeOS and the `DinoForge` kernel/hardware submodule. Every commit and pull request must satisfy these rules before merge.

---

## 1. File Organization, CRTP Elements & Zero Monolithic Files

- **`lib.rs` / `mod.rs` are strictly thin facades (~20–80 lines):** Declare `pub mod ...;` and re-export the crate's public surface. Never dump implementation logic, register tables, or test suites into `lib.rs`.
- **Single-responsibility decomposition by domain (zero co-mingled files):**
  - Hardware device implementations belong in `drivers/<domain>/<crate>/src/devices/<chip>.rs`.
  - Codegen emitters belong in `forge/codegen/src/emitters/<domain>.rs`.
  - Graphics primitives in `runtime/loom-gfx/src/elements/<primitive>.rs` derive from the `#![no_std]` zero-`dyn` CRTP base trait `GfxElement` (`src/element.rs`): `shadow.rs`, `frosted_glass.rs`, `rounded_rect.rs`, `gradient.rs`, `stroke.rs`, `circle.rs`, `text.rs`, `cursor.rs`, `sprite.rs`.
  - UI widgets in `runtime/loom-ui/src/elements/<widget>.rs` derive from the `#![no_std]` zero-`dyn` CRTP base trait `UiElement` (`src/elements/element.rs`): `button.rs`, `pill.rs`, `card.rs`, `progress_bar.rs`, `toggle_switch.rs`, `app_squircle.rs`, `keycap.rs`, `window_chrome.rs`, `text_input.rs`.
  - Shell apps and views belong in `runtime/loom-ui/src/shell/apps/<app>.rs` and `runtime/loom-ui/src/shell/<view>.rs` — never co-mingle rendering, layout, state, and input handling in one file.
- **All tests live in `tests/`:** Keep unit and integration tests in each crate's `tests/` directory (`tests/<feature>_tests.rs`), not bloated inline `#[cfg(test)] mod tests { ... }` blocks inside `src/`.
- **Automated hygiene guardrail:** Every PR must pass `cargo run -p xtask -- audit-hygiene` with `0` violations.

---

## 2. CRTP Base Cores, Zero-Copy Direct-DMA & Hardware-IRQ Process Wakeups

- **Shared driver engines live once in `kernel/driver-kit/src/*_crtp.rs`:** Ring buffers, `ZeroCopyDmaChannel<Hw>`, `IrqWakeSink`, DMA descriptor queues, RTKit mailboxes, HID event rings, audio PCM streams, power state machines, camera ISP pipelines, display scanout loops, and security engines belong in `kernel/driver-kit`. Never duplicate an engine inside a vendor driver crate.
- **Mandatory Zero-Copy Direct-DMA + IRQ Wakeup for EVERY I/O driver:**
  - All Ethernet, Wi-Fi 6E/7/8, Storage/DinoFS (NVMe, UFS 4.0, Apple ANS2, SDMMC, virtio-blk), Audio, Camera ISP, USB4/TB5/xHCI, and GPU/NPU peer-to-peer drivers **must** wire into the shared CRTP `ZeroCopyDmaChannel<Hw>` + IOMMU per-process descriptor rings (page-flip RX + COW-pin TX).
  - Hardware DMAs payloads directly to/from process VMOs — **no intermediate kernel bounce buffers or byte-copy `for` loops**. Standard POSIX `musl` socket/file APIs (`send`/`recv`/`read`/`write`/`sendfile`) ride `ZeroCopyDmaChannel` transparently.
  - **Hardware IRQs wake waiting processes directly:** Every hardware interrupt (`MSI-X`, `GIC`, `Apple AIC`) must signal `IrqWakeSink` to wake the waiting process/epoll waiter directly instead of busy-spin polling.
- **Per-chip leaves live in `drivers/<domain>/.../src/devices/<chip>.rs`:** Each device file implements **only** the real hardware register map, bringup/reset sequence, doorbell/interrupt ack, and wire protocol for that exact chip. Never fake uniform register layouts across distinct silicon.
- **Live MMIO + Detached `None` Test Mode:** Every silicon leaf must support binding to a live `MmioRegion` (or bus transport) on real hardware **and** a detached/mock-MMIO mode (`Option<MmioRegion>` / mock backing buffer) so real register writes and state transitions are verified deterministically in host `cargo test`.
- **ARM64 MMIO ISV-safety vs. wide RAM/FB bursts:**
  - All `Device-nGnRnE` control/CSR MMIO reads and writes on `aarch64` **must** emit plain single-register inline-asm `ldr`/`str` (never `ldp`/`stp` pairs or pre/post-indexed writeback) so both real PCIe/SoC silicon and macOS `-accel hvf` (`ESR_EL2.ISV = 1`) work cleanly with zero TCG fallback.
  - Bulk data in `Normal` / Write-Combining RAM (framebuffers, compositor blits, DMA payloads) **must** keep wide 128-bit NEON / AVX-512 bursts.

---

## 3. Auto-Detect & Cache Non-Phone Hardware

- **Never hardcode PCIe/ACPI/ADT addresses for non-phone machines:** Desktops, laptops, servers, and Apple Silicon Macs must auto-probe BAR0 base addresses, IRQ lines, BDF coordinates, and PCI vendor/device IDs during install via `forge/probe` and cache the resulting manifest (`cargo run -p xtask -- probe --cache target/forge/host-machine.toml`).
- **Compile only detected hardware:** `forge/codegen` must emit only the drivers matched in the active machine manifest so unused silicon code is completely absent from the built kernel.
- **Minimal static metadata:** Static tables in drivers or `forge/probe` may only hold facts that silicon cannot self-report (e.g., firmware blob filenames, hardware errata/quirk flags, or DTB-only board wiring on phones/handhelds).

---

## 4. Strict `#![no_std]`, Zero `dyn`, Zero `#[cfg(target_arch)]` Leaks

- **Strict `#![no_std]` in kernel, drivers, and runtime:** `kernel/*`, `drivers/*`, `runtime/abi`, `runtime/loom-gfx`, `runtime/loom-rt`, and `runtime/loom-ui` must compile cleanly as `#![no_std]` without pulling in `std`.
- **Zero `dyn` dispatch on hot paths:** Never introduce `dyn Trait` vtables on driver, interrupt, DMA, networking, filesystem, scheduler, or compositor hot paths. Use static generics (CRTP traits, `EmitterChain`, `MachineDevices`) so LLVM monomorphizes and inlines across the boundary.
- **Zero `#[cfg(target_arch)]` leaks in arch-neutral crates:** `kernel/core`, `kernel/driver-kit`, `drivers/*`, and `runtime/loom-ui` must stay 100% ISA-agnostic. All architecture-specific assembly, paging, CSRs, SIMD intrinsics, and interrupt controllers belong strictly inside `kernel/arch/<isa>` and are exposed via `kernel/hal` traits.

---

## 5. Kernel Process Model, Smart Scheduler, Memory & Sealed `DinoSysConfig`

- **Zero-fork process spawning & demand-paged ELF64 (`ld-dino`):**
  - Prefer zero-fork `posix_spawn` (`TaskSpawnEx`) over `fork()` across ported native tools (`git`, `cmake`, `python3`, `Go`, `node`).
  - Dynamic binaries load through `#![no_std]` `runtime/ld-dino` (`PT_INTERP`, `DT_RELR`, O(1) Bloom + GNU hash, SHA-256 shared `.text` VMO deduplication, eager W^X RELRO).
  - JIT engines (SpiderMonkey Ion/Wasm, Node V8) **must** use **per-range / per-page W^X** transitions — never strip `PROT_EXEC` process-wide across active worker threads.
- **Smart Static-Analysis & Safe-Point Scheduler (`.dinoforge.sched` + `PreemptControlPage`):**
  - Binaries are statically analyzed by `elf_audit.rs` (and compiler-annotated with `.dinoforge.sched` safe-points & critical-section ranges).
  - Context switches prefer safe-points and short lock-convoy grace windows, enforced by **hard preemption guarantees** (`<= 50 µs` ceiling, anti-abuse strikes, `vruntime` chargeback).
  - **Soonest-Release Core Targeting:** When a hardware card-IRQ wakes a task while all cores are busy, scan per-CPU `PreemptControlPage` and place the woken task at the head of the soonest-releasing core's runqueue (`<= 15 µs` hard ceiling).
- **Compressed RAM (`DinoZRam`) & Encrypted Batch-DMA SSD Swap:**
  - Memory reclamation uses `#![no_std]` SIMD LZ4 4 KiB compression (`mm/zram.rs`) + ephemeral-key ChaCha20-Poly1305 AEAD 64 KiB batch-DMA swap (`mm/swap_dma.rs`), respecting `PowerClass` and flash-wear limits (protecting UI/audio and Switch SDMMC).
- **Zero hardcoded kernel resource caps — use `DinoSysConfig`:**
  - Never freeze resource limits (`MAX_SOCKETS`, RX/TX ring sizes, IPC/FD caps, stack sizes, scheduler/swap thresholds) in fixed compile-time `[T; N]` arrays. Use bounded dynamic slabs driven by `sysconfig::current()`.
  - Tunables live in `/etc/dinoforge/sysconfig.toml` → validated (types, bounds, RAM budget, non-downgradeable security invariants) and compiled on save by `dinocfgc` (`dinoctl tune`) into a signed, hardware read-only (`R--`) kernel page swapped atomically via RCU, with automatic bootloader fallback to `sysconfig.lkg`.

---

## 6. Full Implementations, 5-Tier PKI Security & Honest Cryptography

- **Real registers, real wire headers, and COMPLETE end-to-end wiring (ZERO half-implemented features):**
  - Every driver, bootloader stage, protocol parser, and OS feature must implement the **complete** hardware/protocol sequence — actual register definitions, full cold-boot init tables (e.g., full LPDDR4/4X SDRAM training, pinmux & power GPIOs, LCD panel DCS + backlight init, GICv2/GICv3 interrupt controllers), real IEEE/PCI/USB4/NCI/PM4/AQL/RTKit/TCP/TLS packet formats, and real state machines.
  - **NEVER** ship placeholder `Ok(())` no-ops, `wfe` wait-loop stubs, simplified "just enough for QEMU" init paths that fail on cold-boot physical silicon, or standalone driver crates that pass host unit tests while never being wired into `kernel/core/src/boot/`, `kernel/arch/<isa>/`, `forge/codegen`, and `forge/builder`.
- **5-Tier ECDSA P-384 PKI Hierarchy (Strict Tier Isolation):**
  - All system trust roots chain to offline **`DinoForgeOS Root CA`** (`secp384r1` / SHA-384, ~RSA-7680 security) split into 5 policy-isolated Intermediate CAs:
    - **Tier 0 (`1.3.6.1.4.1.61337.1.0`):** Bootloader, Kernel, A/B OS base images
    - **Tier 1 (`1.3.6.1.4.1.61337.1.1`):** Drivers, Firmware manifests, `DinoSysConfig`
    - **Tier 2 (`1.3.6.1.4.1.61337.1.2`):** Core OS Daemons (`sessiond`, `userd`, `serviced`, `sshd`, `dinopkg`)
    - **Tier 3 (`1.3.6.1.4.1.61337.1.3`):** Verified Apps & Third-Party Publisher Certs (`dinopkg-hub`)
    - **Tier 4 (`1.3.6.1.4.1.61337.1.4`):** Network & Service TLS (`serverAuth`/`clientAuth` ONLY — **zero `codeSigning`**)
  - OS images bundle **only public `.crt` certificates** (`config/certs/dinoforge-root-ca.crt` + Tier 0–4 public `.crt`s) alongside the full default public Mozilla root CA bundle in `/etc/ssl/certs/ca-certificates.crt`.
  - **NEVER commit private `.key` files, API tokens, or personal SSH keys to Git, `beads-rs`, or GitHub Actions Secrets.** Automated CI release signing uses the locked `ForceCommand` **Remote SSH Signing Oracle** (`dinoci`) with pinned `known_hosts` and Merkle Transparency Logging; `DinoForgeOS Root CA` and Tier-4 CA private keys stay strictly offline.
- **Honest attestation & kernel-enforced permissions:**
  - Passwords and secrets use proper salted hashes (salted SHA-256 / HKDF) and ChaCha20-Poly1305 AEAD + 4-class FBE.
  - Hardware attestation must be **honest** (`Unattested` / `Software` when lacking hardware RoT) — never forge signatures or fake passing checks.
  - Permission prompts (`PendingConsentQueue`) must **never** silently auto-approve. Both Approved and `!deny:` decisions persist in `data/services/userd/grants.db`, and **Settings → Apps & Permissions** must expose live Approved/Denied filters plus one-tap **Remove Deny / Allow / Revoke** controls.
  - Inbound **`sshd` remote access** is **OFF by default** at boot and strictly opt-in during First-Boot OOBE / Installer or Settings → Security → Remote Access.
- **Zero warnings policy:** Every crate must build and pass tests cleanly under `RUSTFLAGS="-D warnings"`. Do not silence real bugs with broad `#[allow(...)]` attributes.

---

## 7. Loom Graphics & GPU Architecture Extension Rule

- **One unified compiler for compute and graphics:** DinoForgeOS uses **Loom** (`forge/builder/src/loom_pipeline.rs` + `/bin/loomc`) for **both** GPU compute kernels **and** graphics/compositor/WebRender shaders. Never introduce a separate ad-hoc shader compiler or opaque vendor binary blob when targeting Loom.
- **New GPU vendor family = new Loom ISA backend branch:** Contributors bringing up a brand-new GPU vendor architecture family (e.g., NVIDIA Maxwell, Qualcomm Adreno, Apple AGX, AMD RDNA/CDNA, Intel Xe) fork/branch the Loom compiler toolchain (or request a vendor architecture branch) to implement that family's ISA backend and corresponding kernel driver crate under `drivers/accel/`.
- **Same GPU family generation = extend in place, NEVER fork or duplicate:** When adding a newer generation or SKU within an **existing** GPU family (e.g., Qualcomm Adreno 810 → 830 → 850, AMD RDNA 3 → 3.5 → 4, Apple M4 → M5 AGX), **do NOT create a separate compiler fork or duplicate driver crate**. Instead, extend the existing family backend and driver crate in place with only the incremental deltas:
  - New architecture descriptors / PCI or SoC revision IDs
  - Any missing base types or register definitions
  - New ALU / instruction encodings
  - New command-stream packets (PM4 / CDM / QMD / AQL commands)

---

## 8. `DinoPkg` Atomic Package & Verified Submission Standard

- **Zero arbitrary root `postinst` scripts:** Packages use the declarative, dual-signed `.dpk` format (`Package.toml` + `zstd` + BLAKE3 + Ed25519/X.509 Publisher & Registry signatures + Merkle Transparency proof).
- **Mandatory 6-gate `dinopkg-hub` verification:** Every published package must pass signature/schema check, source SAST + multi-ISA `loomc` check, zero-network hermetic multi-arch build, binary `elf_audit` W^X + declared-vs-actual capability cross-check, sandbox smoke boot, and Merkle log + dual counter-signing.
- **Atomic `/store/` + install-time `loomc` specialization:** `/bin/dino` unpacks to immutable `/store/<blake3>/`, switches profiles atomically (`<100 ms` `dino rollback`), compiles `.loom` IR once locally for the host GPU silicon, and supports offline `.dpk` sideloading for handhelds like Switch 1.
- **Admin access strictly over SSH:** Registry administration uses the locked `ForceCommand` SSH TUI (`dinopkg-admin`) with zero exposed public HTTP `/admin` surface.

---

## 9. Unified Adaptive UI Standards (`runtime/loom-ui`)

- **Form factor is resolved strictly from hardware profile at boot:** The shell mode (`desktop`, `tablet`, or `phone`) comes exclusively from the compiled profile (`[machine].form_factor` → `/config/devices.toml`). **NEVER** add top-bar or debug mode-switcher buttons to flip between Desktop/Tablet/Phone modes at runtime.
- **Zero-copy external windows:** Native apps (Firefox Nightly + WebRender-on-Loom, VS Code + Gecko/Loom WebView) present directly through `DfWindowHandle` shared-VMO surfaces (`GfxBlitLayer`) with dirty-rect tracking and translate-only / blit-skip compositor fast paths.
- **Liquid Glass visual quality:**
  - True circular anti-aliased rounded corners (no jagged/stepped pixel corners).
  - Clean frosted Liquid Glass blur and tinting **without** muddy outer halo borders or double-stroke artifacts.
- **Input & On-Screen Keyboard (OSK) ergonomics:**
  - **Automatic physical-keyboard suppression** when a hardware/HID keyboard is connected or delivering keystrokes.
  - **iOS/Android-style keyboard avoidance** shifting/scrolling focused text fields above the OSK.
  - **Dedicated `Hide` button** always available on the OSK.
- **Required system flows:** Preserve and keep functional the **First-Boot OOBE Wizard** (`oobe_view.rs` / `apps/setup.rs`, including opt-in `sshd` setup), the **Lock Screen** (`lock_screen.rs`), the **Live Permissions Manager** (`settings/permissions.rs`), and the **Liquid Glass Store** (`apps/store.rs`) across all form factors.

---

## 10. PR Checklist & Testing Hygiene

Before marking any task or pull request complete:

1. **Zero-warning host test suite:**
   ```bash
   RUSTFLAGS="-D warnings" cargo test
   ```
   Also run crate-specific tests for every touched `kernel/`, `drivers/`, `runtime/`, or `services/` crate (outside the root workspace) with `RUSTFLAGS="-D warnings"`.
2. **Multi-profile `xtask build` verification:** Verify affected architectures and form factors compile end-to-end (for example: `qemu-x86_64`, `qemu-aarch64`, `amd-strix-halo-395`, `apple-m5-max`, `nintendo-switch-1`, `samsung-s25-ultra-sm-s938w`, `moto-edge70-fusion`):
   ```bash
   cargo run -p xtask -- build --profile qemu-x86_64
   cargo run -p xtask -- build --profile qemu-aarch64
   ```
3. **Architecture & hygiene audit:**
   ```bash
   cargo run -p xtask -- audit-hygiene
   ```
   - Confirm `0` hygiene violations (`lib.rs` thin facades, zero monolithic/co-mingled files, tests in `tests/`).
   - Confirm no `#[cfg(target_arch)]` leaked into arch-neutral crates and no `dyn` traits on hot paths.
   - Confirm no personal usernames, private keys, API tokens, or hardcoded machine paths were committed (`config/users.toml` defaults to `admin`).
4. **NEVER leave QEMU processes running in the background:** Always pass `--timeout <seconds>` when invoking `xtask run` in automated checks as a hung-VM safety net, and verify no stray `qemu-system-*` processes remain alive when your run finishes.
5. **Event-driven completion hooks — ZERO blind timers or `sleep` waits:**
   - Never wait on fixed `sleep()` durations, `--settle-secs` delays, or full `--timeout` expiration for QEMU E2E tests, builds, or subagent tasks to finish.
   - Guest tests and apps must emit explicit deterministic completion hooks (e.g., ready/rendered/frame-presented or `E2E_PASS`/`E2E_FAIL` serial markers, or QMP/IPC events), and the host runner must react **immediately** on the stream (capture QMP `screendump` if needed, then immediately issue QMP `quit` / terminate cleanly).
   - Keep `--timeout` strictly as an upper-bound watchdog for hung VMs, never as the normal exit path; never use shell `sleep` polling loops anywhere in harnesses or agent coordination.
6. **Host-native architecture for local dev & live QEMU E2E testing (zero slow cross-arch TCG loops):**
   - Always run iterative development workflows and live QEMU E2E tests on the **host machine's native CPU architecture** (`uname -m`) with hardware acceleration (`-accel hvf` / `-accel kvm`):
     - On an `arm64` / `aarch64` dev machine (e.g., Apple Silicon Mac): run live QEMU tests on **`qemu-aarch64`** (`-accel hvf`).
     - On an `x86_64` dev machine: run live QEMU tests on **`qemu-x86_64`** (`-accel kvm` / `-accel hvf`).
   - Verify the **non-host architecture** locally via fast cross-compilation, linking, ELF/ABI audits (`cargo run -p xtask -- build --profile <other-arch>`), and host unit tests (`RUSTFLAGS="-D warnings" cargo test`) — do **not** burn minutes running heavy software-emulated cross-arch TCG QEMU loops during local development (leave cross-arch live QEMU execution to native CI runners unless explicitly requested).

---

## 11. Full End-to-End Implementation Mandate (Zero Half-Built Features, Zero Skipped Steps)

- **No halfway implementations — every feature MUST be finished end-to-end:**
  - A feature, driver, or hardware platform is **NOT** done just because a standalone library crate compiles and passes host unit tests.
  - Every new or modified component MUST be wired completely through the live boot and runtime path:
    1. **Bootloader stages:** Real compiled bare-metal binary within exact silicon limits (e.g., Tegra X1 IRAM `<= 126 KiB < 196,608 B`), complete cold-boot hardware bringup (clocks, PMIC rails, full SDRAM/LPDDR training tables, pad pinmux & power GPIOs, storage controller, display panel + backlight), and real kernel handoff — never a `wfe` stub or emulator-only shortcut.
    2. **Kernel & Arch integration:** Wired into `kernel/arch/<isa>/` (matching the target's real interrupt controller, e.g., GICv2 vs GICv3, real timer, and real UART — NEVER hardcoding QEMU `virt` MMIO addresses), `kernel/core/src/boot/` (real storage controller + real DinoFS rootfs partition/image mount), display scanout, and live input (touchscreen, HID, Joy-Con, keyboard).
    3. **Release packaging:** Every release artifact must contain the complete working boot + rootfs layout that the bootloader and kernel actually mount and execute (never drop a file like `ROOTFS.IMG` onto FAT32 without the kernel actually mounting it).
- **Zero shallow / early-exit verification checks:**
  - Never stop an emulator or CI boot test at an early Stage-0 or Stage-1 serial banner and claim the OS boots.
  - End-to-end boot gates MUST run all the way through **Stage-0 → Stage-1 → `KERNEL.ELF` load & MMU handoff → real IRQ controller & timer init → storage & DinoFS rootfs mount → Ring-3 `init` & userspace execution** (and UI/app rendering where applicable).
  - Never rely on emulator conveniences (pre-mapped RAM, ignored pinmux, absent backlight/PMIC checks) to claim physical-hardware readiness.
- **Brutal honesty on readiness:**
  - Never claim a platform or feature is "done", "ready", or "working" if ANY stage in the chain (cold-boot RAM training, pinmux, backlight, interrupt controller, rootfs mount, input, or userspace launch) is still missing, stubbed, or unwired.
  - If an item is blocked or still in progress, state the exact missing pieces upfront with file and line references — and finish them instead of skipping past them.
