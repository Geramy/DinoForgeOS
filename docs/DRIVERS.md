# Writing a DinoForgeOS Driver

DinoForgeOS uses a **CRTP Base Core + Thin Real-Silicon Leaf** architecture. Shared driver machinery (ring buffers, DMA queues, RTKit mailboxes, HID pipelines, scanout state machines, power states) is written **once** in `kernel/driver-kit`, while each physical chip gets a compact, self-contained implementation under `drivers/<domain>/.../src/devices/<chip>.rs` with zero `dyn` vtable overhead.

This guide walks through all 5 steps required to add a new hardware driver cleanly.

---

## Step 1: Pick (or Extend) a CRTP Base Engine in `kernel/driver-kit`

Inspect [`kernel/driver-kit/src/`](../kernel/driver-kit/src/) and choose the static-dispatch engine that matches your hardware domain:

| Domain | CRTP Base Core | Primary Responsibility |
| :--- | :--- | :--- |
| Accelerators (GPU / NPU) | `accel_crtp.rs` | Command submission rings, fences, VM/SMMU hooks, compute/render dispatch |
| Audio | `audio_crtp.rs` | PCM ring buffers, codec/amp mixer controls, stream lifecycle |
| Block Storage | `block_crtp.rs` | Async block read/write queues, flush, TRIM/discard, LBA geometry |
| Camera / ISP | `camera_crtp.rs` | Sensor pipeline bringup, MIPI CSI-2 / UVC frame queues, AE/AF controls |
| Console / UART | `console_crtp.rs` | Early serial TX/RX byte streams |
| Display / Scanout | `display_crtp.rs` | Modesetting, VRR/HDR timing, double-buffered page flips, vblank wait |
| DMA & PCIe | `dma_crtp.rs`, `pci_crtp.rs` | Coherent DMA allocation helpers, ECAM config space, MSI-X, ReBAR |
| Networking | `net_crtp.rs`, `eth_ring_crtp.rs` | Batched TX/RX descriptor rings, checksum/TSO/RSS hardware offloads |
| Input / HID | `hid_crtp.rs` | Multi-touch, stylus, keyboard, trackpad, and controller event queues |
| Power / Thermal | `power_crtp.rs` | Battery gauge, USB-PD charging profiles, PMIC rails, fan curves, sleep states |
| Apple Coprocessors | `rtkit_crtp.rs` | Apple RTKit v12 AKF inbox/outbox mailbox protocol |
| Security / Biometrics | `sec_crtp.rs` | TRNG, HUK/FBE key derivation, TPM2/SEP/PSP commands, honest attestation |
| USB4 / Thunderbolt | `usb4_crtp.rs` | Connection Manager control packets and PCIe/DP tunnel routing |

**Rules:**
- Never duplicate ring-buffer, queue, or state-machine code inside your vendor crate. If your chip needs a genuinely reusable primitive that doesn't exist yet, add a zero-cost generic hook to the appropriate `*_crtp.rs` file.
- Keep `kernel/driver-kit` 100% `#![no_std]` and free of `#[cfg(target_arch)]` and `dyn Trait`.

---

## Step 2: Create the Real-Silicon Device Leaf (`devices/<chip>.rs`)

Add your chip module under the matching domain crate, for example:
- `drivers/display/display-universal/src/devices/<your_chip>.rs`
- `drivers/audio/audio-universal/src/devices/<your_chip>.rs`
- `drivers/power/power-universal/src/devices/<your_chip>.rs`
- `drivers/camera/camera-universal/src/devices/<your_chip>.rs`
- `drivers/accel/npu-universal/src/devices/<your_chip>.rs`
- Or a dedicated crate under `drivers/<domain>/<chip>/src/` for complex GPUs, modems, or bus controllers (keeping `src/lib.rs` as a thin ~20–80 line re-export facade).

### Implementation Checklist
1. **Real silicon register map:** Define exact hardware register offsets, bitfields, magic signatures, and command opcodes from the vendor datasheet / hardware TRM. Never invent fake uniform offsets shared across unrelated chips.
2. **Support live MMIO + detached `None` test mode:**
   ```rust
   use kernel_driver_kit::mmio::MmioRegion;
   use kernel_hal::HalError;

   // Real silicon register offsets for ExampleChip
   pub const REG_CHIP_ID: usize = 0x0000;
   pub const REG_CTRL: usize = 0x0004;
   pub const REG_STATUS: usize = 0x0008;
   pub const CTRL_ENABLE: u32 = 1 << 0;
   pub const STATUS_READY: u32 = 1 << 0;

   pub struct ExampleChipHw {
       mmio: Option<MmioRegion>,
       enabled: bool,
   }

   impl ExampleChipHw {
       /// Detached constructor for compile-time wiring before MMIO binding or unit tests.
       pub const fn new_detached() -> Self {
           Self { mmio: None, enabled: false }
       }

       /// Binds the driver to a mapped MMIO BAR (real hardware or mock-MMIO test buffer).
       pub fn bind_mmio(&mut self, region: MmioRegion) {
           self.mmio = Some(region);
       }

       pub fn bring_up(&mut self) -> Result<(), HalError> {
           if let Some(mmio) = &self.mmio {
               mmio.write32(REG_CTRL, CTRL_ENABLE);
               let status = mmio.read32(REG_STATUS);
               if (status & STATUS_READY) == 0 {
                   return Err(HalError::HardwareTimeout);
               }
           }
           self.enabled = true;
           Ok(())
       }
   }
   ```
3. **Wire up the CRTP trait:** Implement the `kernel/driver-kit` hardware trait on `ExampleChipHw` and export a type alias in `src/devices/mod.rs` and `src/lib.rs` (e.g., `pub type ExampleChipEngine = DisplayEngine<ExampleChipHw>;`).
4. **Keep `lib.rs` thin:** Re-export the `devices` submodule and convenience type aliases only; keep all logic inside `devices/<your_chip>.rs`.
5. **Interrupt-driven completion:** Acknowledge hardware interrupt status registers cleanly and signal task wakeups instead of infinite busy-wait loops.

---

## Special Rule for GPU Drivers & Loom Backends

DinoForgeOS uses **Loom** for **both compute kernels and graphics/compositor shaders**. Before creating a new crate under `drivers/accel/`, check whether your chip belongs to a brand-new vendor family or an existing one:

- **New GPU vendor family** (e.g., Intel Xe, Mali/Immortalis, PowerVR): Fork/branch the Loom compiler toolchain (or request a vendor architecture branch) to implement that family's ISA backend, and create a single family driver crate under `drivers/accel/<family>/`.
- **New generation within an existing GPU family** (e.g., Adreno 810 → 830 → 850, AMD RDNA 3 → 3.5 → 4, Apple M4 → M5 AGX): **Never fork Loom or create a duplicate driver crate.** Extend the existing family backend and driver crate in place by adding only the incremental deltas:
  1. New architecture descriptors / revision IDs (`profiles.rs` / `ip_discovery.rs`)
  2. Any missing base types or register offsets
  3. New ALU / shader instruction encodings in the Loom backend
  4. New command-stream packets (PM4 / CDM / QMD / AQL commands)

---

## Step 3: Register Auto-Detection in `forge/probe`

Non-phone platforms must discover your device automatically rather than relying on hand-edited addresses:

- **PCIe devices (`forge/probe/src/pci.rs`):** Match on PCI `(vendor_id, device_id)` or `(class, subclass, prog_if)` to map the detected hardware to your canonical driver string (e.g., `"my-chip"`) while recording the probed `base` (BAR0), `irq`, `bdf`, and `max_rebar_mib`.
- **Linux / ACPI hosts (`forge/probe/src/linux.rs`):** Add ACPI HID/CID or sysfs matching if the device is not PCIe-enumerable.
- **macOS / Apple Silicon (`forge/probe/src/macos.rs`):** Match Apple Device Tree (ADT) `compatible` strings from `ioreg` so Apple SoC blocks bind automatically.
- **DTB-based phones & handhelds:** Document the DeviceTree `compatible` string and MMIO base/IRQ in `forge/profiles/<board>.toml` (see [`docs/NEW_PLATFORM.md`](NEW_PLATFORM.md)).

Verify auto-detection locally with:
```bash
cargo run -p xtask -- probe --cache target/forge/host-machine.toml --refresh --print
```

---

## Step 4: Add the Direct Emitter Arm in `forge/codegen/src/emitters/`

Open the matching domain emitter under [`forge/codegen/src/emitters/`](../forge/codegen/src/emitters/):
- `accel.rs` — GPUs & NPUs
- `audio_power.rs` — Audio codecs/DSPs & PMIC/SMC/SMU power controllers
- `display_cam.rs` — Display controllers & cameras/ISPs
- `net_hid_sec.rs` — Ethernet, Wi-Fi, cellular modems, touch/HID, TPM/SEP/PSP/biometrics/NFC
- `storage.rs` — NVMe, ANS2, UFS, SDMMC, VirtIO-Blk

Add a static match arm for your driver ID inside the domain's `DriverEmitter::emit(...)` implementation that pushes:
1. The crate dependency (`plan.cargo_deps`)
2. Import + concrete CRTP type alias (`plan.extra_imports`, `plan.type_aliases`)
3. Struct field on `MachineDevices` (`plan.struct_fields`) and initializer (`plan.init_fields`)
4. PCI BAR / MMIO binding hook (`plan.pci_bind_arms` or `plan.extra_methods`)

Because `EmitterPipeline` composes all emitters via static `EmitterChain`, `forge/codegen` will only pull your driver crate into `target/forge/<profile>/machine_cfg` when a profile actually contains your chip.

---

## Step 5: Write Real Mock-MMIO Tests in `tests/` & Verify

Create an integration test file at `drivers/<domain>/<crate>/tests/<your_chip>_tests.rs`. Do **not** hide large test modules inside `src/`.

Your tests should:
1. Allocate a properly aligned backing buffer (e.g., `#[repr(align(4096))] struct MockBar([u8; 4096]);`) and construct a real `MmioRegion` pointing to it.
2. Pre-populate simulated silicon readiness/ID registers (e.g., `REG_CHIP_ID`, `REG_STATUS`).
3. Exercise `bring_up()`, command submission, ring wraparound, error/timeout paths, and interrupt acknowledgement—asserting the exact bit patterns written back into the mock BAR registers.
4. Test detached (`new_detached()`) mode as well as live MMIO mode.

Run both the crate tests and the full workspace suite with warnings denied:
```bash
# Test your driver crate directly
RUSTFLAGS="-D warnings" cargo test --manifest-path drivers/<domain>/<crate>/Cargo.toml

# Test the host workspace (forge/probe, forge/manifest, forge/codegen, forge/builder, xtask)
RUSTFLAGS="-D warnings" cargo test

# Verify an end-to-end profile build that enables your new driver
cargo run -p xtask -- build --profile <target-profile>
```
