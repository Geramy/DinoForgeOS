# Writing Apps & System Services for DinoForgeOS

DinoForgeOS runs Ring-3 applications (`/bin/*`, `/apps/<id>/app`) and isolated background services (`/services/*`) as static ELF64 binaries backed by a clean, capability-enforced `#![no_std]` syscall ABI (`runtime/abi`), a zero-overhead Rust userspace SDK (`runtime/syslib`), a freestanding C/C++23 SDK (`runtime/sdk/libdino` + `runtime/sdk/cpp`), and a zero-allocation Liquid Glass UI library (`runtime/loom-ui`).

---

## Supported Languages & Compilers

| Language | Compiler / Toolchain | Primary Use Cases |
| :--- | :--- | :--- |
| **Rust** (`nightly`, `#![no_std]`) | `rustc` / `cargo` (`-Z build-std=core,alloc`) | Kernel (`dinoforge/kernel/*`), CRTP drivers (`dinoforge/drivers/*`), runtime (`runtime/*`), Ring-3 CLI tools (`/bin/*`), apps (`/apps/*`), and system services (`/services/*`) |
| **C / C++20 / C++23** | **Clang / LLVM** (`clang` / `clang++` + `ld.lld` via `./tools/dinoforge-c++`) | Native freestanding C/C++ apps linked against `runtime/sdk/libdino` and generated `<dinoforge/devices.hpp>` — powers `/bin/hello-cpp` and the `ports/firefox` Mozilla Gecko port |
| **Loom** | **`loomc`** (`cargo build --bin loomc` / `dinoforge-sdk/bin/loomc`) | Unified **GPU compute + graphics/compositor shader language** compiled ahead-of-time to AMD RDNA/CDNA (`amdgcn-hsaco`), Apple AGX CDM/USC, Qualcomm Adreno 810/830, NVIDIA Maxwell `sm_53` GM20B SASS, AMD XDNA 2, Apple ANE, and Qualcomm Hexagon |
| **Protocol Studio** | `dinoforge/kernel/net/src/protocol_studio.rs` + `offload_compiler.rs` | Declarative L3–L7 networking & routing rules (`Drop`, `Route`, GCRA `RateLimit`, `Count`, in-place `SetField`, `Mirror`) compiled directly to NIC hardware offloads with automatic kernel VPP fallback |

---

## Using the Compilers

You can use the compilers either directly from a cloned repo (`git clone --recurse-submodules https://github.com/Geramy/DinoForgeOS.git`) or from a downloaded release SDK tarball (`dinoforge-sdk-linux-x86_64-<tag>.tar.gz`).

### 1. Loom GPU & NPU Shader/Compute Compiler (`loomc`)
Build `loomc` locally (or run `bin/loomc` from the release SDK):

```bash
# Build loomc from source
cargo build --release --bin loomc

# List every supported GPU & NPU target ISA
./target/release/loomc --list-targets

# Compile a .loom source file for Nintendo Switch 1 (NVIDIA Maxwell sm_53 / gm20b)
./target/release/loomc --target gm20b --input runtime/sdk/loom/dinoforge.loom --out ./build/switch-shaders --inspect

# Compile for AMD Strix Halo Radeon 8060S (gfx1151), Apple M5 Max AGX, or Snapdragon Adreno 830
./target/release/loomc --target gfx1151 --input my_shader.loom --out ./build/amd-shaders --inspect
./target/release/loomc --target apple-m5-max-gpu --input my_shader.loom --out ./build/m5-shaders --inspect
./target/release/loomc --target adreno_830 --input my_shader.loom --out ./build/s25u-shaders --inspect

# Compile an NPU kernel (AMD XDNA 2, Apple 16-core ANE, or Qualcomm Hexagon v79)
./target/release/loomc --target amd-xdna2 --input my_kernel.loom --out ./build/npu --inspect
```

The resulting `*.loom` code objects are loaded at runtime via `runtime_loom_rt::LoomRuntime` (or staged under `/sys/loom/<device>/*.loom` during `xtask build`).

### 2. C / C++23 Freestanding Compiler (`dinoforge-c++` / Clang + LLD)
Requires `clang`, `clang++`, and `ld.lld` installed on your host. Use `./tools/dinoforge-c++` (or `bin/dinoforge-c++` inside the release SDK):

```bash
# First generate the per-machine 1:1 <dinoforge/devices.hpp> header for your target profile
cargo run -p xtask -- build --profile qemu-aarch64

# Compile a freestanding C++23 app for aarch64 DinoForgeOS
./tools/dinoforge-c++ \
  --arch aarch64 \
  --profile qemu-aarch64 \
  user/cpp/hello_cpp.cpp \
  -o ./hello-cpp.elf

# Or compile for x86_64 DinoForgeOS (e.g., AMD Strix Halo / QEMU x86_64)
./tools/dinoforge-c++ \
  --arch x86_64 \
  --profile amd-strix-halo-395 \
  user/cpp/hello_cpp.cpp \
  -o ./hello-cpp-x86_64.elf
```

Every built OS image also carries the C/C++23 headers and `libdino` sources on-image under `/sdk/include/` and `/sdk/src/`.

### 3. Rust `#![no_std]` Compiler (`cargo` / `rustc` nightly)
The repo's `rust-toolchain.toml` automatically selects Rust `nightly` with `rust-src`, `llvm-tools-preview`, and bare-metal `x86_64-unknown-none` / `aarch64-unknown-none` targets:

```bash
# Build all Ring-3 Rust /bin/* apps and /services/* daemons for aarch64
RUSTFLAGS="-C link-arg=-T$(pwd)/user/init/linker.ld" \
cargo build --manifest-path user/bin/Cargo.toml \
  --target aarch64-unknown-none \
  --release \
  -Z build-std=core \
  -Z build-std-features=compiler-builtins-mem

# Build for x86_64
RUSTFLAGS="-C link-arg=-T$(pwd)/user/init/linker.ld" \
cargo build --manifest-path user/bin/Cargo.toml \
  --target x86_64-unknown-none \
  --release \
  -Z build-std=core \
  -Z build-std-features=compiler-builtins-mem

# Or build a complete bootable OS image (kernel + init + /bin/* + /services/* + Loom shaders + /sdk/)
cargo run -p xtask -- build --profile nintendo-switch-1
```

### 4. Extracting & Using the Release SDK Tarball
```bash
tar -xzf dinoforge-sdk-linux-x86_64-v0.2.0.tar.gz
cd dinoforge-sdk-linux-x86_64-v0.2.0
./bin/loomc --list-targets
./bin/loomc --target gm20b --input loom/dinoforge.loom --out ./out --inspect
./bin/dinopkg --help
```

---

## DinoForgeOS OS API Overview

### Rust Userspace SDK (`runtime/syslib` → crate `runtime_syslib`)

| Module | Key Types & Functions | Purpose |
| :--- | :--- | :--- |
| `runtime_syslib::io` | `Console`, `debug_write`, `debug_read` | Serial / console `core::fmt::Write` output and byte input |
| `runtime_syslib::fs` | `File::{open, create, read, write}`, `mkdir`, `clone_file`, `snapshot`, `rename`, `unlink`, `list` | DinoFS files, O(1) CoW clones, snapshots, and 4-class FBE paths |
| `runtime_syslib::net` | `Socket::{socket, connect, send, recv, close}`, `IPPROTO_TCP`, `IPPROTO_UDP` | Capability-backed TCP/UDP sockets over HW-offloaded / VPP stack |
| `runtime_syslib::gfx` | `info()`, `submit()`, `submit_deferred()`, `present()`, `draw_text_sized()`, `layer_begin/end/place()`, `composite_flush()`, `move_cursor()` | Hardware-direct `LoomGfxCmd` submission & retained-layer compositing |
| `runtime_syslib::input` | `input::poll() -> Option<InputEventAbi>` | Non-blocking keyboard, mouse, and multi-touch HID event polling |
| `runtime_syslib::sec` | `status()`, `unlock_user(uid, pass)`, `lock_vault(uid)`, `attest(nonce)`, `perm::{request_device, check_device, revoke_app}` | 4-class FBE vault control, honest hardware attestation, and explicit user-consent permission grants |
| `runtime_syslib::proc` | `Vmo`, `Channel`, `Fence`, `CoreLease`, `exit()`, `get_args()`, `spawn()`, `clock_now_ns()`, `set_tls()` / `get_tls()`, `task::{yield_now, sleep_ns}`, `futex` | Processes, virtual memory objects, IPC capability channels, exclusive core pinning, and timers |
| `runtime_syslib::dev` | `dev::lookup()`, `dev::list()`, `accel::{query, create_queue, map_vmo, submit}`, `dma::DmaMapping` | 1:1 hardware `DeviceId` lookup, IOMMU-backed DMA mappings, and GPU/NPU queues |

### Shared Kernel ABI (`runtime/abi` → crate `runtime_abi`)
Defines all `#[repr(C)]` POD structures shared across `x86_64`, `aarch64`, and `riscv64`: `SyscallNr`, `CapId`, `DeviceId`, `LoomGfxCmd`, `GfxSurfaceInfo`, `InputEventAbi`, `SecStatusInfo`, `SecAttestReport`, `AccelDesc`, and `DMA_ACCESS_RW`.

### Freestanding C / C++23 SDK (`runtime/sdk/libdino` & `runtime/sdk/cpp`)
- **C runtime & POSIX/stdio shim:** `runtime/sdk/libdino/include/libdino.h` (`malloc`/`free` via `Vmo`, `df_fopen`/`df_fread`/`df_fwrite`/`df_fclose`, `df_puts`, `df_printf`) and `runtime/sdk/libdino/include/dinoforge/firefox_posix.h`.
- **C++23 wrappers:** `runtime/sdk/cpp/include/dinoforge/{abi.h, core.hpp, fs.hpp, dma.hpp, accel.hpp}` plus the **per-machine generated `<dinoforge/devices.hpp>`** exposing 1:1 `DeviceId` constants matching `machine.toml` and `/config/devices.toml`.

---

## Example 1: Basic Terminal / Console App (Rust `#![no_std]`)

Minimal standalone Ring-3 CLI tool modeled after [`user/bin/src/bin/cat.rs`](../user/bin/src/bin/cat.rs). Reads a command-line path argument via `proc::get_args`, opens the file from DinoFS with `File::open`, and streams it to `Console`:

```rust
#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, File, exit, proc};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let path = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();

    if path.is_empty() {
        let _ = writeln!(out, "usage: head-line <file>");
        exit(1);
    }

    match File::open(path) {
        Ok(file) => {
            let mut buf = [0u8; 256];
            match file.read(&mut buf, 0) {
                Ok(n) => {
                    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
                    let first_line = text.lines().next().unwrap_or("");
                    let _ = writeln!(out, "{}", first_line);
                    exit(0);
                }
                Err(e) => {
                    let _ = writeln!(out, "read failed: err {}", e);
                    exit(1);
                }
            }
        }
        Err(e) => {
            let _ = writeln!(out, "open '{}' failed: err {}", path, e);
            exit(1);
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
```

Add the file under `user/bin/src/bin/<name>.rs` and register a `[[bin]]` entry in `user/bin/Cargo.toml` so `forge/builder` automatically compiles and packs it into `/bin/<name>`.

---

## Example 2: Basic Liquid Glass UI App (Rust `#![no_std]` + `loom-ui`)

Renders a zero-allocation Liquid Glass panel using [`runtime/loom-ui/src/elements/`](../runtime/loom-ui/src/elements/), submits `LoomGfxCmd` batches via `runtime_syslib::gfx`, and polls keyboard/mouse/touch events via `runtime_syslib::input::poll`:

```rust
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use runtime_abi::syscall::{GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, LoomGfxCmd};
use runtime_loom_ui::elements::{contains, draw_button, draw_card, draw_pill};
use runtime_loom_ui::{ModernFrame, Rect};
use runtime_syslib::{exit, gfx, input, task};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let info = match gfx::info() {
        Ok(i) => i,
        Err(_) => exit(1),
    };

    let card = Rect {
        x: info.width.saturating_sub(420) / 2,
        y: info.height.saturating_sub(240) / 2,
        w: 420,
        h: 240,
    };
    let ok_btn = Rect {
        x: card.x + card.w - 136,
        y: card.y + card.h - 54,
        w: 112,
        h: 36,
    };

    let mut frame = ModernFrame::new();
    let mut cursor_x = info.width / 2;
    let mut cursor_y = info.height / 2;
    let mut dirty = true;

    loop {
        if dirty {
            frame.clear();

            // 1. Deep gradient backdrop + frosted Liquid Glass card (no halo border)
            frame.push_cmd(LoomGfxCmd {
                op: GFX_OP_CLEAR_GRADIENT,
                x: 0,
                y: 0,
                w: info.width,
                h: info.height,
                radius: 0,
                color0: 0x0B1024FF,
                color1: 0x18304AFF,
            });
            frame.push_cmd(LoomGfxCmd {
                op: GFX_OP_GLASS_PANEL,
                x: card.x,
                y: card.y,
                w: card.w,
                h: card.h,
                radius: 20,
                color0: 0xFFFFFF26,
                color1: 0xFFFFFF10,
            });

            // 2. Composable loom-ui elements (circular AA corners)
            draw_pill(
                &mut frame,
                Rect { x: card.x + 24, y: card.y + 24, w: 120, h: 26 },
                13,
                0x3B82F6CC,
                0xFFFFFFFF,
                12,
                true,
                "LOOM GLASS",
            );
            draw_card(
                &mut frame,
                Rect { x: card.x + 24, y: card.y + 68, w: card.w - 48, h: 92 },
                14,
                0x0F172A66,
                0,
            );
            frame.push_text(
                card.x + 40,
                card.y + 92,
                0xF8FAFCFF,
                16,
                true,
                "Hello from DinoForgeOS!",
            );
            frame.push_text(
                card.x + 40,
                card.y + 120,
                0xCBD5E1FF,
                13,
                false,
                "Click Done or press Enter to exit.",
            );
            draw_button(
                &mut frame,
                ok_btn,
                12,
                0x2563EBFF,
                0x1D4ED8FF,
                0xFFFFFFFF,
                14,
                true,
                "Done",
            );

            // 3. Flush batched commands + text spans to the kernel compositor
            let _ = gfx::submit_deferred(frame.cmds());
            for t in frame.texts() {
                let _ = gfx::draw_text_sized(t.x, t.y, t.rgba, t.size_px, t.bold, t.text);
            }
            let _ = gfx::present();
            dirty = false;
        }

        // 4. Poll HID input events (kind: 2=KeyEnter, 4=MouseMove, 5=MouseButton, 6=TouchDown)
        while let Some(ev) = input::poll() {
            match ev.kind {
                2 => exit(0), // Enter key
                4 => {
                    cursor_x = ev.a;
                    cursor_y = ev.b;
                    let _ = gfx::move_cursor(cursor_x, cursor_y);
                }
                5 if ev.a == 1 && ev.b == 1 => {
                    if contains(ok_btn, cursor_x, cursor_y) {
                        exit(0);
                    }
                    dirty = true;
                }
                6 => {
                    if contains(ok_btn, ev.a, ev.b) {
                        exit(0);
                    }
                    dirty = true;
                }
                _ => {}
            }
        }

        let _ = task::sleep_ns(16_000_000);
        let _ = task::yield_now();
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
```

> **Note:** Full multi-window desktop/tablet/phone apps integrate into `DinoShell` (`runtime/loom-ui/src/shell/apps/`) so `sessiond` automatically applies the machine's compiled `form_factor` (`desktop`, `tablet`, or `phone`), retained-layer dirty-rect compositing, and automatic OSK management.

---

## Example 3: Background System Service (`/services/*`)

System services (like `/services/userd` and `/services/sessiond`) run under isolated `ServiceId` sandboxes (`Class S` FBE under `/data/services/<svc>/`), accept IPC requests over a capability `Channel`, and are spawned/supervised by `user/init` (`PID 1`).

### Capability Manifest (`/apps/<id>/manifest.toml` or service policy)
Sandboxed apps declare their static least-privilege boundaries in `manifest.toml` (any unlisted device or path requires an explicit interactive consent prompt via `runtime_syslib::perm`—never silently auto-approved):

```toml
# /apps/my-app/manifest.toml
allow_paths = ["apps/my-app/"]
allow_devices = []
allow_net = false
max_vmo_mib = 16
```

### Minimal IPC Daemon (`/services/healthd`)
Modeled directly after [`user/bin/src/bin/userd/main.rs`](../user/bin/src/bin/userd/main.rs):

```rust
#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_abi::syscall::CapId;
use runtime_syslib::{Channel, Console, File, clock_now_ns, exit, sec, task};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;

    // Persist private state inside this service's Class-S FBE directory
    let _ = File::create("data/services/healthd/state")
        .and_then(|f| f.write(b"status=online\n"));

    let ch = match Channel::create() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "[/services/healthd] Channel::create err={}", e);
            exit(1);
        }
    };
    let _ = writeln!(out, "[/services/healthd] listening on ipc_cap={}", ch.cap().0);

    let mut req_buf = [0u8; 256];
    let mut caps_buf = [CapId(0); 4];
    loop {
        match ch.recv(&mut req_buf, &mut caps_buf) {
            Ok(n) if n > 0 => {
                let cmd = core::str::from_utf8(&req_buf[..n]).unwrap_or("").trim();
                match cmd {
                    "PING" => {
                        let _ = ch.send(b"OK PONG", &[]);
                    }
                    "UPTIME" => {
                        let _ns = clock_now_ns();
                        let _ = ch.send(b"OK ALIVE", &[]);
                    }
                    "SEC" => match sec::status() {
                        Ok(_) => {
                            let _ = ch.send(b"OK SEC_ACTIVE", &[]);
                        }
                        Err(_) => {
                            let _ = ch.send(b"ERR SEC", &[]);
                        }
                    },
                    "QUIT" => {
                        let _ = ch.send(b"OK BYE", &[]);
                        let _ = ch.close();
                        exit(0);
                    }
                    _ => {
                        let _ = ch.send(b"ERR UNKNOWN_CMD", &[]);
                    }
                }
            }
            _ => {
                // Sleep cleanly rather than busy-spinning when no IPC message is queued
                let _ = task::sleep_ns(10_000_000);
                let _ = task::yield_now();
            }
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
```

### Supervision under `user/init`
`user/init` spawns services via `proc::spawn("/services/<name>", "--daemon")` during boot (and can pass capability handles over `Channel`s). Services must stay inside their `data/services/<svc>/` prefix and exit cleanly on `QUIT` or supervisor shutdown.

---

## Example 4: C++23 Native App (`runtime/sdk/libdino` + `<dinoforge/devices.hpp>`)

DinoForgeOS cross-compiles standalone freestanding C++23 ELF64 binaries using Clang + `ld.lld` against `runtime/sdk/libdino` and the machine-specific `<dinoforge/devices.hpp>` generated by `forge/codegen`. This example matches [`user/cpp/hello_cpp.cpp`](../user/cpp/hello_cpp.cpp) (`/bin/hello-cpp`):

```cpp
#include <libdino.h>
#include <dinoforge/devices.hpp>
#include <dinoforge/dma.hpp>

using namespace dinoforge;

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    // 1. Dynamic heap allocation backed by kernel VmoCreate + VmoMap
    char* msg = static_cast<char*>(malloc(128));
    if (!msg) {
        df_puts("[hello-cpp] malloc failed");
        return 1;
    }
    const char* text = "Hello from Clang C++23 + libdino on DinoFS!";
    memcpy(msg, text, strlen(text) + 1);

    // 2. File I/O on DinoFS via libdino stdio shim
    if (DF_FILE* f = df_fopen("cpp_note.txt", "w")) {
        df_fwrite(msg, 1, strlen(msg), f);
        df_fclose(f);
    }

    // 3. 1:1 compile-time <dinoforge/devices.hpp> <-> runtime DeviceId lookup
    DeviceId live_gpu = DeviceId::by_name("gpu0");
    bool matched = (live_gpu.raw == devices::gpu0.raw);

    // 4. Zero-copy DMA buffer allocation, GPU mapping, and in-place remap to NIC
    auto buf = dma::Buffer::alloc(8192);
    auto mapping = buf.map_to(devices::gpu0, dma::Access::ReadWrite);
    bool remapped = mapping.remap_to(devices::net0, dma::Access::Read);

    df_printf(
        "[hello-cpp] 1:1 gpu0=#%u match=%s dma_iova=0x%lx remap=%s\n",
        live_gpu.raw,
        matched ? "YES" : "NO",
        mapping.iova(),
        remapped ? "OK" : "FAIL"
    );

    free(msg);
    return (matched && remapped) ? 0 : 1;
}
```

### Building with `tools/dinoforge-c++`
First build the target profile so `target/forge/<profile>/generated/include/dinoforge/devices.hpp` exists, then invoke [`tools/dinoforge-c++`](../tools/dinoforge-c++):

```bash
# 1. Generate machine headers & build OS profile
cargo run -p xtask -- build --profile qemu-x86_64

# 2. Cross-compile your C++23 source to a standalone DinoForgeOS ELF64 binary
./tools/dinoforge-c++ --profile qemu-x86_64 user/cpp/hello_cpp.cpp -o hello-cpp.elf
```
