# DinoForgeOS CPython 3.13 Port & Zero-Copy Loom/NPU AI Bridge (`ports/python`)

Native **CPython 3.13** port and **`dinoforge.loom`** AI compute bridge engineered to eliminate Linux (`cudaMemcpy` + `fork()` COW page-table storms) and Windows (DirectML / WDDM marshaling) bottlenecks for AI and developer workloads.

## Architecture

```mermaid
flowchart LR
    PY["Python 3.13 AI & Dev Workload"] -->|"import dinoforge.loom (GIL released)"| BRIDGE["dinoforge-loom-py (Rust C-ABI)"]
    PY -->|"subprocess -> TaskSpawnEx"| SPAWN["Zero-Fork Process Spawn"]
    PY -->|"asyncio -> EpollSelector"| EPOLL["df_epoll_wait Kernel Queue"]
    PY -->|"importlib -> ld-dino"| DYN["DT_RELR + O(1) Bloom Loader"]

    BRIDGE -->|"64-byte aligned VMO (ZeroCopyUnified)"| VMO["VmoTensor + DmaDescriptor"]
    BRIDGE -->|"FNV-1a + ISA LRU Cache"| CACHE["Loom Kernel Cache (.lbin)"]

    VMO --> QUEUE["Async CommandBatch Submission"]
    CACHE --> QUEUE

    QUEUE -->|"PM4/AQL & AIE2P"| AMD["AMD RDNA 3.5/4 & XDNA 2 NPU"]
    QUEUE -->|"AGX-CDM & ANE-HWX"| APPLE["Apple M5 AGX & ANE"]
    QUEUE -->|"Adreno PM4 & HVX"| QCOM["Qualcomm Adreno 8xx & Hexagon v79"]
    QUEUE -->|"GPFIFO / QMD"| NV["NVIDIA Maxwell GM20B"]
```

## Why It Beats Linux & Windows

| Bottleneck | Linux (CUDA / POSIX) | Windows (DirectML / Win32) | DinoForgeOS (`ports/python`) |
| :--- | :--- | :--- | :--- |
| **Host ↔ Accelerator Tensor Transfer** | `cudaMemcpy` staging across PCIe/driver heap | WDDM / DirectML command-list marshaling | **Zero-Copy `VmoTensor`** (64-byte SIMD/DMA aligned, `ZeroCopyUnified` / `DmaFileToGpu`) |
| **Kernel Compilation & Python GIL** | Per-launch JIT overhead & synchronous waits | HLSL/DXIL shader compilation stalls | **GIL-free async `CommandBatch`** + in-memory `(source_hash, ISA)` LRU `.lbin` cache |
| **Subprocess Spawning with Large Heaps** | `fork()` clones gigabyte page tables (COW faults) | Heavy Win32 `CreateProcess` overhead | **Zero-Fork `TaskSpawnEx`** (`0002-posix-zero-fork-spawn.patch`) |
| **`asyncio` I/O Multiplexing** | Standard `epoll` | `ProactorEventLoop` / IOCP translation | Direct **`df_epoll_wait`** (`0003-selectors-dinoforge-epoll.patch`) |
| **C-Extension `.so` Startup** | Legacy ELF `.rela.dyn` relocation scans | PE IAT fixups | **`ld-dino` `DT_RELR` + GNU Hash O(1) Bloom** (`0001-configure-dinoforge-platform.patch`) |

## Directory Layout

- [`dinoforge-loom-py/`](dinoforge-loom-py/): `#![no_std]`-clean Rust crate (`rlib` + `staticlib` + `cdylib`) implementing `VmoTensor`, `LoomAiRuntime`, LRU `.lbin` kernel cache, async command batching, and C ABI (`include/dinoforge_loom_py.h`).
- [`pypkg/`](pypkg/): Installable Python 3.13 package (`dinoforge.loom`) binding to `libdinoforge_loom_py` via `ctypes` (with pure-Python fallback).
- [`cpython/patches/`](cpython/patches/): Upstream CPython 3.13 integration patches (`configure.ac`, `Modules/posixmodule.c`, `Lib/subprocess.py`, `Modules/selectmodule.c`, `Lib/selectors.py`).
- [`cpython/scripts/apply-to-cpython.sh`](cpython/scripts/apply-to-cpython.sh): One-command overlay script for applying the port onto an upstream CPython 3.13 checkout.
- [`tests/test_python_ffi.cpp`](tests/test_python_ffi.cpp): C++20 verification harness linking `libdinoforge_loom_py.a`.

## Build & Verification

```bash
# 1. Run Rust unit & integration tests (zero warnings)
RUSTFLAGS="-D warnings" cargo test --manifest-path ports/python/dinoforge-loom-py/Cargo.toml

# 2. Build rlib, staticlib (libdinoforge_loom_py.a), and cdylib
RUSTFLAGS="-D warnings" cargo build --manifest-path ports/python/dinoforge-loom-py/Cargo.toml

# 3. Compile & run the C++20 CPython C-extension ABI verification harness
clang++ -std=c++20 -Wall -Wextra -Werror \
  -I ports/python/dinoforge-loom-py/include \
  ports/python/tests/test_python_ffi.cpp \
  ports/python/dinoforge-loom-py/target/debug/libdinoforge_loom_py.a \
  -o /tmp/test_python_ffi && /tmp/test_python_ffi

# 4. Syntax-check the Python package and overlay script
python3 -m py_compile ports/python/pypkg/dinoforge/__init__.py ports/python/pypkg/dinoforge/loom.py
bash -n ports/python/cpython/scripts/apply-to-cpython.sh
```
