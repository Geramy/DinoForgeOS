# DinoForgeOS Userspace SDKs (Rust, C++23, and Loom)

All three languages target the exact same `#[repr(C)]` kernel syscall ABI defined in
`runtime/abi/src/syscall.rs`:

| Language | Location | Highlights |
|---|---|---|
| **Rust** | `runtime/syslib` + `runtime/loom-rt` | `#![no_std]` RAII `File`, `Vmo`, `CoreLease`, `fs::{stat, list}`, `LoomRuntime`, 64-byte HSA `AqlDispatchPacket` |
| **C / C++23** | `runtime/sdk/cpp/include/dinoforge/` | Freestanding zero-exception/zero-RTTI headers (`abi.h`, `core.hpp`, `fs.hpp`, `accel.hpp`) supporting `x86_64`, `aarch64`, and `riscv64` |
| **Loom** | `runtime/sdk/loom/dinoforge.loom` | `@df.*` DinoFS/CoreLease/VMO/Accel host intrinsics + `@kernel(targets = ["gfx1151", "gfx1201", "apple-m5-max-gpu"])` compiled at install time by `forge/builder` |
