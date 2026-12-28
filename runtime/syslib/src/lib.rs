#![no_std]

//! Pure Rust `#![no_std]` Userspace SDK for DinoForgeOS.
//!
//! Provides RAII handles for `DinoFS` files, VMOs, IPC `Channel`s, `Fence`s, `net::Socket`s,
//! exclusive `CoreLease` pinning, futex synchronization, task scheduling, and Ring-0
//! accelerator queues across `x86_64`, `aarch64`, and `riscv64`.

pub mod alloc_vmo;
pub mod dev;
pub mod fs;
pub mod gfx;
pub mod io;
pub mod net;
pub mod proc;
pub mod raw;
pub mod sec;

pub use alloc_vmo::VmoAllocator;
pub use dev::{accel, dma};
pub use fs::File;
pub use gfx::input;
pub use io::{Console, debug_read, debug_write};
pub use proc::{
    Channel, CoreLease, Fence, SpawnExDesc, Vmo, channel, clock_now_ns, exit, fence, futex,
    map_file_vmo, pipe_create, register_fault_handler, spawn_ex, task, thread_create, thread_join,
    wait,
};
pub use raw::syscall6;
pub use sec::perm;
