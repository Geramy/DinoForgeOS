#![no_std]

//! Pure Rust `#![no_std]` Userspace SDK for DinoForgeOS.
//!
//! Provides RAII handles for `DinoFS` files, VMOs, IPC `Channel`s, `Fence`s, `net::Socket`s,
//! exclusive `CoreLease` pinning, futex synchronization, task scheduling, and Ring-0
//! accelerator queues across `x86_64`, `aarch64`, and `riscv64`.

pub mod dev;
pub mod fs;
pub mod gfx;
pub mod io;
pub mod net;
pub mod proc;
pub mod raw;
pub mod sec;

pub use dev::{accel, dma};
pub use fs::File;
pub use gfx::input;
pub use io::{Console, debug_read, debug_write};
pub use proc::{
    Channel, CoreLease, Fence, Vmo, channel, clock_now_ns, exit, fence, futex, task,
};
pub use raw::syscall6;
pub use sec::perm;
