#![no_std]

//! Pure Rust `#![no_std]` Userspace SDK for DinoForgeOS.
//!
//! Provides RAII handles for `DinoFS` files, VMOs, IPC `Channel`s, `Fence`s, `Epoll`,
//! `EventFd`, `net::Socket`s, exclusive `CoreLease` pinning, futex synchronization,
//! task scheduling, and Ring-0 accelerator queues across `x86_64`, `aarch64`, and `riscv64`.

pub mod alloc_vmo;
pub mod dev;
pub mod fs;
pub mod gfx;
pub mod io;
pub mod net;
pub mod power;
pub mod proc;
pub mod raw;
pub mod sec;

pub use alloc_vmo::VmoAllocator;
pub use dev::{accel, dma};
pub use fs::File;
pub use gfx::input;
pub use io::{
    Console, Epoll, EpollEvent, EventFd, debug_read, debug_write, epoll_create, epoll_ctl,
    epoll_wait, eventfd,
};
pub use net::{
    IoVec, Socket, SocketMsgDesc, accept, bind, getsockname, listen, recvmsg, sendmsg, setsockopt,
    socketpair,
};
pub use power::{dvfs_vote, get_power_state, set_power_mode};
pub use proc::{
    Channel, CoreLease, Fence, GET_PID, GET_TID, SpawnExDesc, Vmo, channel, clock_now_ns, exit,
    fence, futex, get_pid_tid, getpid, gettid, kill_signal, map_file_vmo, mmap_anon, pipe_create,
    register_fault_handler, spawn_ex, task, thread_create, thread_join, vmo_protect_cap,
    vmo_protect_va, wait,
};
pub use raw::syscall6;
pub use sec::{getrandom, perm};
