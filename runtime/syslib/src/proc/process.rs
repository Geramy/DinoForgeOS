//! Process, thread, memory mapping, signal, task yield/sleep, and futex syscalls.

use core::sync::atomic::AtomicU32;
use runtime_abi::syscall::{CapId, SyscallNr};
pub use runtime_abi::syscall::{
    MAP_ANON, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PROT_NONE, PROT_R, PROT_W,
    PROT_X, SpawnExDesc,
};

use crate::raw::syscall6;

/// Selector for [`get_pid_tid`] returning the calling process ID.
pub const GET_PID: u32 = 0;
/// Selector for [`get_pid_tid`] returning the calling thread ID.
pub const GET_TID: u32 = 1;

pub fn clock_now_ns() -> u64 {
    let r = unsafe { syscall6(SyscallNr::ClockNowNs, 0, 0, 0, 0, 0, 0) };
    if r < 0 { 0 } else { r as u64 }
}

pub fn exit(code: i32) -> ! {
    unsafe {
        let _ = syscall6(SyscallNr::TaskExit, code as u64, 0, 0, 0, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Spawns a standalone ELF64 binary from DinoFS (e.g. `bin/ping`, `/bin/netstat`) with CLI args.
pub fn spawn(path: &str, args: &str) -> Result<i32, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::TaskSpawn,
            path.as_ptr() as u64,
            path.len() as u64,
            args.as_ptr() as u64,
            args.len() as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as i32) }
}

/// Spawns a child process with structured argv, envp, and redirected stdio handles (no `fork()`).
pub fn spawn_ex(desc: &SpawnExDesc) -> Result<u64, i64> {
    let r = unsafe {
        syscall6(
            SyscallNr::TaskSpawnEx,
            desc as *const SpawnExDesc as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r as i64) } else { Ok(r as u64) }
}

/// Waits for and reaps an exited child process (`pid == 0` for any child), returning its exit code.
pub fn wait(pid: u64) -> Result<i32, i64> {
    let r = unsafe { syscall6(SyscallNr::TaskWait, pid, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r as i64) } else { Ok(r as i32) }
}

/// Creates a shared-address-space thread in the current process, returning its kernel `tid`.
pub fn thread_create(
    entry_pc: u64,
    stack_top: u64,
    tls_ptr: u64,
    arg: u64,
) -> Result<u64, i64> {
    let r = unsafe {
        syscall6(
            SyscallNr::ThreadCreate,
            entry_pc,
            stack_top,
            tls_ptr,
            arg,
            0,
            0,
        )
    };
    if r < 0 { Err(r as i64) } else { Ok(r as u64) }
}

/// Joins an exited thread by `tid` and returns its exit value.
pub fn thread_join(tid: u64) -> Result<u64, i64> {
    let r = unsafe { syscall6(SyscallNr::ThreadJoin, tid, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r as i64) } else { Ok(r as u64) }
}

/// Creates a kernel ring-buffer pipe returning `(read_cap, write_cap)`.
pub fn pipe_create() -> Result<(CapId, CapId), i64> {
    let mut pair = [0u32; 2];
    let r = unsafe {
        syscall6(
            SyscallNr::PipeCreate,
            pair.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 {
        Err(r as i64)
    } else {
        Ok((CapId(pair[0]), CapId(pair[1])))
    }
}

/// Maps a DinoFS file capability zero-copy into virtual memory via `SyscallNr::VmoMapFile`.
pub fn map_file_vmo(
    file_handle: CapId,
    file_offset: u64,
    len: u64,
    prot: u32,
    hint_va: u64,
) -> Result<u64, i64> {
    let r = unsafe {
        syscall6(
            SyscallNr::VmoMapFile,
            file_handle.0 as u64,
            file_offset,
            len,
            prot as u64,
            hint_va,
            0,
        )
    };
    if r < 0 { Err(r as i64) } else { Ok(r as u64) }
}

/// Registers (or clears when `handler_pc == 0`) the userspace fault/signal trampoline.
pub fn register_fault_handler(handler_pc: u64) -> Result<(), i64> {
    let r = unsafe { syscall6(SyscallNr::FaultHandlerRegister, handler_pc, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r as i64) } else { Ok(()) }
}

/// Updates virtual memory protection flags (`PROT_NONE`, `PROT_R`, `PROT_W`, `PROT_X`) over
/// `[addr, addr + len)` via `SyscallNr::VmoProtect` (`109`, `is_va_mode = 1`).
///
/// Rejects `PROT_W | PROT_X` with `Errno::Perm` (`-1`).
pub fn vmo_protect_va(addr: u64, len: u64, prot: u32) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::VmoProtect,
            addr,
            len,
            prot as u64,
            1,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Updates protection flags on a capability-backed VMO handle via `SyscallNr::VmoProtect` (`109`,
/// `is_va_mode = 0`).
pub fn vmo_protect_cap(vmo_cap: CapId, len: u64, prot: u32) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::VmoProtect,
            vmo_cap.0 as u64,
            len,
            prot as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Maps an anonymous demand-zero virtual memory region via `SyscallNr::MmapAnon` (`125`).
pub fn mmap_anon(
    hint_va: u64,
    len: u64,
    prot: u32,
    flags: u32,
    fd_or_vmo: u64,
    offset: u64,
) -> Result<u64, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::MmapAnon,
            hint_va,
            len,
            prot as u64,
            flags as u64,
            fd_or_vmo,
            offset,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as u64) }
}

/// Queries process or thread identity via `SyscallNr::GetPidTid` (`122`).
///
/// `which = GET_PID (0)` returns PID; `which = GET_TID (1)` returns TID.
pub fn get_pid_tid(which: u32) -> Result<u64, isize> {
    let r = unsafe { syscall6(SyscallNr::GetPidTid, which as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(r as u64) }
}

/// Returns the calling process ID (`GetPidTid(GET_PID)`).
pub fn getpid() -> u64 {
    get_pid_tid(GET_PID).unwrap_or(0)
}

/// Returns the calling thread ID (`GetPidTid(GET_TID)`).
pub fn gettid() -> u64 {
    get_pid_tid(GET_TID).unwrap_or(0)
}

/// Delivers signal `sig` to `(pid, tid)` via `SyscallNr::KillSignal` (`123`).
pub fn kill_signal(pid: u32, tid: u32, sig: u32) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::KillSignal,
            pid as u64,
            tid as u64,
            sig as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Reads the current process's CLI argument string passed by `proc::spawn`.
pub fn get_args(out: &mut [u8]) -> usize {
    let r = unsafe {
        syscall6(
            SyscallNr::ProcGetArgs,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { 0 } else { r as usize }
}

pub fn set_tls(base: u64) -> Result<(), isize> {
    let r = unsafe { syscall6(SyscallNr::ProcSetTls, base, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(()) }
}

pub fn get_tls() -> u64 {
    let r = unsafe { syscall6(SyscallNr::ProcGetTls, 0, 0, 0, 0, 0, 0) };
    if r < 0 { 0 } else { r as u64 }
}

/// Cooperative task scheduling & sleep syscalls (`TaskYield`, `SleepNs`).
pub mod task {
    use super::{SyscallNr, syscall6};

    /// Voluntarily yields the current CPU timeslice to the kernel scheduler.
    pub fn yield_now() -> Result<(), isize> {
        let r = unsafe { syscall6(SyscallNr::TaskYield, 0, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    /// Suspends execution of the current task for at least `ns` nanoseconds.
    pub fn sleep_ns(ns: u64) -> Result<(), isize> {
        let r = unsafe { syscall6(SyscallNr::SleepNs, ns, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

/// Userspace futex wait/wake primitives (`FutexWait`, `FutexWake`).
pub mod futex {
    use super::{AtomicU32, SyscallNr, syscall6};

    /// Blocks while `*addr == expected`, returning `Ok(())` on wake or `Err(Errno::Again)` if changed.
    pub fn wait(addr: &AtomicU32, expected: u32) -> Result<(), isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FutexWait,
                addr as *const AtomicU32 as u64,
                expected as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    /// Wakes up to `max` waiters blocked on `addr`, returning the number of woken tasks.
    pub fn wake(addr: &AtomicU32, max: u32) -> Result<usize, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FutexWake,
                addr as *const AtomicU32 as u64,
                max as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }
}
