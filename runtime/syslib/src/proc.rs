use core::cell::Cell;
use core::sync::atomic::AtomicU32;
use runtime_abi::syscall::{CapId, CoreLeaseRequest, SyscallNr};
pub use runtime_abi::syscall::{PROT_R, PROT_W, PROT_X, SpawnExDesc};

use crate::raw::syscall6;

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

/// Capability-backed Virtual Memory Object (VMO) with automatic unmap & cap cleanup on `Drop`.
pub struct Vmo {
    cap: CapId,
    size_bytes: u64,
    mapped_va: Cell<u64>,
}

impl Vmo {
    pub fn create(size_bytes: u64) -> Result<Self, isize> {
        let r = unsafe { syscall6(SyscallNr::VmoCreate, size_bytes, 0, 0, 0, 0, 0) };
        if r < 0 {
            Err(r)
        } else {
            Ok(Self {
                cap: CapId(r as u32),
                size_bytes,
                mapped_va: Cell::new(0),
            })
        }
    }

    pub fn cap(&self) -> CapId {
        self.cap
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Maps this VMO into the current process's Ring-3/EL0 virtual address space.
    pub fn map(&self) -> Result<*mut u8, isize> {
        let r = unsafe { syscall6(SyscallNr::VmoMap, self.cap.0 as u64, 0, 0, 0, 0, 0) };
        if r < 0 {
            Err(r)
        } else {
            self.mapped_va.set(r as u64);
            Ok(r as usize as *mut u8)
        }
    }

    /// Pins this VMO's backing physical frames for DMA and returns the contiguous physical/IOVA base.
    pub fn pin_dma(&self) -> Result<u64, isize> {
        let r = unsafe { syscall6(SyscallNr::VmoPinDma, self.cap.0 as u64, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(r as u64) }
    }

    /// Unmaps a previously mapped VMO region from the current process's virtual address space.
    pub fn unmap(ptr: *mut u8, len: usize) -> Result<(), isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::VmoUnmap,
                ptr as usize as u64,
                len as u64,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

impl Drop for Vmo {
    fn drop(&mut self) {
        let va = self.mapped_va.get();
        if va != 0 {
            unsafe {
                let _ = syscall6(SyscallNr::VmoUnmap, va, self.size_bytes, 0, 0, 0, 0);
            }
            self.mapped_va.set(0);
        }
        unsafe {
            let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
        }
    }
}

/// Exclusive tickless (`NOHZ_FULL`) CPU core reservation (automatically released on `Drop`).
pub struct CoreLease {
    cap: CapId,
    released: bool,
}

impl CoreLease {
    pub fn acquire_exclusive(core_class: u32) -> Result<Self, isize> {
        let req = CoreLeaseRequest {
            core_id: u32::MAX,
            core_class,
            exclusive_nohz: 1,
            _reserved: 0,
        };
        let r = unsafe {
            syscall6(
                SyscallNr::CoreLeaseAcquire,
                &req as *const CoreLeaseRequest as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 {
            Err(r)
        } else {
            Ok(Self {
                cap: CapId(r as u32),
                released: false,
            })
        }
    }

    pub fn cap(&self) -> CapId {
        self.cap
    }

    /// Explicitly releases this exclusive CPU core lease back to the kernel topology scheduler.
    pub fn release(mut self) -> Result<(), isize> {
        self.released = true;
        let r = unsafe {
            syscall6(
                SyscallNr::CoreLeaseRelease,
                self.cap.0 as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

impl Drop for CoreLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            unsafe {
                let _ = syscall6(
                    SyscallNr::CoreLeaseRelease,
                    self.cap.0 as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                );
            }
        }
    }
}

/// Capability-backed IPC message + capability-transfer channel (`ChannelCreate`/`Send`/`Recv`).
pub mod channel {
    use super::{CapId, SyscallNr, syscall6};

    /// RAII IPC Channel handle (automatically closes capability on `Drop`).
    pub struct Channel {
        cap: CapId,
        closed: bool,
    }

    impl Channel {
        /// Creates a new kernel IPC channel returning its capability handle.
        pub fn create() -> Result<Self, isize> {
            let r = unsafe { syscall6(SyscallNr::ChannelCreate, 0, 0, 0, 0, 0, 0) };
            if r < 0 {
                Err(r)
            } else {
                Ok(Self {
                    cap: CapId(r as u32),
                    closed: false,
                })
            }
        }

        /// Wraps an already-transferred channel capability handle.
        pub const fn from_raw(cap: CapId) -> Self {
            Self { cap, closed: false }
        }

        pub const fn cap(&self) -> CapId {
            self.cap
        }

        /// Sends a message payload (up to 256B) and optional attached capability IDs (up to 4).
        pub fn send(&self, data: &[u8], caps: &[CapId]) -> Result<usize, isize> {
            let r = unsafe {
                syscall6(
                    SyscallNr::ChannelSend,
                    self.cap.0 as u64,
                    data.as_ptr() as u64,
                    data.len() as u64,
                    caps.as_ptr() as u64,
                    caps.len() as u64,
                    0,
                )
            };
            if r < 0 { Err(r) } else { Ok(r as usize) }
        }

        /// Receives a message into `out` and any transferred capabilities into `caps_out`.
        pub fn recv(&self, out: &mut [u8], caps_out: &mut [CapId]) -> Result<usize, isize> {
            let r = unsafe {
                syscall6(
                    SyscallNr::ChannelRecv,
                    self.cap.0 as u64,
                    out.as_mut_ptr() as u64,
                    out.len() as u64,
                    caps_out.as_mut_ptr() as u64,
                    caps_out.len() as u64,
                    0,
                )
            };
            if r < 0 { Err(r) } else { Ok(r as usize) }
        }

        /// Explicitly closes this channel endpoint.
        pub fn close(mut self) -> Result<(), isize> {
            self.closed = true;
            let r = unsafe { syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0) };
            if r < 0 { Err(r) } else { Ok(()) }
        }
    }

    impl Drop for Channel {
        fn drop(&mut self) {
            if !self.closed {
                self.closed = true;
                unsafe {
                    let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
                }
            }
        }
    }
}

pub use channel::Channel;

/// Timeline Fence / Syncobj API backed by `SyscallNr::{FenceCreate, FenceSignal, FenceWait}`.
pub mod fence {
    use super::{CapId, SyscallNr, syscall6};

    /// Capability-backed monotonic timeline fence for CPU <-> GPU and async synchronization
    /// (automatically releases its kernel capability on `Drop`).
    pub struct Fence {
        cap: CapId,
    }

    impl Fence {
        /// Creates a new timeline fence initialized to `initial_val`.
        pub fn create(initial_val: u64) -> Result<Self, isize> {
            let r = unsafe { syscall6(SyscallNr::FenceCreate, initial_val, 0, 0, 0, 0, 0) };
            if r < 0 {
                Err(r)
            } else {
                Ok(Self {
                    cap: CapId(r as u32),
                })
            }
        }

        /// Advances the timeline fence to `val` and wakes any waiters.
        pub fn signal(&self, val: u64) -> Result<(), isize> {
            let r = unsafe { syscall6(SyscallNr::FenceSignal, self.cap.0 as u64, val, 0, 0, 0, 0) };
            if r < 0 { Err(r) } else { Ok(()) }
        }

        /// Waits until the timeline fence reaches or exceeds `target_val`, returning the current value.
        pub fn wait(&self, target_val: u64) -> Result<u64, isize> {
            let r = unsafe {
                syscall6(
                    SyscallNr::FenceWait,
                    self.cap.0 as u64,
                    target_val,
                    0,
                    0,
                    0,
                    0,
                )
            };
            if r < 0 { Err(r) } else { Ok(r as u64) }
        }

        /// Returns the underlying capability handle for this fence.
        pub fn cap(&self) -> CapId {
            self.cap
        }
    }

    impl Drop for Fence {
        fn drop(&mut self) {
            unsafe {
                let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
            }
        }
    }
}

pub use fence::Fence;
