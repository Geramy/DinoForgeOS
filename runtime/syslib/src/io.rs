use core::fmt;
use runtime_abi::syscall::{CapId, SyscallNr};
pub use runtime_abi::syscall::{
    EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLPRI,
    EPOLLRDHUP, EpollEvent,
};

use crate::raw::syscall6;

pub fn debug_write(s: &str) -> isize {
    unsafe { syscall6(SyscallNr::DebugWrite, s.as_ptr() as u64, s.len() as u64, 0, 0, 0, 0) }
}

/// Reads console input bytes from serial/keyboard (`blocking = true` waits for at least 1 byte).
pub fn debug_read(buf: &mut [u8], blocking: bool) -> isize {
    unsafe {
        syscall6(
            SyscallNr::DebugRead,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            blocking as u64,
            0,
            0,
            0,
        )
    }
}

pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = debug_write(s);
        Ok(())
    }
}

/// Creates a kernel epoll instance via `SyscallNr::EpollCreate` (`110`).
pub fn epoll_create(flags: u32) -> Result<CapId, isize> {
    let r = unsafe { syscall6(SyscallNr::EpollCreate, flags as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

/// Registers, modifies, or removes `target_fd` in `ep_fd` via `SyscallNr::EpollCtl` (`111`).
pub fn epoll_ctl(
    ep_fd: CapId,
    op: u32,
    target_fd: CapId,
    event: Option<&EpollEvent>,
) -> Result<(), isize> {
    let ev_ptr = event.map_or(0u64, |e| e as *const EpollEvent as u64);
    let r = unsafe {
        syscall6(
            SyscallNr::EpollCtl,
            ep_fd.0 as u64,
            op as u64,
            target_fd.0 as u64,
            ev_ptr,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Waits for events on `ep_fd` via `SyscallNr::EpollWait` (`112`), returning ready event count.
pub fn epoll_wait(
    ep_fd: CapId,
    events: &mut [EpollEvent],
    timeout_ms: i32,
) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::EpollWait,
            ep_fd.0 as u64,
            events.as_mut_ptr() as u64,
            events.len() as u64,
            timeout_ms as i64 as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

/// Creates a kernel `eventfd` counter object via `SyscallNr::EventFd` (`113`).
pub fn eventfd(initval: u64, flags: u32) -> Result<CapId, isize> {
    let r = unsafe { syscall6(SyscallNr::EventFd, initval, flags as u64, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

/// RAII kernel `epoll` descriptor (closed via `FsClose` on `Drop`).
pub struct Epoll {
    cap: CapId,
    closed: bool,
}

impl Epoll {
    pub fn create(flags: u32) -> Result<Self, isize> {
        let cap = epoll_create(flags)?;
        Ok(Self { cap, closed: false })
    }

    pub const fn cap(&self) -> CapId {
        self.cap
    }

    pub fn ctl(&self, op: u32, target_fd: CapId, event: Option<&EpollEvent>) -> Result<(), isize> {
        epoll_ctl(self.cap, op, target_fd, event)
    }

    pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> Result<usize, isize> {
        epoll_wait(self.cap, events, timeout_ms)
    }

    pub fn close(mut self) -> Result<(), isize> {
        self.closed = true;
        let r = unsafe { syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe {
                let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
            }
        }
    }
}

/// RAII kernel `eventfd` descriptor (closed via `FsClose` on `Drop`).
pub struct EventFd {
    cap: CapId,
    closed: bool,
}

impl EventFd {
    pub fn create(initval: u64, flags: u32) -> Result<Self, isize> {
        let cap = eventfd(initval, flags)?;
        Ok(Self { cap, closed: false })
    }

    pub const fn cap(&self) -> CapId {
        self.cap
    }

    /// Reads the 8-byte `u64` counter from this `eventfd`.
    pub fn read(&self) -> Result<u64, isize> {
        let mut val = 0u64;
        let r = unsafe {
            syscall6(
                SyscallNr::FsRead,
                self.cap.0 as u64,
                (&mut val as *mut u64) as u64,
                core::mem::size_of::<u64>() as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(val) }
    }

    /// Adds `value` to this `eventfd` counter.
    pub fn write(&self, value: u64) -> Result<(), isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FsWrite,
                self.cap.0 as u64,
                (&value as *const u64) as u64,
                core::mem::size_of::<u64>() as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    pub fn close(mut self) -> Result<(), isize> {
        self.closed = true;
        let r = unsafe { syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe {
                let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
            }
        }
    }
}
