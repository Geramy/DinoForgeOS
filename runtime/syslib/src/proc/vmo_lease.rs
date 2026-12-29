//! Capability-backed `Vmo` and tickless `CoreLease` RAII handles.

use core::cell::Cell;
use runtime_abi::syscall::{CapId, CoreLeaseRequest, SyscallNr};

use super::process::vmo_protect_cap;
use crate::raw::syscall6;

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

    /// Updates hardware page protections on this VMO via `SyscallNr::VmoProtect`.
    pub fn protect(&self, len: u64, prot: u32) -> Result<(), isize> {
        vmo_protect_cap(self.cap, len, prot)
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
