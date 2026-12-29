//! IPC capability `Channel` and timeline `Fence` synchronization modules.

use runtime_abi::syscall::{CapId, SyscallNr};

use crate::raw::syscall6;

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
