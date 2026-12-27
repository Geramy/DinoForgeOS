use core::fmt;
use runtime_abi::syscall::SyscallNr;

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
