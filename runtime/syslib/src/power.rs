//! Userspace syscall wrappers for live System Power Mode & Multi-Domain DVFS control.

use runtime_abi::syscall::{PowerStateAbi, SyscallNr};

use crate::raw::syscall6;

/// Applies a system-wide power mode (`0=UltraSaver`, `1=BatterySaver`, `2=Balanced`,
/// `3=Performance`, `4=Turbo`) via `SyscallNr::PowerSetMode` (`142`).
pub fn set_power_mode(mode: u8) -> Result<(), isize> {
    let r = unsafe { syscall6(SyscallNr::PowerSetMode, mode as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Reads the live multi-domain DVFS & DRAM OPP telemetry snapshot via
/// `SyscallNr::PowerGetState` (`143`).
pub fn get_power_state() -> Result<PowerStateAbi, isize> {
    let mut out = PowerStateAbi::default();
    let r = unsafe {
        syscall6(
            SyscallNr::PowerGetState,
            &mut out as *mut PowerStateAbi as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(out) }
}

/// Applies (or clears when `min_khz == 0`) a hardware clock floor vote for `domain` in `slot`
/// via `SyscallNr::DvfsVote` (`144`).
pub fn dvfs_vote(slot: usize, domain: u8, min_khz: u32) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::DvfsVote,
            slot as u64,
            domain as u64,
            min_khz as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}
