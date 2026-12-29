//! DinoForgeOS kernel `SysConfigApply` (`130`) & `SysConfigQuery` (`131`) userspace bridge.

use anyhow::Result;
use runtime_abi::sysconfig::SysConfigBlob;
use runtime_abi::syscall::SysConfigQueryInfo;

#[cfg(target_os = "dinoforge")]
pub fn kernel_sysconfig_query() -> Result<SysConfigQueryInfo> {
    use anyhow::bail;
    use runtime_abi::syscall::SyscallNr;
    let mut info = SysConfigQueryInfo::empty();
    let rc = unsafe {
        runtime_syslib::syscall6(
            SyscallNr::SysConfigQuery,
            (&mut info as *mut SysConfigQueryInfo) as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if rc < 0 {
        bail!("SysConfigQuery failed with errno {rc}");
    }
    Ok(info)
}

#[cfg(not(target_os = "dinoforge"))]
pub fn kernel_sysconfig_query() -> Result<SysConfigQueryInfo> {
    anyhow::bail!("SysConfigQuery syscall is only available on DinoForgeOS")
}

#[cfg(target_os = "dinoforge")]
pub fn kernel_sysconfig_apply(blob: &SysConfigBlob) -> Result<(SysConfigQueryInfo, bool)> {
    use anyhow::bail;
    use runtime_abi::syscall::{SYSCONFIG_APPLY_REBOOT_REQUIRED, SyscallNr};
    let mut info = SysConfigQueryInfo::empty();
    let rc = unsafe {
        runtime_syslib::syscall6(
            SyscallNr::SysConfigApply,
            (blob as *const SysConfigBlob) as u64,
            core::mem::size_of::<SysConfigBlob>() as u64,
            (&mut info as *mut SysConfigQueryInfo) as u64,
            0,
            0,
            0,
        )
    };
    if rc < 0 {
        bail!("SysConfigApply failed with errno {rc}");
    }
    Ok((info, rc == SYSCONFIG_APPLY_REBOOT_REQUIRED as isize))
}

#[cfg(not(target_os = "dinoforge"))]
pub fn kernel_sysconfig_apply(_blob: &SysConfigBlob) -> Result<(SysConfigQueryInfo, bool)> {
    anyhow::bail!("SysConfigApply syscall is only available on DinoForgeOS")
}
