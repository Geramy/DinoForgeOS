use core::arch::asm;
use runtime_abi::syscall::SyscallNr;

#[inline(always)]
pub unsafe fn syscall6(
    nr: SyscallNr,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    #[cfg(target_arch = "x86_64")]
    {
        let ret: isize;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") nr as u64 => ret,
                in("rdi") a0,
                in("rsi") a1,
                in("rdx") a2,
                in("r10") a3,
                in("r8") a4,
                in("r9") a5,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
        }
        ret
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ret: isize;
        unsafe {
            asm!(
                "svc #0",
                in("x8") nr as u64,
                inlateout("x0") a0 => ret,
                in("x1") a1,
                in("x2") a2,
                in("x3") a3,
                in("x4") a4,
                in("x5") a5,
                options(nostack)
            );
        }
        ret
    }
    #[cfg(target_arch = "riscv64")]
    {
        let ret: isize;
        unsafe {
            asm!(
                "ecall",
                in("a7") nr as u64,
                inlateout("a0") a0 => ret,
                in("a1") a1,
                in("a2") a2,
                in("a3") a3,
                in("a4") a4,
                in("a5") a5,
                options(nostack)
            );
        }
        ret
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = (nr, a0, a1, a2, a3, a4, a5);
        runtime_abi::syscall::Errno::NoSys as isize
    }
}
