use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use kernel_crypto_pki::ValidityClock;
use runtime_abi::elf_sig::{BootVerifyStatus, ElfVerifyPolicy};
use runtime_abi::syscall::{
    CapId, SEC_STATUS_FLAG_BOOT_ENFORCING, SEC_STATUS_FLAG_DEV_MODE_ACTIVE,
    SEC_STATUS_FLAG_VERIFIED_BOOT, SEEK_END, SEEK_SET,
};
use runtime_syslib::{fs::File, proc as sys_proc, sec as sys_sec};

use crate::sig_verify::DEFAULT_VALIDITY_FLOOR_UNIX;

use super::tls_cache::{TLSDESC_DYNAMIC_FN, TLSDESC_STATIC_FN};

/// Static-dispatch OS mapping & memory-access backend (zero `dyn` overhead).
pub trait LiveBackend {
    fn open_and_read_header(&mut self, path: &str, max_bytes: usize) -> Result<(u32, Vec<u8>), isize>;
    fn map_file_segment(
        &mut self,
        file_cap: u32,
        file_offset: u64,
        len: u64,
        prot: u32,
        hint_va: u64,
    ) -> Result<u64, isize>;
    fn mmap_anon(&mut self, hint_va: u64, len: u64, prot: u32, flags: u32) -> Result<u64, isize>;
    fn protect_va(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), isize>;
    fn set_tls_base(&mut self, tp: u64) -> Result<(), isize>;
    fn tls_base(&self) -> u64;
    fn tlsdesc_trampolines(&self) -> (u64, u64);
    fn close_cap(&mut self, cap_id: u32);

    fn cap_file_len(&mut self, _file_cap: u32) -> Result<u64, isize> {
        Err(-38)
    }
    fn read_cap_range(&mut self, _file_cap: u32, _offset: u64, _out: &mut [u8]) -> Result<usize, isize> {
        Err(-38)
    }
    fn read_optional_file(&mut self, _path: &str) -> Option<Vec<u8>> {
        None
    }
    fn query_sec_status_policy(&self) -> Option<(ElfVerifyPolicy, BootVerifyStatus)> {
        None
    }
    fn validity_clock(&self) -> ValidityClock {
        ValidityClock::MonotonicFloor(DEFAULT_VALIDITY_FLOOR_UNIX)
    }

    fn read_mem_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>>;
    fn read_mem_cstr(&self, va: u64, max_len: usize) -> Option<String>;
    fn read_mem_u64(&self, va: u64) -> Option<u64>;
    fn write_mem_u64(&mut self, va: u64, val: u64) -> bool;
    fn copy_to_mem(&mut self, dst_va: u64, src: &[u8]) -> bool;
    fn copy_mem_from_va(&mut self, dst_va: u64, src_va: u64, len: usize) -> bool {
        let Some(bytes) = self.read_mem_bytes(src_va, len) else {
            return false;
        };
        self.copy_to_mem(dst_va, &bytes)
    }
    fn zero_mem(&mut self, dst_va: u64, len: usize) -> bool;
}

/// Real DinoForgeOS userspace backend backed by `runtime_syslib` syscalls.
pub struct SyslibBackend;

impl LiveBackend for SyslibBackend {
    fn open_and_read_header(&mut self, path: &str, max_bytes: usize) -> Result<(u32, Vec<u8>), isize> {
        let file = File::open(path)?;
        let mut buf = vec![0u8; max_bytes];
        let mut total = 0usize;
        while total < max_bytes {
            let chunk = (max_bytes - total).min(4096);
            match file.read(&mut buf[total..total + chunk], total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if total == 0 => {
                    return Err(e);
                }
                Err(_) => break,
            }
        }
        buf.truncate(total);
        let cap = file.cap().0;
        core::mem::forget(file);
        Ok((cap, buf))
    }

    fn map_file_segment(
        &mut self,
        file_cap: u32,
        file_offset: u64,
        len: u64,
        prot: u32,
        hint_va: u64,
    ) -> Result<u64, isize> {
        sys_proc::map_file_vmo(CapId(file_cap), file_offset, len, prot, hint_va)
            .map_err(|e| e as isize)
    }

    fn mmap_anon(&mut self, hint_va: u64, len: u64, prot: u32, flags: u32) -> Result<u64, isize> {
        sys_proc::mmap_anon(hint_va, len, prot, flags, 0, 0)
    }

    fn protect_va(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), isize> {
        sys_proc::vmo_protect_va(addr, len, prot)
    }

    fn set_tls_base(&mut self, tp: u64) -> Result<(), isize> {
        sys_proc::set_tls(tp)
    }

    fn tls_base(&self) -> u64 {
        sys_proc::get_tls()
    }

    fn tlsdesc_trampolines(&self) -> (u64, u64) {
        (
            TLSDESC_STATIC_FN.load(Ordering::Acquire),
            TLSDESC_DYNAMIC_FN.load(Ordering::Acquire),
        )
    }

    fn close_cap(&mut self, cap_id: u32) {
        let _ = unsafe {
            runtime_syslib::syscall6(
                runtime_abi::syscall::SyscallNr::FsClose,
                cap_id as u64,
                0,
                0,
                0,
                0,
                0,
            )
        };
    }

    fn cap_file_len(&mut self, file_cap: u32) -> Result<u64, isize> {
        let len = unsafe {
            runtime_syslib::syscall6(
                runtime_abi::syscall::SyscallNr::FsSeek,
                file_cap as u64,
                0,
                SEEK_END as u64,
                0,
                0,
                0,
            )
        };
        if len < 0 {
            return Err(len);
        }
        let _ = unsafe {
            runtime_syslib::syscall6(
                runtime_abi::syscall::SyscallNr::FsSeek,
                file_cap as u64,
                0,
                SEEK_SET as u64,
                0,
                0,
                0,
            )
        };
        Ok(len as u64)
    }

    fn read_cap_range(&mut self, file_cap: u32, offset: u64, out: &mut [u8]) -> Result<usize, isize> {
        const MAX_FS_CHUNK: usize = 32 * 1024;
        if out.is_empty() {
            return Ok(0);
        }
        // Note: kernel `handle_fs_read` treats `a3 == 0` as `use_cursor`, so seek to 0
        // explicitly whenever starting at offset 0.
        if offset == 0 {
            let s = unsafe {
                runtime_syslib::syscall6(
                    runtime_abi::syscall::SyscallNr::FsSeek,
                    file_cap as u64,
                    0,
                    SEEK_SET as u64,
                    0,
                    0,
                    0,
                )
            };
            if s < 0 {
                return Err(s);
            }
        }
        let mut total = 0usize;
        while total < out.len() {
            let cur_off = offset + total as u64;
            if cur_off == 0 && total > 0 {
                break;
            }
            let want = (out.len() - total).min(MAX_FS_CHUNK);
            let r = unsafe {
                runtime_syslib::syscall6(
                    runtime_abi::syscall::SyscallNr::FsRead,
                    file_cap as u64,
                    out[total..].as_mut_ptr() as u64,
                    want as u64,
                    cur_off,
                    0,
                    0,
                )
            };
            if r < 0 {
                return if total > 0 { Ok(total) } else { Err(r) };
            }
            let got = r as usize;
            if got == 0 {
                break;
            }
            total += got;
        }
        Ok(total)
    }

    fn read_optional_file(&mut self, path: &str) -> Option<Vec<u8>> {
        let file = File::open(path).ok()?;
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut off = 0u64;
        while off < 16 * 1024 * 1024 {
            match file.read(&mut chunk, off) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&chunk[..n]);
                    off += n as u64;
                }
                Err(_) => return None,
            }
        }
        Some(out)
    }

    fn query_sec_status_policy(&self) -> Option<(ElfVerifyPolicy, BootVerifyStatus)> {
        let st = sys_sec::status().ok()?;
        let policy = if (st.flags & SEC_STATUS_FLAG_BOOT_ENFORCING) != 0 {
            ElfVerifyPolicy::Enforcing
        } else if (st.flags & SEC_STATUS_FLAG_DEV_MODE_ACTIVE) != 0 {
            ElfVerifyPolicy::UnlockedDev
        } else {
            return None;
        };
        let status = if (st.flags & SEC_STATUS_FLAG_VERIFIED_BOOT) != 0 {
            BootVerifyStatus::Verified
        } else {
            BootVerifyStatus::UnlockedDev
        };
        Some((policy, status))
    }

    fn validity_clock(&self) -> ValidityClock {
        let secs = sys_proc::clock_now_ns() / 1_000_000_000;
        if secs >= DEFAULT_VALIDITY_FLOOR_UNIX {
            ValidityClock::UnixTime(secs)
        } else {
            ValidityClock::MonotonicFloor(DEFAULT_VALIDITY_FLOOR_UNIX)
        }
    }

    fn read_mem_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        if va == 0 {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        let slice = unsafe { core::slice::from_raw_parts(va as usize as *const u8, len) };
        Some(slice.to_vec())
    }

    fn read_mem_cstr(&self, va: u64, max_len: usize) -> Option<String> {
        if va == 0 {
            return None;
        }
        let ptr = va as usize as *const u8;
        let mut len = 0usize;
        while len < max_len {
            if unsafe { *ptr.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    fn read_mem_u64(&self, va: u64) -> Option<u64> {
        if va == 0 {
            return None;
        }
        Some(unsafe { core::ptr::read_unaligned(va as usize as *const u64) })
    }

    fn write_mem_u64(&mut self, va: u64, val: u64) -> bool {
        if va == 0 {
            return false;
        }
        unsafe { core::ptr::write_unaligned(va as usize as *mut u64, val) };
        true
    }

    fn copy_to_mem(&mut self, dst_va: u64, src: &[u8]) -> bool {
        if dst_va == 0 {
            return false;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst_va as usize as *mut u8, src.len());
        }
        true
    }

    fn copy_mem_from_va(&mut self, dst_va: u64, src_va: u64, len: usize) -> bool {
        if dst_va == 0 || src_va == 0 {
            return false;
        }
        if len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src_va as usize as *const u8,
                    dst_va as usize as *mut u8,
                    len,
                );
            }
        }
        true
    }

    fn zero_mem(&mut self, dst_va: u64, len: usize) -> bool {
        if dst_va == 0 {
            return false;
        }
        unsafe {
            core::ptr::write_bytes(dst_va as usize as *mut u8, 0, len);
        }
        true
    }
}
