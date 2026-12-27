use runtime_abi::syscall::{
    CapId, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_TRUNC, FS_OPEN_WRITE, FileStat, SyscallNr,
};

use crate::raw::syscall6;

/// RAII `DinoFS` file handle (automatically closes capability on `Drop`).
pub struct File {
    cap: CapId,
}

impl File {
    pub fn open(path: &str) -> Result<Self, isize> {
        Self::open_flags(path, FS_OPEN_READ)
    }

    pub fn create(path: &str) -> Result<Self, isize> {
        Self::open_flags(
            path,
            FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        )
    }

    pub fn open_flags(path: &str, flags: u64) -> Result<Self, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FsOpen,
                path.as_ptr() as u64,
                path.len() as u64,
                flags,
                0,
                0,
                0,
            )
        };
        if r < 0 {
            Err(r)
        } else {
            Ok(Self { cap: CapId(r as u32) })
        }
    }

    pub fn read(&self, out: &mut [u8], offset: u64) -> Result<usize, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FsRead,
                self.cap.0 as u64,
                out.as_mut_ptr() as u64,
                out.len() as u64,
                offset,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::FsWrite,
                self.cap.0 as u64,
                data.as_ptr() as u64,
                data.len() as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe {
            let _ = syscall6(SyscallNr::FsClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
        }
    }
}

pub fn stat(path: &str) -> Result<FileStat, isize> {
    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    let r = unsafe {
        syscall6(
            SyscallNr::FsStat,
            path.as_ptr() as u64,
            path.len() as u64,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(st) }
}

pub fn list(out: &mut [u8]) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsList,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub fn mkdir(path: &str) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsMkdir,
            path.as_ptr() as u64,
            path.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

pub fn unlink(path: &str) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsUnlink,
            path.as_ptr() as u64,
            path.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

pub fn rename(old_path: &str, new_path: &str) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsRename,
            old_path.as_ptr() as u64,
            old_path.len() as u64,
            new_path.as_ptr() as u64,
            new_path.len() as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// O(1) APFS-style zero-copy CoW file clone on DinoFS v1.
pub fn clone_file(src: &str, dst: &str) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsClone,
            src.as_ptr() as u64,
            src.len() as u64,
            dst.as_ptr() as u64,
            dst.len() as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Creates a lightweight CoW snapshot entry in the DinoFS v1 superblock.
pub fn snapshot(name: &str) -> Result<u64, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::FsSnapshot,
            name.as_ptr() as u64,
            name.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as u64) }
}
