use alloc::string::String;
use alloc::vec::Vec;

use crate::elf64::ELF64_PHDR_SIZE;

// SysV ELF64 auxiliary vector keys (matching `kernel_core::user_elf`).
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_RANDOM: u64 = 25;
pub const AT_EXECFN: u64 = 31;
pub const AT_DINO_BOOT_CAP: u64 = 0x4449_4e4f;
pub const AT_DINO_TRUST_TIER: u64 = runtime_abi::elf_sig::AT_DINO_TRUST_TIER;
pub const AT_DINO_VERIFY_POLICY: u64 = runtime_abi::elf_sig::AT_DINO_VERIFY_POLICY;
pub const AT_DINO_BOOT_STATUS: u64 = runtime_abi::elf_sig::AT_DINO_BOOT_STATUS;

/// Errors encountered while parsing the SysV initial stack or `auxv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxvError {
    NullStackPointer,
    MisalignedStack,
    TooManyArguments,
    InvalidPhentSize(u64),
    MissingEntry,
}

/// Parsed SysV auxiliary vector values (`auxv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxvInfo {
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub pagesz: u64,
    pub base: u64,
    pub flags: u64,
    pub entry: u64,
    pub uid: u64,
    pub euid: u64,
    pub gid: u64,
    pub egid: u64,
    pub random_ptr: u64,
    pub execfn_ptr: u64,
    pub dino_boot_cap: u64,
    pub dino_trust_tier: Option<u8>,
    pub dino_verify_policy: Option<u8>,
    pub dino_boot_status: Option<u8>,
}

impl Default for AuxvInfo {
    fn default() -> Self {
        Self {
            phdr: 0,
            phent: ELF64_PHDR_SIZE as u64,
            phnum: 0,
            pagesz: 4096,
            base: 0,
            flags: 0,
            entry: 0,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            random_ptr: 0,
            execfn_ptr: 0,
            dino_boot_cap: 0,
            dino_trust_tier: None,
            dino_verify_policy: None,
            dino_boot_status: None,
        }
    }
}

/// Zero-allocation SysV initial stack summary safe to construct before `ld-dino` self-relocates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSysvStack {
    pub sp: u64,
    pub argc: u64,
    pub argv_ptr: *const u64,
    pub envp_ptr: *const u64,
    pub envc: usize,
    pub auxv: AuxvInfo,
}

/// Parses `[argc] [argv..., 0] [envp..., 0] [(a_type, a_val)..., (AT_NULL, 0)]` from `sp`
/// with ZERO heap allocations (safe prior to self-relocation and global allocator setup).
///
/// # Safety
/// `sp` must point to a valid, 8-byte-aligned SysV initial user stack buffer.
pub unsafe fn parse_sysv_stack_raw(sp: *const u64) -> Result<RawSysvStack, AuxvError> {
    if sp.is_null() {
        return Err(AuxvError::NullStackPointer);
    }
    let sp_addr = sp as usize as u64;
    if (sp_addr & 7) != 0 {
        return Err(AuxvError::MisalignedStack);
    }

    let argc = unsafe { *sp };
    if argc > 4096 {
        return Err(AuxvError::TooManyArguments);
    }

    let argv_ptr = unsafe { sp.add(1) };
    let mut cursor = unsafe { argv_ptr.add(argc as usize) };
    if unsafe { *cursor } == 0 {
        cursor = unsafe { cursor.add(1) };
    } else {
        let mut guard = 0usize;
        while unsafe { *cursor } != 0 {
            cursor = unsafe { cursor.add(1) };
            guard += 1;
            if guard > 4096 {
                return Err(AuxvError::TooManyArguments);
            }
        }
        cursor = unsafe { cursor.add(1) };
    }

    let envp_ptr = cursor;
    let mut envc = 0usize;
    while unsafe { *cursor } != 0 {
        envc += 1;
        cursor = unsafe { cursor.add(1) };
        if envc > 4096 {
            return Err(AuxvError::TooManyArguments);
        }
    }
    cursor = unsafe { cursor.add(1) };

    let mut auxv = AuxvInfo::default();
    for _ in 0..256 {
        let a_type = unsafe { *cursor };
        let a_val = unsafe { *cursor.add(1) };
        cursor = unsafe { cursor.add(2) };
        if a_type == AT_NULL {
            break;
        }
        match a_type {
            AT_PHDR => auxv.phdr = a_val,
            AT_PHENT => auxv.phent = a_val,
            AT_PHNUM => auxv.phnum = a_val,
            AT_PAGESZ => {
                if a_val != 0 {
                    auxv.pagesz = a_val;
                }
            }
            AT_BASE => auxv.base = a_val,
            AT_FLAGS => auxv.flags = a_val,
            AT_ENTRY => auxv.entry = a_val,
            AT_UID => auxv.uid = a_val,
            AT_EUID => auxv.euid = a_val,
            AT_GID => auxv.gid = a_val,
            AT_EGID => auxv.egid = a_val,
            AT_RANDOM => auxv.random_ptr = a_val,
            AT_EXECFN => auxv.execfn_ptr = a_val,
            AT_DINO_BOOT_CAP => auxv.dino_boot_cap = a_val,
            AT_DINO_TRUST_TIER => auxv.dino_trust_tier = u8::try_from(a_val).ok(),
            AT_DINO_VERIFY_POLICY => auxv.dino_verify_policy = u8::try_from(a_val).ok(),
            AT_DINO_BOOT_STATUS => auxv.dino_boot_status = u8::try_from(a_val).ok(),
            _ => {}
        }
    }

    if auxv.phdr != 0 && auxv.phent != 0 && auxv.phent < ELF64_PHDR_SIZE as u64 {
        return Err(AuxvError::InvalidPhentSize(auxv.phent));
    }

    Ok(RawSysvStack {
        sp: sp_addr,
        argc,
        argv_ptr,
        envp_ptr,
        envc,
        auxv,
    })
}

/// Owned, heap-backed view of the parsed SysV stack (`argv`, `envp`, `AT_EXECFN`, `auxv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysvStackView {
    pub sp: u64,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
    pub execfn: Option<String>,
    pub auxv: AuxvInfo,
}

impl SysvStackView {
    /// Converts a [`RawSysvStack`] into an owned [`SysvStackView`] once heap allocation is active.
    ///
    /// # Safety
    /// All string pointers in `argv`, `envp`, and `AT_EXECFN` must point to valid NUL-terminated
    /// UTF-8 C strings in the current address space.
    pub unsafe fn from_raw(raw: &RawSysvStack) -> Self {
        let mut argv = Vec::with_capacity(raw.argc as usize);
        for i in 0..(raw.argc as usize) {
            let p = unsafe { *raw.argv_ptr.add(i) } as *const u8;
            if let Some(s) = unsafe { cstr_ptr_to_string(p) } {
                argv.push(s);
            }
        }
        let mut envp = Vec::with_capacity(raw.envc);
        for i in 0..raw.envc {
            let p = unsafe { *raw.envp_ptr.add(i) } as *const u8;
            if let Some(s) = unsafe { cstr_ptr_to_string(p) } {
                envp.push(s);
            }
        }
        let execfn = if raw.auxv.execfn_ptr != 0 {
            unsafe { cstr_ptr_to_string(raw.auxv.execfn_ptr as *const u8) }
        } else {
            None
        };
        Self {
            sp: raw.sp,
            argv,
            envp,
            execfn,
            auxv: raw.auxv,
        }
    }

    /// Returns the `LD_LIBRARY_PATH` environment variable value, if set.
    pub fn ld_library_path(&self) -> Option<&str> {
        self.envp
            .iter()
            .find_map(|entry| entry.strip_prefix("LD_LIBRARY_PATH="))
    }
}

unsafe fn cstr_ptr_to_string(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 4096 {
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    Some(String::from(core::str::from_utf8(bytes).unwrap_or("")))
}
