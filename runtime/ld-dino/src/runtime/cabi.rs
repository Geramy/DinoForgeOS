use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};

use runtime_abi::syscall::Errno;
use runtime_syslib::proc as sys_proc;

use crate::auxv::SysvStackView;
use crate::elf64::Elf64Machine;
use crate::loader::TlsModuleMeta;

use super::backend::SyslibBackend;
use super::linker::LiveLinker;
use super::tls_cache::__LD_DINO_TLSDESC_CACHE;
use super::tls_ops::allocate_dynamic_tls_block_direct;
use super::types::{
    DlInfoC, DlIteratePhdrCallback, DlPhdrInfo, TlsDescDynamicArg, TlsIndex,
};

static GLOBAL_LOCK: AtomicBool = AtomicBool::new(false);
static mut GLOBAL_LINKER: Option<LiveLinker<SyslibBackend>> = None;

#[cold]
#[inline(never)]
unsafe fn init_global_linker_slot(slot: *mut Option<LiveLinker<SyslibBackend>>) {
    unsafe {
        *slot = Some(LiveLinker::new(SyslibBackend));
    }
}

#[inline]
fn with_global_linker<R>(f: impl FnOnce(&mut LiveLinker<SyslibBackend>) -> R) -> R {
    while GLOBAL_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let res = unsafe {
        let slot = &raw mut GLOBAL_LINKER;
        if (*slot).is_none() {
            init_global_linker_slot(slot);
        }
        f((*slot).as_mut().unwrap())
    };
    GLOBAL_LOCK.store(false, Ordering::Release);
    res
}

/// Entry routine invoked by `/lib/ld-dino.so`'s `_start` after capturing original SysV `sp`.
///
/// # Safety
/// Must be called exactly once at process startup with `sp` pointing to the SysV initial stack.
pub unsafe fn ld_dino_bootstrap_entry(sp: *const u64, machine: Elf64Machine) -> u64 {
    let raw = match unsafe { crate::auxv::parse_sysv_stack_raw(sp) } {
        Ok(r) => r,
        Err(_) => return Errno::Inval as isize as u64,
    };

    if raw.auxv.base != 0 {
        let _ = unsafe { crate::auxv::self_relocate_at_base(raw.auxv.base) };
    }

    let stack_view = unsafe { SysvStackView::from_raw(&raw) };
    let boot = with_global_linker(|linker| linker.bootstrap_from_stack(&stack_view, machine));
    match boot {
        Ok(res) => {
            for addr in res.preinit_addrs {
                let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
                f();
            }
            for addr in res.dso_init_addrs {
                let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
                f();
            }
            res.entry_va
        }
        Err(_) => 0,
    }
}

/// C-ABI `dlopen`.
///
/// # Safety
/// `filename`, if non-null, must point to a valid NUL-terminated UTF-8 string.
pub unsafe fn cabi_dlopen(filename: *const u8, flags: i32) -> *mut u8 {
    let name_opt = if filename.is_null() {
        None
    } else {
        let mut len = 0usize;
        while len < 1024 && unsafe { *filename.add(len) } != 0 {
            len += 1;
        }
        let s = core::str::from_utf8(unsafe { core::slice::from_raw_parts(filename, len) }).ok();
        match s {
            Some(v) => Some(String::from(v)),
            None => return core::ptr::null_mut(),
        }
    };
    let (handle, init_addrs) =
        with_global_linker(|l| l.c_dlopen_with_inits(name_opt.as_deref(), flags));
    for addr in init_addrs {
        let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
        f();
    }
    handle as *mut u8
}

/// C-ABI `dlsym`.
///
/// # Safety
/// `symbol` must point to a valid NUL-terminated UTF-8 string.
pub unsafe fn cabi_dlsym(handle: *mut u8, symbol: *const u8) -> *mut u8 {
    if symbol.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 1024 && unsafe { *symbol.add(len) } != 0 {
        len += 1;
    }
    let Ok(sym) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(symbol, len) }) else {
        return core::ptr::null_mut();
    };
    with_global_linker(|l| l.c_dlsym(handle as usize, sym)) as usize as *mut u8
}

pub fn cabi_dlclose(handle: *mut u8) -> i32 {
    with_global_linker(|l| l.c_dlclose(handle as usize))
}

pub fn cabi_dlerror() -> *const u8 {
    with_global_linker(|l| l.c_dlerror())
}

/// C-ABI `dladdr`.
///
/// # Safety
/// `info` must be a valid writable pointer to [`DlInfoC`].
pub unsafe fn cabi_dladdr(addr: *const u8, info: *mut DlInfoC) -> i32 {
    if info.is_null() {
        return 0;
    }
    match with_global_linker(|l| l.c_dladdr(addr as usize as u64)) {
        Some(res) => {
            unsafe { core::ptr::write_unaligned(info, res) };
            1
        }
        None => 0,
    }
}

#[derive(Debug, Clone, Copy)]
enum SlowDynTlsPlan {
    Static(i64),
    Cached(u64),
    NeedAlloc { tp: u64, meta: TlsModuleMeta },
    Missing,
}

#[inline(never)]
fn resolve_global_dynamic_tls_slow(mod_id: u64, tp_hint: u64) -> (u64, i64, bool) {
    let mut tp = tp_hint;
    let plan = with_global_linker(|l| {
        if tp == 0 {
            tp = l.tls_tp;
        }
        if l.is_static_tls_module(mod_id) {
            return match l.tls_module_meta(mod_id) {
                Some(m) => SlowDynTlsPlan::Static(m.static_tp_offset),
                None => SlowDynTlsPlan::Missing,
            };
        }
        if let Some(&existing) = l.dynamic_tls_blocks.get(&(tp, mod_id)) {
            return SlowDynTlsPlan::Cached(existing);
        }
        match l.tls_module_meta(mod_id) {
            Some(meta) => SlowDynTlsPlan::NeedAlloc { tp, meta },
            None => SlowDynTlsPlan::Missing,
        }
    });

    match plan {
        SlowDynTlsPlan::Static(off) => (0, off, true),
        SlowDynTlsPlan::Cached(block_va) => {
            let _ = __LD_DINO_TLSDESC_CACHE.insert(tp, mod_id, block_va);
            (block_va, tp as i64, false)
        }
        SlowDynTlsPlan::NeedAlloc { tp: eff_tp, meta } => {
            let block_va = allocate_dynamic_tls_block_direct(&mut SyslibBackend, meta);
            if block_va == 0 {
                return (0, 0, false);
            }
            if !__LD_DINO_TLSDESC_CACHE.insert(eff_tp, mod_id, block_va) {
                with_global_linker(|l| l.record_dynamic_tls_block(eff_tp, mod_id, block_va));
            }
            (block_va, eff_tp as i64, false)
        }
        SlowDynTlsPlan::Missing => (0, 0, false),
    }
}

/// C-ABI `__tls_get_addr`.
///
/// # Safety
/// `ti` must point to a valid `TlsIndex`.
pub unsafe fn cabi_tls_get_addr(ti: *const TlsIndex) -> *mut u8 {
    if ti.is_null() {
        return core::ptr::null_mut();
    }
    let idx = unsafe { core::ptr::read_unaligned(ti) };
    let mod_id = idx.ti_module as u64;
    let tp = sys_proc::get_tls();
    if let Some(block_va) = __LD_DINO_TLSDESC_CACHE.lookup(tp, mod_id) {
        return block_va.wrapping_add(idx.ti_offset as u64) as usize as *mut u8;
    }
    let (block_va, static_off_or_tp, is_static) = resolve_global_dynamic_tls_slow(mod_id, tp);
    if is_static {
        let eff_tp = if tp != 0 {
            tp
        } else {
            with_global_linker(|l| l.tls_tp)
        };
        if eff_tp == 0 {
            return core::ptr::null_mut();
        }
        return (eff_tp as i64)
            .wrapping_add(static_off_or_tp)
            .wrapping_add(idx.ti_offset as i64) as usize as *mut u8;
    }
    if block_va == 0 {
        return core::ptr::null_mut();
    }
    block_va.wrapping_add(idx.ti_offset as u64) as usize as *mut u8
}

/// C-ABI helper called by AArch64 `__ld_dino_tlsdesc_dynamic` slow-path.
///
/// # Safety
/// `arg` must be a valid pointer to a `TlsDescDynamicArg` entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cabi_tlsdesc_dynamic_resolve(arg: *const TlsDescDynamicArg) -> i64 {
    if arg.is_null() {
        return 0;
    }
    let desc = unsafe { core::ptr::read_unaligned(arg) };
    let tp = sys_proc::get_tls();
    if let Some(block_va) = __LD_DINO_TLSDESC_CACHE.lookup(tp, desc.mod_id) {
        return (block_va.wrapping_add(desc.offset) as i64).wrapping_sub(tp as i64);
    }
    let (block_va, static_off_or_tp, is_static) = resolve_global_dynamic_tls_slow(desc.mod_id, tp);
    if is_static {
        return static_off_or_tp.wrapping_add(desc.offset as i64);
    }
    if block_va == 0 {
        return 0;
    }
    let target_va = block_va.wrapping_add(desc.offset);
    target_va.wrapping_sub(static_off_or_tp as u64) as i64
}

/// C-ABI `dl_iterate_phdr` implementation.
///
/// # Safety
/// If `cb` is `Some(f)`, `f` must be valid to call with `(&DlPhdrInfo, size, data)`.
pub unsafe fn cabi_dl_iterate_phdr(cb: Option<DlIteratePhdrCallback>, data: *mut u8) -> i32 {
    let Some(callback) = cb else {
        return 0;
    };
    let snapshot = with_global_linker(|l| l.snapshot_phdr_entries());
    for entry in &snapshot {
        let info = DlPhdrInfo {
            dlpi_addr: entry.addr,
            dlpi_name: entry.name_cstr.as_ptr(),
            dlpi_phdr: entry.phdr as usize as *const u8,
            dlpi_phnum: entry.phnum,
            dlpi_adds: entry.adds,
            dlpi_subs: entry.subs,
            dlpi_tls_modid: entry.tls_modid,
            dlpi_tls_data: entry.tls_data as usize as *mut u8,
        };
        let rc = unsafe {
            callback(
                &info as *const DlPhdrInfo,
                core::mem::size_of::<DlPhdrInfo>(),
                data,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// C-ABI hook invoked by musl `libc_start_main_stage2()`.
pub extern "C" fn cabi_run_main_inits() {
    let addrs = with_global_linker(|l| l.take_main_inits());
    for addr in addrs {
        let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
        f();
    }
}
