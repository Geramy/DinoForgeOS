use core::fmt::Write;
use runtime_abi::sysconfig::{SYSCONFIG_MAGIC, SysConfigBlob};
use runtime_abi::syscall::{
    Errno, PERM_KIND_SYSCONFIG, PendingConsentAbi, SYSCONFIG_STATUS_BOOT_LKG_FALLBACK,
    SysConfigQueryInfo, SyscallNr,
};
use runtime_syslib::{Console, File, syscall6};

fn sys_query(info: &mut SysConfigQueryInfo) -> isize {
    unsafe {
        syscall6(
            SyscallNr::SysConfigQuery,
            (info as *mut SysConfigQueryInfo) as u64,
            0,
            0,
            0,
            0,
            0,
        )
    }
}

fn sys_apply(blob: &SysConfigBlob, info: &mut SysConfigQueryInfo) -> isize {
    unsafe {
        syscall6(
            SyscallNr::SysConfigApply,
            (blob as *const SysConfigBlob) as u64,
            core::mem::size_of::<SysConfigBlob>() as u64,
            (info as *mut SysConfigQueryInfo) as u64,
            0,
            0,
            0,
        )
    }
}

fn perm_poll(pending: &mut PendingConsentAbi) -> isize {
    unsafe {
        syscall6(
            SyscallNr::PermPollPending,
            (pending as *mut PendingConsentAbi) as u64,
            0,
            0,
            0,
            0,
            0,
        )
    }
}

fn perm_decide(req_id: u32, allow: bool) -> isize {
    unsafe {
        syscall6(
            SyscallNr::PermDecide,
            req_id as u64,
            u64::from(allow),
            0,
            0,
            0,
            0,
        )
    }
}

fn load_staged_blob(path: &str) -> Result<SysConfigBlob, &'static str> {
    let f = File::open(path).map_err(|_| "open staged sysconfig.bin failed")?;
    let mut raw = [0u8; 4096];
    let n = f.read(&mut raw, 0).map_err(|_| "read staged sysconfig.bin failed")?;
    let need = core::mem::size_of::<SysConfigBlob>();
    if n < need {
        return Err("staged sysconfig.bin shorter than SysConfigBlob");
    }
    let mut uninit = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
    unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), uninit.as_mut_ptr() as *mut u8, need);
        Ok(uninit.assume_init())
    }
}

pub fn run_sysconfig_e2e() -> bool {
    let mut out = Console;

    // 1. Initial R-- SysConfigQuery
    let mut q0 = SysConfigQueryInfo::empty();
    let rc_q0 = sys_query(&mut q0);
    if rc_q0 != 0 || q0.user_ro_va == 0 || q0.kernel_ro_va == 0 || q0.vmo_cap_id == 0 {
        let _ = writeln!(
            out,
            "[sysconfig-e2e] FAIL initial SysConfigQuery rc={} user_ro=0x{:x} kern_ro=0x{:x} cap={}",
            rc_q0, q0.user_ro_va, q0.kernel_ro_va, q0.vmo_cap_id
        );
        return false;
    }
    let boot_blob = unsafe { core::ptr::read_unaligned(q0.user_ro_va as *const SysConfigBlob) };
    if boot_blob.header.magic != SYSCONFIG_MAGIC {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL bad boot SysConfig magic");
        return false;
    }
    let _ = writeln!(
        out,
        "[sysconfig-e2e] step1 initial R-- query: gen={} epoch={} max_sockets={} lkg_fallback={} user_ro_va=0x{:x} cap={}",
        q0.generation,
        q0.rcu_epoch,
        boot_blob.net.max_sockets,
        (q0.flags & SYSCONFIG_STATUS_BOOT_LKG_FALLBACK) != 0,
        q0.user_ro_va,
        q0.vmo_cap_id
    );

    // 2. Load dinocfgc-compiled /etc/dinoforge/sysconfig.bin (net.max_sockets=512, gen=2, Ed25519-signed)
    let tuned = match load_staged_blob("/etc/dinoforge/sysconfig.bin") {
        Ok(b) => b,
        Err(msg) => {
            let _ = writeln!(out, "[sysconfig-e2e] FAIL load /etc/dinoforge/sysconfig.bin: {}", msg);
            return false;
        }
    };
    let _ = writeln!(
        out,
        "[sysconfig-e2e] step2 loaded /etc/dinoforge/sysconfig.bin: gen={} max_sockets={} est_ram={}B",
        tuned.header.generation, tuned.net.max_sockets, tuned.header.estimated_ram_bytes
    );

    // 3. First SysConfigApply MUST NOT auto-approve -> returns -EAGAIN (-11) and queues PendingConsentQueue
    let mut apply_info = SysConfigQueryInfo::empty();
    let rc_first = sys_apply(&tuned, &mut apply_info);
    if rc_first != Errno::Again as isize {
        let _ = writeln!(
            out,
            "[sysconfig-e2e] FAIL expected -EAGAIN ({}) on unconsented SysConfigApply, got {}",
            Errno::Again as isize, rc_first
        );
        return false;
    }
    let _ = writeln!(
        out,
        "[sysconfig-e2e] step3 unconsented SysConfigApply returned {} (EAGAIN -> PendingConsentQueue)",
        rc_first
    );

    // 4. Poll PendingConsentQueue and explicitly approve PERM_KIND_SYSCONFIG
    let mut pending = PendingConsentAbi::empty();
    let polled = perm_poll(&mut pending);
    if polled != 1 || pending.perm_kind != PERM_KIND_SYSCONFIG || pending.arg0 != tuned.header.generation {
        let _ = writeln!(
            out,
            "[sysconfig-e2e] FAIL PermPollPending polled={} kind={} arg0={}",
            polled, pending.perm_kind, pending.arg0
        );
        return false;
    }
    let dec = perm_decide(pending.req_id, true);
    if dec != 1 {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL PermDecide rc={}", dec);
        return false;
    }
    let _ = writeln!(
        out,
        "[sysconfig-e2e] step4 PendingConsentQueue req_id={} kind={} arg0={} -> explicitly approved",
        pending.req_id, pending.perm_kind, pending.arg0
    );

    // 5. Retry SysConfigApply -> live RCU swap + hardware R-- VMO update
    let rc_retry = sys_apply(&tuned, &mut apply_info);
    if rc_retry < 0 {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL consented SysConfigApply rc={}", rc_retry);
        return false;
    }
    let mut q1 = SysConfigQueryInfo::empty();
    if sys_query(&mut q1) != 0 || q1.user_ro_va == 0 {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL post-apply SysConfigQuery");
        return false;
    }
    let live_blob = unsafe { core::ptr::read_unaligned(q1.user_ro_va as *const SysConfigBlob) };
    if live_blob.net.max_sockets != tuned.net.max_sockets || live_blob.header.generation != tuned.header.generation {
        let _ = writeln!(
            out,
            "[sysconfig-e2e] FAIL live R-- page mismatch: got gen={} max_sockets={}",
            live_blob.header.generation, live_blob.net.max_sockets
        );
        return false;
    }
    let _ = writeln!(
        out,
        "[sysconfig-e2e] step5 live R-- update OK: rc={} gen={} epoch={} max_sockets={} user_ro_va=0x{:x} kernel_ro_va=0x{:x}",
        rc_retry,
        q1.generation,
        q1.rcu_epoch,
        live_blob.net.max_sockets,
        q1.user_ro_va,
        q1.kernel_ro_va
    );

    // 6. Security, Bounds, RAM Oversubscription, and Anti-Rollback rejections
    let mut oob = tuned;
    oob.header.generation = tuned.header.generation + 1;
    oob.net.max_sockets = 4;
    let mut err_info = SysConfigQueryInfo::empty();
    let rc_oob = sys_apply(&oob, &mut err_info);
    if rc_oob != Errno::Inval as isize {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL expected -EINVAL (-22) for OOB max_sockets=4, got {}", rc_oob);
        return false;
    }

    let mut ram_over = tuned;
    ram_over.header.generation = tuned.header.generation + 1;
    ram_over.fs.page_cache_mb = 1536;
    ram_over.seal_payload_sha256();
    ram_over.header.min_ram_bytes = ram_over.header.estimated_ram_bytes;
    let rc_ram = sys_apply(&ram_over, &mut err_info);
    if rc_ram != Errno::NoMem as isize {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL expected -ENOMEM (-12) for RAM oversubscription, got {}", rc_ram);
        return false;
    }

    let mut downgrade = tuned;
    downgrade.header.generation = tuned.header.generation + 1;
    downgrade.security.enforce_wx = 0;
    downgrade.seal_payload_sha256();
    let rc_sec = sys_apply(&downgrade, &mut err_info);
    if rc_sec != Errno::Perm as isize {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL expected -EPERM (-1) for security downgrade, got {}", rc_sec);
        return false;
    }

    let rc_rb = sys_apply(&boot_blob, &mut err_info);
    if rc_rb != Errno::Perm as isize {
        let _ = writeln!(out, "[sysconfig-e2e] FAIL expected -EPERM (-1) for generation rollback, got {}", rc_rb);
        return false;
    }

    let _ = writeln!(
        out,
        "[sysconfig-e2e] step6 rejections OK: oob={} ram_over={} sec_downgrade={} rollback={}",
        rc_oob, rc_ram, rc_sec, rc_rb
    );
    let _ = writeln!(out, "[sysconfig-e2e] ALL_LIVE_SYSCONFIG_TESTS_PASSED");
    true
}
