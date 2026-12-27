#![no_std]
#![no_main]

//! `/apps/demo/app` — Sandboxed User App demonstrating:
//! 1. Kernel `SandboxContext` enforcement from `/apps/demo/manifest.toml` (denies reading
//!    `/config/security.toml` and blocks `gpu0` DMA before permission).
//! 2. First-use user-consent Permission Request API (`perm::request_device`) persisted in
//!    Class-S encrypted `/data/services/userd/grants.db`, unlocking `gpu0` DMA live.
//! 3. Uninstall Permission Revocation (`perm::revoke_app`) immediately stripping the grant
//!    from encrypted storage and the active sandbox (`gpu0` DMA denied again).
//! 4. DinoFS v1 (`mkdir`, O(1) CoW `clone_file`, `snapshot`, `rename`, `unlink`) + per-thread TLS.

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_abi::syscall::DMA_ACCESS_RW;
use runtime_syslib::{Console, File, Vmo, dev, dma::DmaMapping, exit, fs, perm, proc};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;

    // 1. Sandbox MUST block reading outside `apps/demo/` (e.g. `config/security.toml`)
    let blocked_cfg = matches!(File::open("config/security.toml"), Err(-1));

    // 2. Sandbox MUST block accessing `gpu0` DMA before user grants permission
    let gpu0 = match dev::lookup("gpu0") {
        Ok(id) => id,
        Err(e) => {
            let _ = writeln!(out, "[/apps/demo/app] dev::lookup(gpu0) err={}", e);
            exit(1);
        }
    };
    let vmo = match Vmo::create(4096) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(out, "[/apps/demo/app] Vmo::create err={}", e);
            exit(1);
        }
    };
    let dma_denied_before = matches!(DmaMapping::map_vmo(&vmo, gpu0, DMA_ACCESS_RW), Err(-1));

    // 3. First-use Permission Request -> user consent stored in Class-S encrypted grants.db!
    let granted = perm::request_device("demo", gpu0).unwrap_or(false);
    let check_after_grant = perm::check_device("demo", gpu0);
    let dma_allowed_after = DmaMapping::map_vmo(&vmo, gpu0, DMA_ACCESS_RW).is_ok();

    // 4. Uninstall Revocation -> deletes all encrypted grants for "demo" & revokes sandbox immediately!
    let revoked = perm::revoke_app("demo").is_ok();
    let check_after_revoke = perm::check_device("demo", gpu0);
    let dma_denied_after_revoke = matches!(DmaMapping::map_vmo(&vmo, gpu0, DMA_ACCESS_RW), Err(-1));

    // 5. DinoFS v1 inside sandboxed `apps/demo/` (mkdir, CoW clone, snapshot, rename, unlink)
    let _ = fs::mkdir("apps/demo/work");
    let wrote = File::create("apps/demo/work/src.txt")
        .and_then(|f| f.write(b"DinoFS v1 CoW + AEAD"))
        .is_ok();
    let cloned = fs::clone_file("apps/demo/work/src.txt", "apps/demo/work/dup.txt").is_ok();
    let mut rbuf = [0u8; 32];
    let clone_read_ok = File::open("apps/demo/work/dup.txt")
        .and_then(|f| f.read(&mut rbuf, 0))
        .is_ok_and(|n| &rbuf[..n] == b"DinoFS v1 CoW + AEAD");
    let snap_gen = fs::snapshot("demo-snap-v1").unwrap_or(0);
    let renamed = fs::rename("apps/demo/work/dup.txt", "apps/demo/work/ren.txt").is_ok();
    let unlinked = fs::unlink("apps/demo/work/ren.txt").is_ok();

    // 6. Per-thread TLS register round-trip (`IA32_FS_BASE` / `TPIDR_EL0` / `tp`)
    let tls_val = 0x0000_0000_2026_D140u64;
    let tls_ok = proc::set_tls(tls_val).is_ok() && proc::get_tls() == tls_val;

    let _ = writeln!(
        out,
        "[/apps/demo/app] sandbox_cfg_EPERM={} dma_before_EPERM={} perm_grant={}({}) dma_after_OK={} revoke={}({}) dma_revoked_EPERM={} dinofs_v1(cow={},snap={},ren={},rm={}) tls={}",
        blocked_cfg,
        dma_denied_before,
        granted,
        check_after_grant,
        dma_allowed_after,
        revoked,
        !check_after_revoke,
        dma_denied_after_revoke,
        wrote && cloned && clone_read_ok,
        snap_gen > 0,
        renamed,
        unlinked,
        tls_ok,
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
