#![no_std]
#![no_main]

//! `/apps/auto/app` — Zero-Manifest Sandboxed App!
//!
//! Ships with **NO `manifest.toml`** and makes **NO manual `perm::request_*` calls**.
//! At `TaskSpawn`, the kernel's multi-arch ELF64 static analyzer (`elf_audit`) inspects the
//! compiled machine code + `.rodata` automatically, detects `gpu0` DMA usage, hard-blocks
//! unauthorized system paths (`config/security.toml`), and triggers automatic first-use user
//! consent sealed in Class-S encrypted `/data/services/userd/grants.db`!

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_abi::syscall::DMA_ACCESS_RW;
use runtime_syslib::{Console, File, Vmo, dev, dma::DmaMapping, exit, perm};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;

    // 1. Even with zero manifest, sensitive system paths MUST remain hard-blocked (`EPERM`)
    let blocked_cfg = matches!(File::open("config/security.toml"), Err(-1));

    // 2. Look up `gpu0` and attempt DMA WITHOUT a manifest or explicit `perm::request_device`!
    //    Static analysis detected `DmaMap` + `gpu0` in this binary -> triggers first-use consent!
    let gpu0 = match dev::lookup("gpu0") {
        Ok(id) => id,
        Err(e) => {
            let _ = writeln!(out, "[/apps/auto/app] dev::lookup(gpu0) err={}", e);
            exit(1);
        }
    };
    let vmo = match Vmo::create(4096) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(out, "[/apps/auto/app] Vmo::create err={}", e);
            exit(1);
        }
    };
    let auto_dma_ok = DmaMapping::map_vmo(&vmo, gpu0, DMA_ACCESS_RW).is_ok();
    let persisted_in_grants = perm::check_device("auto", gpu0);

    // 3. Uninstall revocation removes the auto-consented encrypted grant & blocks subsequent DMA!
    let revoked = perm::revoke_app("auto").is_ok();
    let denied_after_revoke = matches!(DmaMapping::map_vmo(&vmo, gpu0, DMA_ACCESS_RW), Err(-1));

    let _ = writeln!(
        out,
        "[/apps/auto/app] zero_manifest=true cfg_EPERM={} auto_consent_dma={} encrypted_grant={} revoke={} dma_after_revoke_EPERM={}",
        blocked_cfg, auto_dma_ok, persisted_in_grants, revoked, denied_after_revoke
    );
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
