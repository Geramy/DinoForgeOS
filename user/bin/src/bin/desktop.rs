#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_abi::syscall::LoomGfxCmd;
use runtime_loom_gfx::{DirectScanoutChip, LoomDesktopEngine};
use runtime_syslib::{Console, exit, gfx};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let info = match gfx::info() {
        Ok(i) => i,
        Err(e) => {
            let _ = writeln!(out, "/bin/desktop gfx::info err: {}", e);
            exit(1);
        }
    };
    let mut cmds = [LoomGfxCmd::empty(); 8];
    let n = LoomDesktopEngine::<DirectScanoutChip>::build_desktop_scene(
        info.width.max(320),
        info.height.max(200),
        &mut cmds,
    );
    match gfx::submit(&cmds[..n]) {
        Ok(drawn) => {
            let backend = match info.backend_kind {
                1 => "AppleM5Agx",
                2 => "AmdHsa",
                _ => "DirectScanout",
            };
            let _ = writeln!(
                out,
                "[/bin/desktop] Loom compositor presented {} hw-buffer passes ({}x{}, backend={}, fb=0x{:x})",
                drawn, info.width, info.height, backend, info.fb_phys
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/desktop submit err: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
