#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, accel, exit, proc};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let target = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();
    let target = if target.is_empty() { "hello.txt" } else { target };
    match accel::dma_file_to_gpu(target) {
        Ok(rep) => {
            let kind = match rep.path_kind {
                0 => "ZeroCopyUnified",
                1 => "PciePeerToPeer",
                _ => "StagedVmoDma",
            };
            let _ = writeln!(
                out,
                "[/bin/dma-gpu] {} -> GPU: path={} bytes={} iova=0x{:x} crc32c=0x{:08x}",
                target, kind, rep.bytes, rep.gpu_iova, rep.crc32c
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/dma-gpu {} failed: {}", target, e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
