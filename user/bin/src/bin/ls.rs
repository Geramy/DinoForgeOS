#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, exit, fs};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut buf = [0u8; 2048];
    match fs::list(&mut buf) {
        Ok(n) => {
            if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                for line in s.lines() {
                    let _ = write!(out, "  {}", line);
                }
                let _ = writeln!(out);
            }
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/ls error: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
