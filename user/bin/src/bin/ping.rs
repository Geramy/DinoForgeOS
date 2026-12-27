#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, exit, net, proc};

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut i = 0usize;
    for part in s.split('.') {
        if i >= 4 {
            return None;
        }
        ip[i] = part.parse::<u8>().ok()?;
        i += 1;
    }
    if i == 4 { Some(ip) } else { None }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let arg = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();
    let dst = parse_ipv4(arg).unwrap_or([10, 0, 2, 2]);
    match net::ping(dst, 1) {
        Ok(bytes) => {
            let _ = writeln!(
                out,
                "[/bin/ping] icmp echo reply <- {}.{}.{}.{} seq=1 bytes={}B (live wire)",
                dst[0], dst[1], dst[2], dst[3], bytes
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/ping err: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
