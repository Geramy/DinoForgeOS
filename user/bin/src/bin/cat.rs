#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, File, exit, proc};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");
    let path = if raw.contains('\0') {
        let mut parts = raw.split('\0').filter(|s| !s.is_empty());
        match parts.next() {
            Some(first) if first == "cat" || first.ends_with("/cat") => parts.next().unwrap_or(""),
            Some(first) => first,
            None => "",
        }
    } else {
        let mut parts = raw.trim().split_whitespace();
        match parts.next() {
            Some(first) if first == "cat" || first.ends_with("/cat") => parts.next().unwrap_or(""),
            Some(first) => first,
            None => "",
        }
    };
    if path.is_empty() {
        let _ = writeln!(out, "usage: cat <file>");
        exit(1);
    }
    match File::open(path) {
        Ok(f) => {
            let mut buf = [0u8; 512];
            let mut off = 0u64;
            loop {
                match f.read(&mut buf, off) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                            let _ = write!(out, "{}", s);
                        }
                        off += n as u64;
                    }
                    Err(_) => break,
                }
            }
            let _ = writeln!(out);
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/cat {}: err {}", path, e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
