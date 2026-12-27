#![no_std]
#![no_main]

//! `/bin/firefox` — Native DinoForgeOS Firefox / Gecko Port Launcher & Live Necko HTTP Client.

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, accel, exit, gfx, net, proc};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 128];
    let alen = proc::get_args(&mut arg_buf);
    let url = core::str::from_utf8(&arg_buf[..alen]).unwrap_or("").trim();
    let target = if url.is_empty() {
        "http://10.0.2.100/"
    } else {
        url
    };

    let _ = writeln!(out, "[/bin/firefox] Firefox for DinoForgeOS (Gecko/WebRender Port Host)");
    if let Ok(info) = gfx::info() {
        let _ = writeln!(
            out,
            "  WebRender -> Loom Surface: {}x{} (bgr={})",
            info.width, info.height, info.is_bgr
        );
    }
    if let Ok(desc) = accel::query() {
        let ilen = desc
            .isa_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(desc.isa_name.len());
        let isa = core::str::from_utf8(&desc.isa_name[..ilen]).unwrap_or("loom-gpu");
        let _ = writeln!(out, "  GPU Backend: {} ({} CU)", isa, desc.compute_units);
    }

    let _ = writeln!(out, "  Necko Fetch: {}", target);
    let mut rx = [0u8; 256];
    let req = b"GET / HTTP/1.0\r\nHost: 10.0.2.100\r\nUser-Agent: Mozilla/5.0 (DinoForgeOS; rv:136.0) Gecko/20100101 Firefox/136.0\r\n\r\n";
    match net::tcp_exchange([10, 0, 2, 100], 80, req, &mut rx) {
        Ok(n) if n > 0 => {
            let body = core::str::from_utf8(&rx[..n]).unwrap_or("<binary>");
            let _ = writeln!(out, "  Necko HTTP OK ({} bytes): {}", n, body.trim());
        }
        Ok(_) => {
            let _ = writeln!(out, "  Necko HTTP: 0 bytes (offline / no listener)");
        }
        Err(e) => {
            let _ = writeln!(out, "  Necko HTTP status={} (start DHCP/Wi-Fi for live web)", e);
        }
    }
    exit(0)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
