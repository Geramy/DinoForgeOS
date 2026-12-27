#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, exit, net};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    match net::dhcp() {
        Ok(st) => {
            let _ = writeln!(
                out,
                "[/bin/dhcp] lease: ip={}.{}.{}.{} gw={}.{}.{}.{} (live 4-way DHCPv4)",
                st.ipv4[0], st.ipv4[1], st.ipv4[2], st.ipv4[3],
                st.gateway[0], st.gateway[1], st.gateway[2], st.gateway[3]
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/dhcp err: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
