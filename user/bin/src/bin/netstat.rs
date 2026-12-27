#![no_std]
#![no_main]

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, exit, net};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    match net::info() {
        Ok(st) => {
            let _ = writeln!(
                out,
                "[/bin/netstat] eth0 mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}({}Mbps) ip={}.{}.{}.{} gw={}.{}.{}.{} wifi7={}",
                st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5],
                st.link_up != 0, st.speed_mbps,
                st.ipv4[0], st.ipv4[1], st.ipv4[2], st.ipv4[3],
                st.gateway[0], st.gateway[1], st.gateway[2], st.gateway[3],
                st.wifi_connected != 0
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/netstat err: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
