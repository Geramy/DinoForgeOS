use runtime_abi::syscall::{CapId, NetStatus, SyscallNr, VppStatsAbi};

use crate::raw::syscall6;

/// Standard IP protocol numbers for `Socket::socket`.
pub const IPPROTO_TCP: u32 = 6;
pub const IPPROTO_UDP: u32 = 17;

/// Capability-backed BSD/TCP/UDP socket handle (automatically closed on `Drop`).
pub struct Socket {
    cap: CapId,
    closed: bool,
}

impl Socket {
    /// Creates a new capability socket (`proto = IPPROTO_TCP (6)` or `IPPROTO_UDP (17)`).
    pub fn socket(proto: u32) -> Result<Self, isize> {
        let r = unsafe { syscall6(SyscallNr::NetSocket, proto as u64, 0, 0, 0, 0, 0) };
        if r < 0 {
            Err(r)
        } else {
            Ok(Self {
                cap: CapId(r as u32),
                closed: false,
            })
        }
    }

    pub const fn cap(&self) -> CapId {
        self.cap
    }

    /// Binds the remote peer IPv4 address and port on this socket.
    pub fn connect(&self, dst_ip: [u8; 4], dst_port: u16) -> Result<(), isize> {
        let ip_u32 = u32::from_be_bytes(dst_ip) as u64;
        let r = unsafe {
            syscall6(
                SyscallNr::NetConnect,
                self.cap.0 as u64,
                ip_u32,
                dst_port as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(()) }
    }

    /// Transmits `data` over the connected socket.
    pub fn send(&self, data: &[u8]) -> Result<usize, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::NetSend,
                self.cap.0 as u64,
                data.as_ptr() as u64,
                data.len() as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// Receives incoming bytes from the connected socket into `out`.
    pub fn recv(&self, out: &mut [u8]) -> Result<usize, isize> {
        let r = unsafe {
            syscall6(
                SyscallNr::NetRecv,
                self.cap.0 as u64,
                out.as_mut_ptr() as u64,
                out.len() as u64,
                0,
                0,
                0,
            )
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// Explicitly closes this capability socket.
    pub fn close(mut self) -> Result<(), isize> {
        self.closed = true;
        let r = unsafe { syscall6(SyscallNr::NetClose, self.cap.0 as u64, 0, 0, 0, 0, 0) };
        if r < 0 { Err(r) } else { Ok(()) }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe {
                let _ = syscall6(SyscallNr::NetClose, self.cap.0 as u64, 0, 0, 0, 0, 0);
            }
        }
    }
}

/// Resolves an IPv4 A record for `hostname` via live kernel UDP DNS lookup (`SyscallNr::NetDnsLookup`).
pub fn dns_lookup(hostname: &str) -> Result<[u8; 4], isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::NetDnsLookup,
            hostname.as_ptr() as u64,
            hostname.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 {
        Err(r)
    } else {
        Ok((r as u32).to_be_bytes())
    }
}

pub fn info() -> Result<NetStatus, isize> {
    let mut st = NetStatus {
        mac: [0; 6],
        link_up: 0,
        wifi_connected: 0,
        speed_mbps: 0,
        ipv4: [0; 4],
        gateway: [0; 4],
        offloads: 0,
    };
    let r =
        unsafe { syscall6(SyscallNr::NetInfo, &mut st as *mut NetStatus as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(st) }
}

pub fn dhcp() -> Result<NetStatus, isize> {
    let mut st = NetStatus {
        mac: [0; 6],
        link_up: 0,
        wifi_connected: 0,
        speed_mbps: 0,
        ipv4: [0; 4],
        gateway: [0; 4],
        offloads: 0,
    };
    let r =
        unsafe { syscall6(SyscallNr::NetDhcp, &mut st as *mut NetStatus as u64, 0, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(st) }
}

pub fn ping(dst_ip: [u8; 4], seq: u16) -> Result<usize, isize> {
    let ip_u32 = u32::from_be_bytes(dst_ip) as u64;
    let r = unsafe { syscall6(SyscallNr::NetPing, ip_u32, seq as u64, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub fn vpp_stats() -> Result<VppStatsAbi, isize> {
    let mut st = VppStatsAbi {
        total_packets: 0,
        routed_pool: 0,
        dropped_l7: 0,
        rate_limited: 0,
        short_messages: 0,
        rewritten_fields: 0,
    };
    let r = unsafe {
        syscall6(
            SyscallNr::VppStats,
            &mut st as *mut VppStatsAbi as u64,
            0,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(st) }
}

/// Performs a live RFC 9293 TCP connect -> send -> recv -> close exchange over the NIC.
pub fn tcp_exchange(
    dst_ip: [u8; 4],
    dst_port: u16,
    tx: &[u8],
    rx_out: &mut [u8],
) -> Result<usize, isize> {
    let ip_u32 = u32::from_be_bytes(dst_ip) as u64;
    let r = unsafe {
        syscall6(
            SyscallNr::NetTcpExchange,
            ip_u32,
            dst_port as u64,
            tx.as_ptr() as u64,
            tx.len() as u64,
            rx_out.as_mut_ptr() as u64,
            rx_out.len() as u64,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}
