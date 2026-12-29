//! Free-standing network status, DNS/DHCP/ICMP/TCP, and BSD/UNIX socket syscalls.

use runtime_abi::syscall::{CapId, NetStatus, SocketMsgDesc, SyscallNr, VppStatsAbi};

use crate::raw::syscall6;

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

/// Creates a connected pair of sockets (`AF_UNIX` `SOCK_STREAM` / `SOCK_SEQPACKET`) via
/// `SyscallNr::SocketPair` (`114`).
pub fn socketpair(domain: u32, sock_type: u32, protocol: u32) -> Result<(CapId, CapId), isize> {
    let mut fds = [0u32; 2];
    let r = unsafe {
        syscall6(
            SyscallNr::SocketPair,
            domain as u64,
            sock_type as u64,
            protocol as u64,
            fds.as_mut_ptr() as u64,
            0,
            0,
        )
    };
    if r < 0 {
        Err(r)
    } else {
        Ok((CapId(fds[0]), CapId(fds[1])))
    }
}

/// Sends a message and optional `SCM_RIGHTS` capabilities via `SyscallNr::SocketSendMsg` (`115`).
pub fn sendmsg(fd: CapId, msg: &SocketMsgDesc, flags: u32) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketSendMsg,
            fd.0 as u64,
            msg as *const SocketMsgDesc as u64,
            flags as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

/// Receives a message and optional `SCM_RIGHTS` capabilities via `SyscallNr::SocketRecvMsg` (`116`).
pub fn recvmsg(fd: CapId, msg: &mut SocketMsgDesc, flags: u32) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketRecvMsg,
            fd.0 as u64,
            msg as *mut SocketMsgDesc as u64,
            flags as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

/// Binds a socket descriptor to `addr` via `SyscallNr::SocketBind` (`117`).
pub fn bind(fd: CapId, addr: &[u8]) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketBind,
            fd.0 as u64,
            addr.as_ptr() as u64,
            addr.len() as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Marks a bound socket descriptor as listening via `SyscallNr::SocketListen` (`118`).
pub fn listen(fd: CapId, backlog: u32) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketListen,
            fd.0 as u64,
            backlog as u64,
            0,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Accepts an incoming connection via `SyscallNr::SocketAccept` (`119`).
pub fn accept(
    fd: CapId,
    addr_out: Option<&mut [u8]>,
    len_inout: Option<&mut u32>,
    flags: u32,
) -> Result<CapId, isize> {
    let addr_ptr = addr_out.map_or(0u64, |b| b.as_mut_ptr() as u64);
    let len_ptr = len_inout.map_or(0u64, |l| l as *mut u32 as u64);
    let r = unsafe {
        syscall6(
            SyscallNr::SocketAccept,
            fd.0 as u64,
            addr_ptr,
            len_ptr,
            flags as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

/// Sets a socket option via `SyscallNr::SocketSetOpt` (`120`).
pub fn setsockopt(fd: CapId, level: u32, optname: u32, optval: &[u8]) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketSetOpt,
            fd.0 as u64,
            level as u64,
            optname as u64,
            optval.as_ptr() as u64,
            optval.len() as u64,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}

/// Queries the local (`peer == false`) or remote (`peer == true`) socket address via
/// `SyscallNr::SocketGetSockName` (`124`).
pub fn getsockname(
    fd: CapId,
    peer: bool,
    addr_out: &mut [u8],
    len_inout: &mut u32,
) -> Result<(), isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::SocketGetSockName,
            fd.0 as u64,
            peer as u64,
            addr_out.as_mut_ptr() as u64,
            len_inout as *mut u32 as u64,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(()) }
}
