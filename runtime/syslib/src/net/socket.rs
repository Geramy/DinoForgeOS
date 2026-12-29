//! Capability-backed BSD/TCP/UDP/UNIX `Socket` handle and `IoVec` ABI.

use runtime_abi::syscall::{CapId, SyscallNr};
pub use runtime_abi::syscall::{
    AF_INET, AF_UNIX, MAX_SCM_RIGHTS, SCM_RIGHTS, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SocketMsgDesc,
};

use super::ops::{accept, bind, getsockname, listen, recvmsg, sendmsg, setsockopt};
use crate::raw::syscall6;

/// Standard scatter/gather `iovec` descriptor referenced by `SocketMsgDesc::iov_ptr`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoVec {
    pub base: u64,
    pub len: usize,
}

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

    pub const fn from_raw(cap: CapId) -> Self {
        Self { cap, closed: false }
    }

    pub const fn cap(&self) -> CapId {
        self.cap
    }

    /// Binds this socket to a local address (`AF_UNIX` path or `sockaddr` bytes).
    pub fn bind(&self, addr: &[u8]) -> Result<(), isize> {
        bind(self.cap, addr)
    }

    /// Marks this socket as a passive listener (`SyscallNr::SocketListen`).
    pub fn listen(&self, backlog: u32) -> Result<(), isize> {
        listen(self.cap, backlog)
    }

    /// Accepts an incoming connection on this listening socket (`SyscallNr::SocketAccept`).
    pub fn accept(
        &self,
        addr_out: Option<&mut [u8]>,
        len_inout: Option<&mut u32>,
        flags: u32,
    ) -> Result<Self, isize> {
        let cap = accept(self.cap, addr_out, len_inout, flags)?;
        Ok(Self::from_raw(cap))
    }

    /// Sends a structured message + optional `SCM_RIGHTS` capability handles (`SyscallNr::SocketSendMsg`).
    pub fn sendmsg(&self, msg: &SocketMsgDesc, flags: u32) -> Result<usize, isize> {
        sendmsg(self.cap, msg, flags)
    }

    /// Receives a structured message + optional `SCM_RIGHTS` capability handles (`SyscallNr::SocketRecvMsg`).
    pub fn recvmsg(&self, msg: &mut SocketMsgDesc, flags: u32) -> Result<usize, isize> {
        recvmsg(self.cap, msg, flags)
    }

    /// Configures a socket option (`SyscallNr::SocketSetOpt`).
    pub fn setsockopt(&self, level: u32, optname: u32, optval: &[u8]) -> Result<(), isize> {
        setsockopt(self.cap, level, optname, optval)
    }

    /// Reads the local address bound to this socket (`SyscallNr::SocketGetSockName`).
    pub fn getsockname(&self, addr_out: &mut [u8], len_inout: &mut u32) -> Result<(), isize> {
        getsockname(self.cap, false, addr_out, len_inout)
    }

    /// Reads the remote peer address of this socket (`SyscallNr::SocketGetSockName`).
    pub fn getpeername(&self, addr_out: &mut [u8], len_inout: &mut u32) -> Result<(), isize> {
        getsockname(self.cap, true, addr_out, len_inout)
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
