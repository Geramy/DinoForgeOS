use core::fmt::{self, Write};
use runtime_abi::syscall::{AF_UNIX, CapId, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SyscallNr};
use runtime_syslib::{net, syscall6, task};

pub struct FixedBuf<const N: usize> {
    pub buf: [u8; N],
    pub len: usize,
}

impl<const N: usize> FixedBuf<N> {
    pub const fn new() -> Self {
        Self { buf: [0; N], len: 0 }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

#[inline]
pub fn close_cap(cap: CapId) {
    if cap.0 != 0 {
        unsafe {
            let _ = syscall6(SyscallNr::FsClose, cap.0 as u64, 0, 0, 0, 0, 0);
        }
    }
}

pub fn unix_socket_create(flags: u32) -> Result<CapId, isize> {
    let r = unsafe { syscall6(SyscallNr::NetSocket, AF_UNIX as u64, flags as u64, 0, 0, 0, 0) };
    if r < 0 { Err(r) } else { Ok(CapId(r as u32)) }
}

pub fn channel_create_pair() -> Result<(CapId, CapId), isize> {
    let mut peer = 0u32;
    let r = unsafe {
        syscall6(SyscallNr::ChannelCreate, &mut peer as *mut u32 as u64, 0, 0, 0, 0, 0)
    };
    if r < 0 { Err(r) } else { Ok((CapId(r as u32), CapId(peer))) }
}

pub fn channel_send_bytes(cap: CapId, data: &[u8]) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::ChannelSend,
            cap.0 as u64,
            data.as_ptr() as u64,
            data.len() as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub fn channel_recv_bytes(cap: CapId, out: &mut [u8]) -> Result<usize, isize> {
    let r = unsafe {
        syscall6(
            SyscallNr::ChannelRecv,
            cap.0 as u64,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
            0,
        )
    };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

pub fn unix_ipc_roundtrip(sock_path: &str, req: &str, out_buf: &mut [u8; 256]) -> Option<usize> {
    let srv = unix_socket_create(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC).ok()?;
    let rc = unsafe {
        syscall6(
            SyscallNr::NetConnect,
            srv.0 as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0,
        )
    };
    if rc < 0 {
        close_cap(srv);
        return None;
    }
    let sock = net::Socket::from_raw(srv);
    let mut sent = 0usize;
    for _ in 0..100 {
        match sock.send(req.as_bytes()) {
            Ok(n) => {
                sent = n;
                break;
            }
            Err(-11) => {
                let _ = task::sleep_ns(1_000_000);
                let _ = task::yield_now();
            }
            Err(_) => break,
        }
    }
    if sent == 0 {
        let _ = sock.close();
        return None;
    }
    let mut got = None;
    for _ in 0..300 {
        match sock.recv(out_buf) {
            Ok(n) => {
                got = Some(n);
                break;
            }
            Err(-11) => {
                let _ = task::sleep_ns(1_000_000);
                let _ = task::yield_now();
            }
            Err(_) => break,
        }
    }
    let _ = sock.close();
    got
}
