//! Networking, DNS/DHCP/ICMP/TCP, and UNIX/BSD socket syscall wrappers.

pub mod ops;
pub mod socket;

pub use ops::{
    accept, bind, dhcp, dns_lookup, getsockname, info, listen, ping, recvmsg, sendmsg, setsockopt,
    socketpair, tcp_exchange, vpp_stats,
};
pub use socket::{
    AF_INET, AF_UNIX, IPPROTO_TCP, IPPROTO_UDP, IoVec, MAX_SCM_RIGHTS, SCM_RIGHTS, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, Socket, SocketMsgDesc,
};
