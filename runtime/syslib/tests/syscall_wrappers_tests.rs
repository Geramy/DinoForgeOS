use core::mem::{align_of, offset_of, size_of};
use runtime_abi::syscall::{
    AF_INET, AF_UNIX, CapId, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN,
    EPOLLONESHOT, EPOLLOUT, EPOLLPRI, EPOLLRDHUP, EpollEvent, GfxSurfaceBlitAbi, MAP_ANON,
    MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MAX_SCM_RIGHTS, PROT_NONE, PROT_R, PROT_W,
    PROT_X, SCM_RIGHTS, SEEK_CUR, SEEK_END, SEEK_SET, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SocketMsgDesc, SpawnExDesc,
};
use runtime_syslib::fs::{self, File};
use runtime_syslib::gfx::{self, pack_layer_xy, unpack_layer_xy};
use runtime_syslib::io::{self, Epoll, EventFd};
use runtime_syslib::net::{self, IoVec, Socket};
use runtime_syslib::proc::{self, GET_PID, GET_TID, Vmo};
use runtime_syslib::sec;

#[test]
fn spawn_ex_desc_abi_layout_matches_c_header() {
    assert_eq!(size_of::<SpawnExDesc>(), 64);
    assert_eq!(SEEK_SET, 0);
    assert_eq!(SEEK_CUR, 1);
    assert_eq!(SEEK_END, 2);
    assert_eq!(PROT_NONE, 0);
    assert_eq!(PROT_R, 1);
    assert_eq!(PROT_W, 2);
    assert_eq!(PROT_X, 4);
    assert_eq!(MAP_SHARED, 0x01);
    assert_eq!(MAP_PRIVATE, 0x02);
    assert_eq!(MAP_FIXED, 0x10);
    assert_eq!(MAP_ANONYMOUS, 0x20);
    assert_eq!(MAP_ANON, 0x20);
}

#[test]
fn epoll_and_socket_msg_abi_layouts_match_frozen_spec() {
    // Uniform 16-byte EpollEvent across all ISAs (AGENTS.md Rule 4)
    assert_eq!(size_of::<EpollEvent>(), 16);
    assert_eq!(align_of::<EpollEvent>(), 8);
    assert_eq!(offset_of!(EpollEvent, events), 0);
    assert_eq!(offset_of!(EpollEvent, _pad), 4);
    assert_eq!(offset_of!(EpollEvent, data), 8);

    assert_eq!(EPOLLIN, 0x001);
    assert_eq!(EPOLLPRI, 0x002);
    assert_eq!(EPOLLOUT, 0x004);
    assert_eq!(EPOLLERR, 0x008);
    assert_eq!(EPOLLHUP, 0x010);
    assert_eq!(EPOLLRDHUP, 0x2000);
    assert_eq!(EPOLLONESHOT, 1u32 << 30);
    assert_eq!(EPOLLET, 1u32 << 31);
    assert_eq!(EPOLL_CTL_ADD, 1);
    assert_eq!(EPOLL_CTL_DEL, 2);
    assert_eq!(EPOLL_CTL_MOD, 3);
    assert_eq!(EPOLL_CLOEXEC, 0x80000);

    assert_eq!(EFD_SEMAPHORE, 1);
    assert_eq!(EFD_NONBLOCK, 0x800);
    assert_eq!(EFD_CLOEXEC, 0x80000);

    assert_eq!(AF_UNIX, 1);
    assert_eq!(AF_INET, 2);
    assert_eq!(SOCK_STREAM, 1);
    assert_eq!(SOCK_DGRAM, 2);
    assert_eq!(SOCK_SEQPACKET, 5);
    assert_eq!(SOCK_NONBLOCK, 0x800);
    assert_eq!(SOCK_CLOEXEC, 0x80000);
    assert_eq!(SOL_SOCKET, 1);
    assert_eq!(SCM_RIGHTS, 1);
    assert_eq!(MAX_SCM_RIGHTS, 16);

    assert_eq!(size_of::<SocketMsgDesc>(), 40);
    assert_eq!(align_of::<SocketMsgDesc>(), 8);
    assert_eq!(size_of::<IoVec>(), 16);
    assert_eq!(align_of::<IoVec>(), 8);
}

#[test]
fn gfx_layer_xy_packing_roundtrips_signed_coords() {
    for (x, y) in [(0, 0), (1280, 800), (-32, 64), (100, -250), (i32::MIN, i32::MAX)] {
        let packed = pack_layer_xy(x, y);
        assert_eq!(unpack_layer_xy(packed), (x, y));
    }
}

#[test]
fn wave1_syslib_wrapper_signatures_compile() {
    // Compile-time verification of exact public signatures for all Wave 1 wrappers.
    let _seek: fn(&File, i64, u32) -> Result<u64, i64> = File::seek;
    let _trunc: fn(&File, u64) -> Result<(), i64> = File::truncate;
    let _getcwd: fn(&mut [u8]) -> Result<usize, i64> = fs::getcwd;
    let _chdir: fn(&str) -> Result<(), i64> = fs::chdir;

    let _wait: fn(u64) -> Result<i32, i64> = proc::wait;
    let _spawn_ex: fn(&SpawnExDesc) -> Result<u64, i64> = proc::spawn_ex;
    let _thread_create: fn(u64, u64, u64, u64) -> Result<u64, i64> = proc::thread_create;
    let _thread_join: fn(u64) -> Result<u64, i64> = proc::thread_join;
    let _pipe_create: fn() -> Result<(CapId, CapId), i64> = proc::pipe_create;
    let _map_file_vmo: fn(CapId, u64, u64, u32, u64) -> Result<u64, i64> = proc::map_file_vmo;
    let _reg_fault: fn(u64) -> Result<(), i64> = proc::register_fault_handler;
}

#[test]
fn m2c_syslib_wrapper_signatures_compile_for_74_75_77_and_109_to_125() {
    // Wave 0 / M2c Layer Control (74..=77)
    let _create_layer: fn(u32, u32, CapId, u32) -> Result<u32, isize> = gfx::create_layer;
    let _destroy_layer: fn(u32) -> Result<(), isize> = gfx::destroy_layer;
    let _blit_layer: fn(&GfxSurfaceBlitAbi) -> Result<usize, isize> = gfx::blit_layer;
    let _set_layer_props: fn(u32, i32, i32, u32, bool) -> Result<(), isize> = gfx::set_layer_props;

    // 109 VmoProtect + 125 MmapAnon + 122 GetPidTid + 123 KillSignal
    let _vmo_protect_va: fn(u64, u64, u32) -> Result<(), isize> = proc::vmo_protect_va;
    let _vmo_protect_cap: fn(CapId, u64, u32) -> Result<(), isize> = proc::vmo_protect_cap;
    let _vmo_protect_method: fn(&Vmo, u64, u32) -> Result<(), isize> = Vmo::protect;
    let _mmap_anon: fn(u64, u64, u32, u32, u64, u64) -> Result<u64, isize> = proc::mmap_anon;
    let _get_pid_tid: fn(u32) -> Result<u64, isize> = proc::get_pid_tid;
    let _getpid: fn() -> u64 = proc::getpid;
    let _gettid: fn() -> u64 = proc::gettid;
    let _kill_signal: fn(u32, u32, u32) -> Result<(), isize> = proc::kill_signal;
    assert_eq!(GET_PID, 0);
    assert_eq!(GET_TID, 1);

    // 110..=113 Epoll + EventFd
    let _epoll_create: fn(u32) -> Result<CapId, isize> = io::epoll_create;
    let _epoll_ctl: fn(CapId, u32, CapId, Option<&EpollEvent>) -> Result<(), isize> = io::epoll_ctl;
    let _epoll_wait: fn(CapId, &mut [EpollEvent], i32) -> Result<usize, isize> = io::epoll_wait;
    let _eventfd: fn(u64, u32) -> Result<CapId, isize> = io::eventfd;
    let _ep_raii: fn(u32) -> Result<Epoll, isize> = Epoll::create;
    let _efd_raii: fn(u64, u32) -> Result<EventFd, isize> = EventFd::create;

    // 114..=120, 124 SocketPair / SendMsg / RecvMsg / Bind / Listen / Accept / SetOpt / GetSockName
    let _socketpair: fn(u32, u32, u32) -> Result<(CapId, CapId), isize> = net::socketpair;
    let _sendmsg: fn(CapId, &SocketMsgDesc, u32) -> Result<usize, isize> = net::sendmsg;
    let _recvmsg: fn(CapId, &mut SocketMsgDesc, u32) -> Result<usize, isize> = net::recvmsg;
    let _bind: fn(CapId, &[u8]) -> Result<(), isize> = net::bind;
    let _listen: fn(CapId, u32) -> Result<(), isize> = net::listen;
    let _accept: fn(CapId, Option<&mut [u8]>, Option<&mut u32>, u32) -> Result<CapId, isize> =
        net::accept;
    let _setsockopt: fn(CapId, u32, u32, &[u8]) -> Result<(), isize> = net::setsockopt;
    let _getsockname: fn(CapId, bool, &mut [u8], &mut u32) -> Result<(), isize> = net::getsockname;
    let _sock_from_raw: fn(CapId) -> Socket = Socket::from_raw;

    // 121 GetRandom
    let _getrandom: fn(&mut [u8], u32) -> Result<usize, isize> = sec::getrandom;
}
