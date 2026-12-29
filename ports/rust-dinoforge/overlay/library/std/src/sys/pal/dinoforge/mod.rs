#![allow(nonstandard_style)]
#![forbid(unsafe_op_in_unsafe_fn)]

use crate::io;

pub mod conf;
pub mod stack_overflow;
pub mod sync;
pub mod time;
pub mod weak;

mod sigpipe {
    pub const DEFAULT: u8 = 0;
    pub const INHERIT: u8 = 1;
    pub const SIG_IGN: u8 = 2;
    pub const SIG_DFL: u8 = 3;
}

static ON_BROKEN_PIPE_USED: crate::sync::atomic::Atomic<bool> =
    crate::sync::atomic::AtomicBool::new(false);

pub(crate) fn on_broken_pipe_used() -> bool {
    ON_BROKEN_PIPE_USED.load(crate::sync::atomic::Ordering::Relaxed)
}

/// One-time runtime initialization for DinoForgeOS userspace (`musl` + `/lib/ld-dino.so`).
///
/// # Safety
/// Must be called only once during runtime initialization before user `main`.
pub unsafe fn init(argc: isize, argv: *const *const u8, sigpipe: u8) {
    unsafe {
        sanitize_standard_fds();
        reset_sigpipe(sigpipe);
        stack_overflow::init();
        crate::sys::args::init(argc, argv);
    }

    unsafe fn sanitize_standard_fds() {
        use crate::sys::io::errno;

        let mut opened_devnull: libc::c_int = -1;
        let mut open_devnull = || {
            if opened_devnull != -1 {
                if unsafe { libc::dup(opened_devnull) } != -1 {
                    return;
                }
            }
            opened_devnull = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR, 0) };
            if opened_devnull == -1 {
                unsafe { libc::abort() };
            }
        };

        for fd in 0..3 {
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 && errno() == libc::EBADF {
                open_devnull();
            }
        }
    }

    unsafe fn reset_sigpipe(sigpipe: u8) {
        let (on_broken_pipe_used, handler) = match sigpipe {
            sigpipe::DEFAULT => (false, Some(libc::SIG_IGN)),
            sigpipe::INHERIT => (true, None),
            sigpipe::SIG_IGN => (true, Some(libc::SIG_IGN)),
            sigpipe::SIG_DFL => (true, Some(libc::SIG_DFL)),
            _ => unreachable!(),
        };
        if on_broken_pipe_used {
            ON_BROKEN_PIPE_USED.store(true, crate::sync::atomic::Ordering::Relaxed);
        }
        if let Some(handler) = handler {
            let prev = unsafe { libc::signal(libc::SIGPIPE, handler) };
            rtassert!(prev != libc::SIG_ERR);
        }
    }
}

/// # Safety
/// Must be called at most once during runtime cleanup.
pub unsafe fn cleanup() {}

#[allow(unused_imports)]
pub use libc::signal;

#[doc(hidden)]
pub trait IsMinusOne {
    fn is_minus_one(&self) -> bool;
}

macro_rules! impl_is_minus_one {
    ($($t:ident)*) => ($(impl IsMinusOne for $t {
        fn is_minus_one(&self) -> bool {
            *self == -1
        }
    })*)
}

impl_is_minus_one! { i8 i16 i32 i64 isize }

/// Converts POSIX `-1` return values to `Err(io::Error::last_os_error())`.
pub fn cvt<T: IsMinusOne>(t: T) -> io::Result<T> {
    if t.is_minus_one() { Err(io::Error::last_os_error()) } else { Ok(t) }
}

/// Retries `f` on `EINTR`.
pub fn cvt_r<T, F>(mut f: F) -> io::Result<T>
where
    T: IsMinusOne,
    F: FnMut() -> T,
{
    loop {
        match cvt(f()) {
            Err(ref e) if e.is_interrupted() => {}
            other => return other,
        }
    }
}

#[allow(dead_code)]
pub fn cvt_nz(error: libc::c_int) -> io::Result<()> {
    if error == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(error)) }
}

pub fn abort_internal() -> ! {
    unsafe { libc::abort() }
}
