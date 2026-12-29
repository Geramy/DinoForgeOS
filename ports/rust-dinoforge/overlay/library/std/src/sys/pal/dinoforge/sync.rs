#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

use crate::cell::UnsafeCell;
use crate::mem::MaybeUninit;
use crate::pin::Pin;
use crate::sys::pal::time::{TIMESPEC_MAX, Timespec};
use crate::time::Duration;

pub struct Mutex {
    inner: UnsafeCell<libc::pthread_mutex_t>,
}

unsafe impl Send for Mutex {}
unsafe impl Sync for Mutex {}

impl Mutex {
    pub fn new() -> Mutex {
        Mutex { inner: UnsafeCell::new(libc::PTHREAD_MUTEX_INITIALIZER) }
    }

    #[inline]
    pub unsafe fn init(self: Pin<&mut Self>) {}

    #[inline]
    pub unsafe fn lock(self: Pin<&Self>) {
        let r = unsafe { libc::pthread_mutex_lock(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }

    #[inline]
    pub unsafe fn try_lock(self: Pin<&Self>) -> bool {
        unsafe { libc::pthread_mutex_trylock(self.inner.get()) == 0 }
    }

    #[inline]
    pub unsafe fn unlock(self: Pin<&Self>) {
        let r = unsafe { libc::pthread_mutex_unlock(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }

    #[inline]
    pub unsafe fn raw(&self) -> *mut libc::pthread_mutex_t {
        self.inner.get()
    }
}

impl Drop for Mutex {
    #[inline]
    fn drop(&mut self) {
        let r = unsafe { libc::pthread_mutex_destroy(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }
}

pub struct Condvar {
    inner: UnsafeCell<libc::pthread_cond_t>,
}

unsafe impl Send for Condvar {}
unsafe impl Sync for Condvar {}

impl Condvar {
    pub fn new() -> Condvar {
        Condvar { inner: UnsafeCell::new(libc::PTHREAD_COND_INITIALIZER) }
    }

    pub unsafe fn init(self: Pin<&mut Self>) {
        let mut attr = MaybeUninit::<libc::pthread_condattr_t>::uninit();
        let r = unsafe { libc::pthread_condattr_init(attr.as_mut_ptr()) };
        assert_eq!(r, 0);
        let r = unsafe { libc::pthread_condattr_setclock(attr.as_mut_ptr(), libc::CLOCK_MONOTONIC) };
        assert_eq!(r, 0);
        let r = unsafe { libc::pthread_cond_init(self.inner.get(), attr.as_ptr()) };
        assert_eq!(r, 0);
        let r = unsafe { libc::pthread_condattr_destroy(attr.as_mut_ptr()) };
        assert_eq!(r, 0);
    }

    #[inline]
    pub unsafe fn notify_one(self: Pin<&Self>) {
        let r = unsafe { libc::pthread_cond_signal(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }

    #[inline]
    pub unsafe fn notify_all(self: Pin<&Self>) {
        let r = unsafe { libc::pthread_cond_broadcast(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }

    #[inline]
    pub unsafe fn wait(self: Pin<&Self>, mutex: Pin<&Mutex>) {
        let r = unsafe { libc::pthread_cond_wait(self.inner.get(), mutex.raw()) };
        debug_assert_eq!(r, 0);
    }

    pub unsafe fn wait_timeout(self: Pin<&Self>, mutex: Pin<&Mutex>, dur: Duration) -> bool {
        let now = Timespec::now(libc::CLOCK_MONOTONIC);
        let timeout = now.checked_add_duration(&dur).and_then(|t| t.to_timespec()).unwrap_or(TIMESPEC_MAX);
        let r = unsafe { libc::pthread_cond_timedwait(self.inner.get(), mutex.raw(), &timeout) };
        r == 0
    }
}

impl Drop for Condvar {
    #[inline]
    fn drop(&mut self) {
        let r = unsafe { libc::pthread_cond_destroy(self.inner.get()) };
        debug_assert_eq!(r, 0);
    }
}
