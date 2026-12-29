#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

use core::mem;
use core::num::niche_types::Nanoseconds;

use crate::io;
use crate::time::Duration;

const NSEC_PER_SEC: u64 = 1_000_000_000;

pub const TIMESPEC_MAX: libc::timespec = {
    let mut ts = unsafe { mem::zeroed::<libc::timespec>() };
    ts.tv_sec = <libc::time_t>::MAX;
    ts.tv_nsec = 1_000_000_000 - 1;
    ts
};

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub(crate) struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: Nanoseconds,
}

impl Timespec {
    pub const MAX: Timespec = unsafe { Self::new_unchecked(i64::MAX, 1_000_000_000 - 1) };
    pub const MIN: Timespec = unsafe { Self::new_unchecked(i64::MIN, 0) };

    const unsafe fn new_unchecked(tv_sec: i64, tv_nsec: i64) -> Timespec {
        Timespec { tv_sec, tv_nsec: unsafe { Nanoseconds::new_unchecked(tv_nsec as u32) } }
    }

    pub const fn zero() -> Timespec {
        unsafe { Self::new_unchecked(0, 0) }
    }

    pub const fn new(tv_sec: i64, tv_nsec: i64) -> Result<Timespec, io::Error> {
        if tv_nsec >= 0 && tv_nsec < NSEC_PER_SEC as i64 {
            Ok(unsafe { Self::new_unchecked(tv_sec, tv_nsec) })
        } else {
            Err(io::const_error!(io::ErrorKind::InvalidData, "invalid timestamp"))
        }
    }

    pub fn now(clock: libc::clockid_t) -> Timespec {
        use crate::mem::MaybeUninit;
        use crate::sys::cvt;

        let mut t = MaybeUninit::uninit();
        cvt(unsafe { libc::clock_gettime(clock, t.as_mut_ptr()) }).unwrap();
        let t = unsafe { t.assume_init() };
        Timespec::new(t.tv_sec as i64, t.tv_nsec as i64).unwrap()
    }

    pub fn sub_timespec(&self, other: &Timespec) -> Result<Duration, Duration> {
        crate::time::ops::diff((self.tv_sec, self.tv_nsec), (other.tv_sec, other.tv_nsec))
    }

    pub fn checked_add_duration(&self, &other: &Duration) -> Option<Timespec> {
        let (tv_sec, tv_nsec) = crate::time::ops::add((self.tv_sec, self.tv_nsec), other)?;
        Some(Timespec { tv_sec, tv_nsec })
    }

    pub fn checked_sub_duration(&self, &other: &Duration) -> Option<Timespec> {
        let (tv_sec, tv_nsec) = crate::time::ops::sub((self.tv_sec, self.tv_nsec), other)?;
        Some(Timespec { tv_sec, tv_nsec })
    }

    pub fn to_timespec(&self) -> Option<libc::timespec> {
        Some({
            let mut ts = libc::timespec::default();
            ts.tv_sec = self.tv_sec.try_into().ok()?;
            ts.tv_nsec = self.tv_nsec.as_inner().try_into().ok()?;
            ts
        })
    }
}
