//! DinoForgeOS-specific raw type definitions.

#![stable(feature = "raw_ext", since = "1.1.0")]
#![deprecated(
    since = "1.8.0",
    note = "use the `libc` crate on crates.io for raw platform types"
)]
#![allow(deprecated)]

#[stable(feature = "raw_ext", since = "1.1.0")]
pub use libc::{blkcnt_t, blksize_t, dev_t, ino_t, mode_t, nlink_t, off_t, stat, time_t};

#[stable(feature = "pthread_t", since = "1.8.0")]
pub use libc::pthread_t;
