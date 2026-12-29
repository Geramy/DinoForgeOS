#![cfg_attr(test, allow(dead_code))]
#![forbid(unsafe_op_in_unsafe_fn)]

/// # Safety
/// Must be called only once on the main thread during program startup.
pub unsafe fn init() {}

pub struct Handler {
    _private: (),
}

impl Handler {
    /// # Safety
    /// Called once per newly spawned thread before running user code.
    pub unsafe fn new() -> Handler {
        Handler { _private: () }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {}
}
