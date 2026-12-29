#![forbid(unsafe_op_in_unsafe_fn)]

pub fn page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}
