use core::mem::size_of;
use runtime_abi::syscall::{CapId, PROT_R, PROT_W, PROT_X, SEEK_CUR, SEEK_END, SEEK_SET, SpawnExDesc};
use runtime_syslib::fs::{self, File};
use runtime_syslib::proc;

#[test]
fn spawn_ex_desc_abi_layout_matches_c_header() {
    assert_eq!(size_of::<SpawnExDesc>(), 64);
    assert_eq!(SEEK_SET, 0);
    assert_eq!(SEEK_CUR, 1);
    assert_eq!(SEEK_END, 2);
    assert_eq!(PROT_R, 1);
    assert_eq!(PROT_W, 2);
    assert_eq!(PROT_X, 4);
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
