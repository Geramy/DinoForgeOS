# DinoForgeOS Rust `std` Port (`ports/rust-dinoforge`)

This directory provides full Rust `std` (`std::sys::pal::dinoforge`) and `libc` crate support for:
- `aarch64-unknown-dinoforge`
- `x86_64-unknown-dinoforge`

built against DinoForgeOS's upstream `musl v1.2.5` + `/lib/ld-dino.so` + LLVM `libunwind` + `compiler-rt` sysroot (`runtime/sdk/sysroot/{aarch64,x86_64}/`), using `-Z build-std=std,panic_abort` or `-Z build-std=std,panic_unwind`.

## Layout

- `targets/`: Target specification JSONs (`aarch64-unknown-dinoforge.json`, `x86_64-unknown-dinoforge.json`, synced with `ports/firefox/targets/`).
- `overlay/library/`: `std::sys::pal::dinoforge` and `std::os::dinoforge` modules (`mod.rs`, `conf.rs`, `stack_overflow.rs`, `sync.rs`, `time.rs`, `weak.rs`, `os/dinoforge/{mod,fs,raw}.rs`).
- `scripts/apply_overlay.py` & `scripts/prepare-sysroot.sh`: Non-destructively materializes `target/rust-dinoforge-sysroot` from the active `rust-src` component and patches `libc` (with uniform 16-byte `epoll_event` across both `aarch64` and `x86_64`), `std`, and `unwind` (`libunwind` instead of `libgcc_s`). Also exports `target/rust-dinoforge-libc` for `[patch.crates-io]`.
- `bin/dinoforge-rustc` & `bin/dinoforge-lld`: Compiler and linker wrappers injecting `--sysroot`, `--dynamic-linker=/lib/ld-dino.so` (when dynamic), `-rpath /lib`, `ld-dino.so`, and `libclang_rt.builtins.a`.
- `scripts/build-std.sh` & `scripts/cargo-dinoforge.sh`: Reproducible Cargo wrappers for `-Z build-std`.
- `tests/std_smoke/` & `tests/ffi_cpp_staticlib/`: End-to-end Rust `std` binary and C++23 `staticlib` FFI verification suites.

## Usage

```bash
# 1. Build std (both panic=abort and panic=unwind) for aarch64 & x86_64
./ports/rust-dinoforge/scripts/build-std.sh all panic_abort
./ports/rust-dinoforge/scripts/build-std.sh all panic_unwind

# 2. Build the Rust std smoke binary + C++23 staticlib FFI binary and stage into QEMU rootfs
./ports/rust-dinoforge/scripts/build-tests.sh all
```
