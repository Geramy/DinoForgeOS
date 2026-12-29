# DinoForgeOS Hot-Path & CRTP Interrupt-Wakeup Benchmark Suite

Strictly isolated under `benchmarks/` (zero dependencies or edits inside `dinoforge/`, `ports/`, `runtime/`, `user/`, or `target/forge/`).

## Deliverables

1. **`benchmarks/src/dino_bench.cpp`** (`/bin/dino_bench` for `aarch64` & `x86_64`, C++20 dynamically linked with `/lib/ld-dino.so`, `libc.so`, `libc++.so.1`):
   - **(a) Syscall round-trip**: `DF_SYS_GETPID_TID` (`122`) & musl `getpid()`.
   - **(b) IPC `AF_UNIX` `socketpair` + `SCM_RIGHTS` VMO transfer**: `VmoCreate(4K)` + `DF_SYS_SOCKET_SENDMSG` (`115`) + `DF_SYS_SOCKET_RECVMSG` (`116`) + `VmoMap` (`17`) + touch + `VmoUnmap` (`18`), plus POSIX `msghdr` `SCM_RIGHTS` FD transfer.
   - **(c) Zero-copy shared-VMO compositing vs double-buffered user-copy**: `VmoCreate` + `GfxCreateLayer` (`74`) + `GfxBlitLayer` (`76`, `src_pixels_va=0`) dirty-rect notification vs double-buffered user-copy (`src_pixels_va != 0`) + RAM footprint (`1x` vs `2x`).
   - **(d) Zero-fork `posix_spawn` cold-start**: `posix_spawn` (`DF_SYS_TASK_SPAWN_EX` = `27`) + `waitpid` spawning `/bin/dino_bench --child-noop`.
   - **(e) Interrupt-driven `epoll_wait` wakeup & zero busy-spin check**: Cross-thread `epoll_wait(eventfd)` & `epoll_wait(AF_UNIX)` wakeup latency (`p50`/`p95`/`p99`) plus sibling CPU contention verification confirming `0%` busy-spin while blocked in `BlockedEpoll`.
2. **`benchmarks/rust_bench/`** (`/bin/dino_bench_rs` for `aarch64` & `x86_64`): Rust `std::sys::pal::dinoforge` benchmark (`UnixStream`, `thread`, `Command::new`).
3. **`benchmarks/crtp_irq_bench/`**: Host Rust benchmark directly exercising `kernel_driver_kit::net_crtp::NetEngine::on_irq` and `EthernetRingEngine::on_irq` with static-generic `<W: IrqWakeSink>` (zero `dyn`).
4. **`benchmarks/src/host_baseline.cpp`** & **`benchmarks/run_linux_baseline.py`**: Equal-methodology C++20 host/Linux baseline (`getpid`/`getuid`, `memfd_create`/`shm_open` + `SCM_RIGHTS`, shared-mem dirty-rect vs double-buffered copy, `posix_spawn` vs `fork+exec`, `epoll_wait`/`kqueue` wakeup & `getrusage` CPU utilization).
5. **`benchmarks/run_qemu_bench.py`**: Stages `target/bench-work/qemu-{aarch64,x86_64}/` from `target/forge/qemu-{arch}/`, packs `dinofs.img` via `xtask mkfs`, runs `/bin/dino_bench` in QEMU with `--timeout`, and extracts JSON results.
6. **`benchmarks/generate_report.py`**: Renders `benchmarks/BASELINE_RESULTS.md`.

## Commands

```bash
# 1. Build all C++20 & Rust benchmark binaries (aarch64, x86_64, host, CRTP)
./benchmarks/scripts/build_dinoforge_bench.sh all

# 2. Run macOS / Linux host baseline + CRTP IrqWakeSink benchmark
python3 benchmarks/run_linux_baseline.py

# 3. Run DinoForgeOS QEMU hot-path benchmarks (staged in target/bench-work/)
python3 benchmarks/run_qemu_bench.py --arch aarch64 --timeout 120
python3 benchmarks/run_qemu_bench.py --arch x86_64 --timeout 120

# 4. Generate comparison report
python3 benchmarks/generate_report.py
```
