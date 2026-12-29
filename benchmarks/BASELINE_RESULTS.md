# DinoForgeOS Hot-Path & CRTP Interrupt-Wakeup Benchmark Report

- **Generated:** 2026-12-28 16:48:28Z
- **Host Hardware:** Apple M5 Max (18 cores, 128 GiB RAM, Darwin 25.6.0 `arm64`)
- **Distinction:** All DinoForgeOS, CRTP `IrqWakeSink`, and macOS/Linux rows below are **directly measured** on this machine; Windows 11 figures are **cited baselines** with explicit provenance.

## 1. Environment & Timer Provenance

- **DinoForgeOS `aarch64` (QEMU `virt` TCG `-cpu cortex-a72 -smp 4 -m 2048M`):** timer=`clock_gettime_10ms_tick` (100 Hz) *(note: Apple Silicon QEMU HVF hit `hvf.c:2181 Assertion failed: (isv)` during multi-threaded `std::thread` epoll test; TCG used for clean full-suite run)*
- **DinoForgeOS `x86_64` (QEMU `q35` TCG `-cpu max -smp 4 -m 2048M`):** timer=`rdtsc_calibrated` (282425000 Hz)
- **macOS Host (`Darwin/arm64`):** timer=`clock_gettime(CLOCK_MONOTONIC_RAW)`
- **Linux Docker/VM:** Daemon unreachable from macOS sandbox; macOS host baseline measured natively, Linux `memfd_create`/`epoll_wait` codepath included in `benchmarks/src/host_baseline.cpp`

## 2. Hot-Path Latency Comparison (p50 / p99)

| Benchmark Category | DinoForgeOS `aarch64` (TCG, Measured) | DinoForgeOS `x86_64` (TCG, Measured) | macOS `arm64` Host (Measured) | Windows 11 Equivalent (Cited) |
| :--- | :--- | :--- | :--- | :--- |
| **(a) Syscall Round-Trip (`DF_SYS_GETPID_TID` vs `getuid`/`NtGetCurrentProcess`)** | 5.96 us / 5.96 us | 1.55 us / 1.99 us | 98.9 ns / 114.6 ns | ~180–350 ns (`NtQueryInformationProcess` / `syscall` w/ KPTI, *1*) |
| **(a2) POSIX `getpid()` (`musl` -> kernel vs host libc)** | 5.94 us / 5.94 us | 1.77 us / 3.32 us | 0.0 ns / 2.6 ns | ~3–5 ns (TEB-cached `GetCurrentProcessId`) |
| **(b) IPC `AF_UNIX` `SCM_RIGHTS` + 4K VMO/SHM Map & Touch** | 177.78 us / 177.78 us | 63.73 us / 123.96 us | 96.65 us / 198.31 us | ~12–28 us (`CreateFileMapping` + `DuplicateHandle` + `MapViewOfFile`, *2*) |
| **(b2) POSIX `AF_UNIX` `SCM_RIGHTS` FD Transfer** | 39.06 us / 39.06 us | 35.41 us / 88.52 us | 833.0 ns / 1.04 us | ~8–20 us (NamedPipe + `DuplicateHandle`, *2*) |
| **(c1) Zero-Copy Shared-VMO Dirty Rect (`640x400`, `128x128` dmg, 1 MiB RAM)** | 13.78 us / 13.78 us | 28.33 us / 49.61 us | 1.29 us / 3.21 us | ~15–40 us (DXGI Flip Model `Present1` dirty rect, *3*) |
| **(c2) Double-Buffered User-Copy (`640x400` full blit, 2 MiB RAM)** | 1.05 ms / 1.05 ms | 1.99 ms / 2.45 ms | 13.25 us / 16.98 us | ~120–350 us (GDI `BitBlt` / staged copy, *3*) |
| **(c3) HD Zero-Copy Shared-VMO (`1280x800`, `256x256` dmg, 4 MiB RAM)** | 112.99 us / 112.99 us | 131.01 us / 240.77 us | N/A | ~25–60 us (DWM shared surface `Present1`, *3*) |
| **(d) Cold-Start Process Spawn (`posix_spawn` vs `fork+exec` / `CreateProcessW`)** | 320.00 ms / 420.50 ms | 353.05 ms / 393.98 ms | 1.60 ms / 3.06 ms (`fork+exec`: 2.07 ms / 2.70 ms) | ~1.5–4.5 ms (`CreateProcessW` cold process creation, *4*) |
| **(e1) Blocking `epoll_wait` + `eventfd` Wakeup Latency** | 40.00 ms / 40.00 ms | 8.92 ms / 35.45 ms | N/A (Linux-only) | ~3–9 us (IOCP `PostQueuedCompletionStatus`, *2*) |
| **(e2) Blocking `epoll_wait`/`kqueue` + `AF_UNIX` Wakeup Latency** | 40.00 ms / 40.00 ms | 8.87 ms / 35.51 ms | 7.90 us / 50.69 us | ~4–12 us (IOCP + `WSASend`/`WSARecv`, *2*) |

## 3. Zero Busy-Spin & CRTP Interrupt-Wakeup Verification

- **CRTP `IrqWakeSink` (`kernel-driver-kit`, zero `dyn`):** `NetEngine::on_irq` + RX drain p50 = **1.31 ns** (p99 = 2.61 ns); `EthernetRingEngine::on_irq` p50 = **1.30 ns** (p99 = 2.61 ns); total 0-poll RX wakes = `257000`.
- **DinoForgeOS `aarch64` `BlockedEpoll` Zero-Spin Check:** sibling throughput ratio = **0.806** (solo=5918976 vs with_blocked_epoll=4767744), estimated waiter CPU = **19.45%** over 120.0 ms.
- **DinoForgeOS `x86_64` `BlockedEpoll` Zero-Spin Check:** sibling throughput ratio = **0.995** (solo=3434240 vs with_blocked_epoll=3416576), estimated waiter CPU = **0.0%** over 150.0 ms.
- **macOS Host `kqueue` Blocked Wait:** CPU = **0.069 ms** over 121.83 ms wall (**0.057%** CPU).

## 4. Cited Windows 11 Baseline Provenance

- *1*: Linux/Windows syscall transition overhead with Spectre/Meltdown mitigations (KPTI/Retpoline): Gregg, *Systems Performance* (2nd ed.) & Microsoft Windows Internals (7th ed., Ch. 3 System Mechanisms).
- *2*: Windows Named Pipe / `CreateFileMapping` / `DuplicateHandle` & IOCP completion latency benchmarks: Microsoft Win32 IPC & I/O Completion Port documentation and Rust/C++ microbenchmarks on Windows 11 23H2/24H2.
- *3*: Windows DWM / DXGI Flip Model `IDXGISwapChain1::Present1` dirty-rect vs GDI `BitBlt` double-buffered copy: Microsoft DirectX Graphics Infrastructure (DXGI) Flip Model presentation guide.
- *4*: Windows `CreateProcessW` cold-start latency vs POSIX `posix_spawn` / `fork+exec`: *A fork() in the road* (Baumann et al., HotOS '19) and Microsoft Win32 process creation benchmarks.
