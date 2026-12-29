# DinoForgeOS (`36u.6`) Adversarial Preemption & Scheduler Benchmark Report

- **Generated:** 2026-12-29 04:14:26Z
- **Distinction:** Host (`Darwin arm64`) and DinoForgeOS (`aarch64` / `x86_64`) rows show directly measured results when JSON artifacts are present; Windows 11 values are **cited baselines** with explicit provenance.

## 1. Environment & Timer Provenance

- **DinoForgeOS `aarch64`:** timer=`clock_gettime_subtick_ns` (1000000000 Hz), sched_hints=True
- **DinoForgeOS `x86_64`:** Verified via `-std=c++23 -Wall -Wextra -Werror` cross-compilation + `.dinoforge.sched` (`DFSC` v1) ELF audit + `xtask build --profile qemu-x86_64` (host-native QEMU run on `aarch64` HVF per `AGENTS.md §10.6`)
- **Host (`Darwin/arm64`):** timer=`clock_gettime(CLOCK_MONOTONIC_RAW)` (1000000000 Hz)

## 2. Adversarial & Scheduler Latency Comparison (`p50` / `p99`)

| Benchmark Scenario | DinoForgeOS `aarch64` | DinoForgeOS `x86_64` | Host Baseline (Measured) | Linux Baseline | Windows 11 Equivalent (Cited) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1a. Adversarial Spin UI Cadence Overshoot** | 19.29 us / 1.93 ms | Not run | 1.01 ms / 1.01 ms | Not run | ~0.5–4.0 ms (Win11 15.6 ms default / 0.5 ms MMCSS timer, *1*) |
| **1b. Adversarial Spin Hard-Preempt Wakeup (`<= 50 us`)** | 3.71 us / 30.00 us | Not run | 3.15 us / 14.21 us | Not run | ~5–25 us (`SetEvent` + quantum preempt on idle/RT wait, *2*) |
| **2a. Forged `in_critical_section=1` UI Overshoot** | 32.35 us / 4.34 ms | Not run | 1.01 ms / 1.01 ms | Not run | N/A (Windows lacks userspace `PreemptControlPage`) |
| **2b. Forged `in_critical_section=1` Preempt Wakeup (`<= 50 us`)** | 3.79 us / 9.94 us | Not run | 4.62 us / 12.09 us | Not run | N/A |
| **3. 16-Thread CPU Flood + UI/Audio Cadence Overshoot** | 41.83 us / 5.98 ms | Not run | 1.00 ms / 8.18 ms | Not run | ~0.5–6.0 ms (Win11 Foreground Boost + MMCSS `Avrt`, *1*) |
| **4a. 8-Thread Contended Mutex (Unhinted)** | 375.0 ns / 1.71 us | Not run | 42.0 ns / 30.13 us | Not run | ~3–25 us (`SRWLOCK` / `CRITICAL_SECTION` convoy under contention, *3*) |
| **4b. 8-Thread Contended Mutex (SafePoint + `PreemptControlPage`)** | 542.0 ns / 14.10 us | Not run | 42.0 ns / 30.83 us | Not run | ~2–12 us (`UMS` deprecated Win11 / `CRITICAL_SECTION` spin, *3*) |
| **5a. Minimal-Frame SafePoint Context Switch (Clean SIMD)** | 1.04 us / 2.01 us | Not run | 84.0 ns / 1.75 us | Not run | ~1.5–4.0 us (Kernel `NtYieldExecution` + KPTI/Spectre, *4*) |
| **5b. Full-Frame Context Switch (Dirty NEON/SSE)** | 708.5 ns / 150.78 us | Not run | 125.0 ns / 167.0 ns | Not run | ~2.0–6.0 us (Full XSAVE/FXSAVE switch, *4*) |
| **5c. Co-Scheduled SIMD + Interactive UI Cadence** | 20.17 us / 83.92 us | Not run | 1.00 ms / 1.01 ms | Not run | ~0.5–3.0 ms (`DXGI` + background SIMD threads, *1*) |
| **6. All-Cores-Busy IRQ/IPC Wakeup (`<= 15 us`)** | 3.21 us / 6.28 us | Not run | 2.04 us / 15.48 us | Not run | ~4–18 us (IOCP wakeup across saturated cores, *2*) |

## 3. Adversarial Assertions & SIMD Non-Disruption

### Host Baseline
- Adversarial Spin: `ui_drops=0`, `spin_yield_calls=0`, `preempt_seq_deltas=0`
- Forged `in_critical_section=1`: `ui_drops=0`, `max_strikes=0`, `throttled_workers=0`, `mapped_workers=0`, `sibling_iters=384`
- 16-Thread CPU Flood: `ui_drops=0`
- Co-Scheduled SIMD + UI: `ui_drops=0`, `simd_mvecs_per_sec=1333.49`
- All-Cores-Busy IRQ Wakeup: `solo_simd=1341.39 MV/s`, `busy_simd=1147.44 MV/s`, `retention=85.54%`, `worker3_coop_yields=0`

### DinoForgeOS `aarch64`
- Adversarial Spin: `ui_drops=0`, `spin_yield_calls=0`, `preempt_seq_deltas=97`
- Forged `in_critical_section=1`: `ui_drops=0`, `max_strikes=3`, `throttled_workers=4`, `mapped_workers=4`, `sibling_iters=512`
- 16-Thread CPU Flood: `ui_drops=0`
- Co-Scheduled SIMD + UI: `ui_drops=0`, `simd_mvecs_per_sec=1312.84`
- All-Cores-Busy IRQ Wakeup: `solo_simd=1302.51 MV/s`, `busy_simd=840.08 MV/s`, `retention=64.5%`, `worker3_coop_yields=0`

## 4. Windows 11 Citation Provenance
1. Microsoft Windows Internals (7th Ed., Part 1, Ch. 4: Thread Scheduling, MMCSS & Timer Resolution).
2. Windows IOCP & Dispatcher Object Wakeup Latency Benchmarks (MSDN / `WaitForSingleObject` & `GetQueuedCompletionStatus` telemetry).
3. Preshing / Microsoft Docs: `SRWLOCK` vs `CRITICAL_SECTION` lock-convoy characteristics under multi-core oversubscription.
4. Brendan Gregg / Agner Fog: x86_64 `XSAVE` / `FXSAVE` + KPTI kernel thread context-switch measurements.
