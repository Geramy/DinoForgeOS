#pragma once
/*
 * benchmarks/src/sched_bench_cases.hpp
 *
 * Cooperative safe-point, 16-thread CPU flood, 8-thread hinted mutex lock-convoy,
 * clean vs dirty-SIMD context switch, and all-cores-busy Soonest-Release IRQ wakeup
 * benchmarks for `dinoforgeos-36u.6`.
 */
#include "bench_stats.hpp"
#include "sched_adversarial.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <sched.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <sys/event.h>
#else
#include <sys/epoll.h>
#include <sys/eventfd.h>
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <emmintrin.h>
#endif

#if defined(DF_HAS_SCHED_HINTS) && defined(__ELF__)
extern "C" __thread df_preempt_control_page_t* __df_preempt_ctl_ptr;
#endif

namespace df_sched_bench {

inline void bind_compiler_tls_preempt_ctl(uint32_t user_flags, bool* kernel_mapped = nullptr) noexcept {
    bool mapped = false;
    df_preempt_control_page_t* page = bind_thread_preempt_ctl(user_flags, &mapped);
    if (kernel_mapped) *kernel_mapped = mapped;
#if defined(DF_HAS_SCHED_HINTS) && defined(__ELF__)
    if (mapped && page != nullptr) {
        __df_preempt_ctl_ptr = page;
    }
#else
    (void)page;
#endif
}

inline void sleep_us_bench(uint64_t us) noexcept {
    struct timespec req {};
    req.tv_sec = static_cast<time_t>(us / 1000000ULL);
    req.tv_nsec = static_cast<long>((us % 1000000ULL) * 1000ULL);
    nanosleep(&req, nullptr);
}

__attribute__((noinline))
inline float simd_burst_4x4(uint32_t rounds, float seed) noexcept {
#if defined(__aarch64__)
    float32x4_t acc = vdupq_n_f32(seed);
    float32x4_t mul = vdupq_n_f32(1.000125f);
    float32x4_t add = vdupq_n_f32(0.000375f);
    for (uint32_t i = 0; i < rounds; ++i) {
        acc = vfmaq_f32(add, acc, mul);
        acc = vfmaq_f32(add, acc, mul);
        acc = vfmaq_f32(add, acc, mul);
        acc = vfmaq_f32(add, acc, mul);
    }
    return vaddvq_f32(acc);
#elif defined(__x86_64__)
    __m128 acc = _mm_set1_ps(seed);
    __m128 mul = _mm_set1_ps(1.000125f);
    __m128 add = _mm_set1_ps(0.000375f);
    for (uint32_t i = 0; i < rounds; ++i) {
        acc = _mm_add_ps(_mm_mul_ps(acc, mul), add);
        acc = _mm_add_ps(_mm_mul_ps(acc, mul), add);
        acc = _mm_add_ps(_mm_mul_ps(acc, mul), add);
        acc = _mm_add_ps(_mm_mul_ps(acc, mul), add);
    }
    float tmp[4];
    _mm_storeu_ps(tmp, acc);
    return tmp[0] + tmp[1] + tmp[2] + tmp[3];
#else
    float acc = seed;
    for (uint32_t i = 0; i < rounds * 16u; ++i) {
        acc = acc * 1.000125f + 0.000375f;
    }
    return acc;
#endif
}

struct CpuFloodReport {
    df_bench::BenchStats ui_jitter_stats;
    uint64_t ui_frame_drops{0};
    uint64_t worker_total_iters{0};
    double worker_ops_per_sec{0.0};
};

inline CpuFloodReport run_cpu_flood_16t_ui_audio(
    const df_bench::TimerContext& timer,
    size_t flood_threads,
    size_t ui_frames
) {
    CpuFloodReport rep;
    std::atomic<bool> stop{false};
    std::atomic<size_t> ready{0};
    std::atomic<uint64_t> total_iters{0};

    std::vector<std::thread> flooders;
    flooders.reserve(flood_threads);
    for (size_t i = 0; i < flood_threads; ++i) {
        flooders.emplace_back([&, i]() {
            bind_compiler_tls_preempt_ctl(0u);
            ready.fetch_add(1, std::memory_order_release);
            uint64_t acc = 0x9e3779b97f4a7c15ULL ^ static_cast<uint64_t>(i);
            uint64_t iters = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                for (int k = 0; k < 128; ++k) {
                    acc = (acc ^ (acc >> 13)) * 0xff51afd7ed558ccdULL + static_cast<uint64_t>(k);
                }
                iters++;
            }
            if (acc == 0ULL) total_iters.fetch_add(1, std::memory_order_relaxed);
            total_iters.fetch_add(iters, std::memory_order_relaxed);
        });
    }

    while (ready.load(std::memory_order_acquire) < flood_threads) {
        sched_yield();
    }

    std::vector<double> ui_samples;
    ui_samples.reserve(ui_frames);
    uint64_t drops = 0;

    uint64_t t_wall_0 = timer.now_raw();
    std::thread ui_thr([&]() {
        bind_compiler_tls_preempt_ctl(0u);
        set_current_thread_interactive();
        constexpr uint64_t cadence_us = 2000ULL;
        constexpr double drop_budget_ns = 8333333.0; // 120 Hz budget
        for (size_t f = 0; f < ui_frames; ++f) {
            uint64_t t0 = timer.now_raw();
            sleep_us_bench(cadence_us);
            uint64_t t1 = timer.now_raw();
            double elapsed_ns = timer.delta_ns(t0, t1);
            double overshoot_ns = elapsed_ns - static_cast<double>(cadence_us * 1000ULL);
            if (overshoot_ns < 0.0) overshoot_ns = 0.0;
            ui_samples.push_back(overshoot_ns);
            if (overshoot_ns > drop_budget_ns) {
                drops++;
            }
        }
    });
    ui_thr.join();
    uint64_t t_wall_1 = timer.now_raw();

    stop.store(true, std::memory_order_release);
    for (auto& t : flooders) {
        t.join();
    }

    rep.ui_frame_drops = drops;
    rep.worker_total_iters = total_iters.load(std::memory_order_relaxed);
    double wall_ns = timer.delta_ns(t_wall_0, t_wall_1);
    rep.worker_ops_per_sec = (wall_ns > 0.0)
        ? (static_cast<double>(rep.worker_total_iters) * 1e9 / wall_ns)
        : 0.0;

    char extra[192];
    std::snprintf(
        extra,
        sizeof(extra),
        "\"flood_threads\": %zu, \"ui_frame_drops\": %llu, \"worker_ops_per_sec\": %.2f",
        flood_threads,
        static_cast<unsigned long long>(rep.ui_frame_drops),
        rep.worker_ops_per_sec);
    rep.ui_jitter_stats = df_bench::summarize_samples(
        "cpu_flood_16t_ui_jitter",
        "cpu_flood",
        "Interactive UI/audio 2ms cadence overshoot against 16 CPU-bound flood threads",
        ui_samples,
        0,
        1,
        extra);
    return rep;
}

inline df_bench::BenchStats run_hinted_mutex_convoy_8t(
    const df_bench::TimerContext& timer,
    size_t num_threads,
    size_t iters_per_thread
) {
    std::mutex mtx;
    volatile uint64_t shared_acc = 0;

    std::atomic<size_t> ready{0};
    std::atomic<bool> go{false};
    std::atomic<uint64_t> safepoint_yields{0};
    std::atomic<uint64_t> mapped_threads{0};
    std::vector<std::vector<double>> per_thread(num_threads);
    std::vector<std::thread> workers;
    workers.reserve(num_threads);

    for (size_t tid = 0; tid < num_threads; ++tid) {
        per_thread[tid].reserve(iters_per_thread);
        workers.emplace_back([&, tid]() {
            bool mapped = false;
            df_preempt_control_page_t* ctl = bind_thread_preempt_ctl(DF_PREEMPT_USER_URGENT_LOCK, &mapped);
            if (mapped) {
                mapped_threads.fetch_add(1, std::memory_order_relaxed);
            }
#if defined(DF_HAS_SCHED_HINTS) && defined(__ELF__)
            if (mapped && ctl != nullptr) {
                __df_preempt_ctl_ptr = ctl;
            }
#endif
            ready.fetch_add(1, std::memory_order_release);
            while (!go.load(std::memory_order_acquire)) {
                sched_yield();
            }

            uint64_t local_yields = 0;
            for (size_t i = 0; i < iters_per_thread; ++i) {
                uint64_t t0 = timer.now_raw();
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    __atomic_store_n(&ctl->in_critical_section, 1u, __ATOMIC_RELEASE);
                    uint64_t acc = shared_acc;
                    for (int k = 0; k < 64; ++k) {
                        acc = acc * 6364136223846793005ULL + 1442695040888963407ULL + static_cast<uint64_t>(k);
                    }
                    shared_acc = acc;
                    __atomic_store_n(&ctl->in_critical_section, 0u, __ATOMIC_RELEASE);
                }
                if (__atomic_load_n(&ctl->preempt_requested, __ATOMIC_ACQUIRE) != 0u) {
                    call_yield_safe_point(DF_YIELD_SAFE_POINT_EXIT_CRITICAL, 0ULL);
                    local_yields++;
                }
                uint64_t t1 = timer.now_raw();
                per_thread[tid].push_back(timer.delta_ns(t0, t1));
            }
            safepoint_yields.fetch_add(local_yields, std::memory_order_relaxed);
        });
    }

    while (ready.load(std::memory_order_acquire) < num_threads) {
        sched_yield();
    }
    uint64_t t_wall_0 = timer.now_raw();
    go.store(true, std::memory_order_release);
    for (auto& t : workers) {
        t.join();
    }
    uint64_t t_wall_1 = timer.now_raw();

    std::vector<double> all_samples;
    all_samples.reserve(num_threads * iters_per_thread);
    for (const auto& v : per_thread) {
        all_samples.insert(all_samples.end(), v.begin(), v.end());
    }

    double wall_ns = timer.delta_ns(t_wall_0, t_wall_1);
    double total_ops = static_cast<double>(all_samples.size());
    double agg_ops_sec = (wall_ns > 0.0) ? (total_ops * 1e9 / wall_ns) : 0.0;
    char extra[256];
    std::snprintf(
        extra,
        sizeof(extra),
        "\"threads\": %zu, \"agg_lock_ops_per_sec\": %.2f, \"hinted\": true, "
        "\"safepoint_yields\": %llu, \"mapped_threads\": %llu",
        num_threads,
        agg_ops_sec,
        static_cast<unsigned long long>(safepoint_yields.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(mapped_threads.load(std::memory_order_relaxed)));

    return df_bench::summarize_samples(
        "mutex_convoy_8t_hinted",
        "mutex_convoy",
        "8-thread contended std::mutex with PreemptControlPage + YieldSafePoint(127)",
        all_samples,
        0,
        1,
        extra);
}

struct CtxSimdReport {
    df_bench::BenchStats safepoint_clean_ctx_stats;
    df_bench::BenchStats full_simd_dirty_ctx_stats;
    df_bench::BenchStats cosched_ui_jitter_stats;
    double cosched_simd_mvecs_per_sec{0.0};
    uint64_t cosched_ui_drops{0};
};

inline CtxSimdReport run_safepoint_vs_full_ctx_simd(
    const df_bench::TimerContext& timer,
    size_t switch_iters,
    size_t simd_ui_frames
) {
    CtxSimdReport rep;

    // 5a-1: Minimal-frame SafePoint ping-pong (clean lazy SIMD state)
    {
        std::vector<double> samples;
        samples.reserve(switch_iters);
        std::atomic<uint64_t> turn{0};
        std::atomic<uint64_t> t_handoff{0};
        constexpr size_t warmup = 32;
        const size_t total = warmup + switch_iters;

        std::thread peer([&]() {
            bind_compiler_tls_preempt_ctl(DF_PREEMPT_USER_COOP_RUNTIME);
            for (size_t i = 0; i < total; ++i) {
                while (turn.load(std::memory_order_acquire) != 1ULL) {
                    call_yield_safe_point(DF_YIELD_SAFE_POINT_COOPERATIVE, 0ULL);
                }
                uint64_t t1 = timer.now_raw();
                uint64_t t0 = t_handoff.load(std::memory_order_acquire);
                if (i >= warmup && t0 != 0 && t1 >= t0) {
                    samples.push_back(timer.delta_ns(t0, t1));
                }
                turn.store(0ULL, std::memory_order_release);
                call_yield_safe_point(DF_YIELD_SAFE_POINT_COOPERATIVE, 0ULL);
            }
        });

        bind_compiler_tls_preempt_ctl(DF_PREEMPT_USER_COOP_RUNTIME);
        for (size_t i = 0; i < total; ++i) {
            while (turn.load(std::memory_order_acquire) != 0ULL) {
                call_yield_safe_point(DF_YIELD_SAFE_POINT_COOPERATIVE, 0ULL);
            }
            t_handoff.store(timer.now_raw(), std::memory_order_release);
            turn.store(1ULL, std::memory_order_release);
            call_yield_safe_point(DF_YIELD_SAFE_POINT_COOPERATIVE, 0ULL);
        }
        peer.join();

        rep.safepoint_clean_ctx_stats = df_bench::summarize_samples(
            "ctx_switch_safepoint_clean",
            "ctx_switch",
            "Minimal-frame YieldSafePoint(127) switch with clean lazy SIMD state",
            samples,
            warmup,
            1);
    }

    // 5a-2: Full-frame context switch with dirty NEON/SSE SIMD registers
    {
        std::vector<double> samples;
        samples.reserve(switch_iters);
        std::atomic<uint64_t> turn{0};
        std::atomic<uint64_t> t_handoff{0};
        std::atomic<float> simd_sink{0.0f};
        constexpr size_t warmup = 32;
        const size_t total = warmup + switch_iters;

        std::thread peer([&]() {
            float acc = 1.0f;
            for (size_t i = 0; i < total; ++i) {
                while (turn.load(std::memory_order_acquire) != 1ULL) {
                    acc = simd_burst_4x4(2u, acc);
                    call_legacy_yield();
                }
                uint64_t t1 = timer.now_raw();
                uint64_t t0 = t_handoff.load(std::memory_order_acquire);
                if (i >= warmup && t0 != 0 && t1 >= t0) {
                    samples.push_back(timer.delta_ns(t0, t1));
                }
                acc = simd_burst_4x4(4u, acc);
                turn.store(0ULL, std::memory_order_release);
                call_legacy_yield();
            }
            simd_sink.store(acc, std::memory_order_relaxed);
        });

        float acc = 1.5f;
        for (size_t i = 0; i < total; ++i) {
            while (turn.load(std::memory_order_acquire) != 0ULL) {
                acc = simd_burst_4x4(2u, acc);
                call_legacy_yield();
            }
            acc = simd_burst_4x4(4u, acc);
            t_handoff.store(timer.now_raw(), std::memory_order_release);
            turn.store(1ULL, std::memory_order_release);
            call_legacy_yield();
        }
        peer.join();
        (void)simd_sink.load(std::memory_order_relaxed);

        rep.full_simd_dirty_ctx_stats = df_bench::summarize_samples(
            "ctx_switch_full_simd_dirty",
            "ctx_switch",
            "Full-frame DF_SYS_TASK_YIELD(2) switch with dirty NEON/SSE vector state",
            samples,
            warmup,
            1);
    }

    // 5b: Co-scheduled SIMD vector compute + interactive UI frame loop
    {
        std::atomic<bool> stop{false};
        std::atomic<uint64_t> simd_vecs{0};
        std::atomic<float> simd_acc_sink{0.0f};
        std::atomic<bool> simd_ready{false};

        std::thread simd_thr([&]() {
            bind_compiler_tls_preempt_ctl(DF_PREEMPT_USER_COOP_RUNTIME);
            simd_ready.store(true, std::memory_order_release);
            float acc = 1.0f;
            uint64_t local_vecs = 0;
            constexpr uint32_t rounds = 256u;
            while (!stop.load(std::memory_order_relaxed)) {
                acc = simd_burst_4x4(rounds, acc * 0.001f + 1.0f);
                local_vecs += static_cast<uint64_t>(rounds) * 4ULL;
            }
            simd_vecs.store(local_vecs, std::memory_order_relaxed);
            simd_acc_sink.store(acc, std::memory_order_relaxed);
        });

        while (!simd_ready.load(std::memory_order_acquire)) {
            sched_yield();
        }

        std::vector<double> ui_samples;
        ui_samples.reserve(simd_ui_frames);
        uint64_t drops = 0;
        constexpr size_t warmup = 2;
        uint64_t t_wall_0 = timer.now_raw();
        std::thread ui_thr([&]() {
            bind_compiler_tls_preempt_ctl(0u);
            set_current_thread_interactive();
            constexpr uint64_t cadence_us = 2000ULL;
            constexpr double drop_budget_ns = 16666667.0; // 60 Hz interactive desktop budget
            for (size_t f = 0; f < warmup + simd_ui_frames; ++f) {
                uint64_t t0 = timer.now_raw();
                sleep_us_bench(cadence_us);
                uint64_t t1 = timer.now_raw();
                double elapsed_ns = timer.delta_ns(t0, t1);
                double overshoot_ns = elapsed_ns - static_cast<double>(cadence_us * 1000ULL);
                if (overshoot_ns < 0.0) overshoot_ns = 0.0;
                if (f >= warmup) {
                    ui_samples.push_back(overshoot_ns);
                    if (overshoot_ns > drop_budget_ns) drops++;
                }
            }
        });
        ui_thr.join();
        uint64_t t_wall_1 = timer.now_raw();
        stop.store(true, std::memory_order_release);
        simd_thr.join();
        (void)simd_acc_sink.load(std::memory_order_relaxed);

        double wall_s = timer.delta_ns(t_wall_0, t_wall_1) / 1e9;
        double mvecs_s = (wall_s > 0.0)
            ? (static_cast<double>(simd_vecs.load(std::memory_order_relaxed)) / 1e6 / wall_s)
            : 0.0;
        rep.cosched_simd_mvecs_per_sec = mvecs_s;
        rep.cosched_ui_drops = drops;

        char extra[192];
        std::snprintf(
            extra,
            sizeof(extra),
            "\"simd_mvecs_per_sec\": %.2f, \"ui_frame_drops\": %llu",
            mvecs_s,
            static_cast<unsigned long long>(drops));
        rep.cosched_ui_jitter_stats = df_bench::summarize_samples(
            "simd_cosched_ui_jitter",
            "simd_cosched",
            "Interactive UI cadence jitter co-scheduled with NEON/SSE vector compute",
            ui_samples,
            warmup,
            1,
            extra);
    }

    return rep;
}

struct SoonestIrqReport {
    df_bench::BenchStats irq_wakeup_stats;
    double solo_simd_mvecs_per_sec{0.0};
    double busy_simd_mvecs_per_sec{0.0};
    double simd_retention_pct{100.0};
    uint64_t worker3_coop_yields{0};
};

inline SoonestIrqReport run_all_cores_busy_irq_wakeup(
    const df_bench::TimerContext& timer,
    size_t wake_iters
) {
    SoonestIrqReport rep;

    // Step 1: Solo uncontended single-core SIMD throughput baseline (~25ms)
    {
        volatile float sink = 0.0f;
        uint64_t vecs = 0;
        uint64_t t0 = timer.now_raw();
        float acc = 1.0f;
        for (int b = 0; b < 4000; ++b) {
            acc = simd_burst_4x4(256u, acc * 0.001f + 1.0f);
            vecs += 256ULL * 4ULL;
            if ((b & 63) == 63 && timer.delta_ns(t0, timer.now_raw()) >= 25000000.0) {
                break;
            }
        }
        uint64_t t1 = timer.now_raw();
        sink = acc;
        (void)sink;
        double s = timer.delta_ns(t0, t1) / 1e9;
        rep.solo_simd_mvecs_per_sec = (s > 0.0) ? (static_cast<double>(vecs) / 1e6 / s) : 0.0;
    }

    // Step 2: Saturate all 4 cores (3 hot SIMD critical workers + 1 cooperative outer-loop worker)
    // while an urgent IRQ/IPC waiter blocks on epoll+eventfd (or kqueue+pipe on macOS).
#if defined(__APPLE__)
    int kq = kqueue();
    int req_p[2]{-1, -1};
    int ack_p[2]{-1, -1};
    if (kq < 0 || pipe(req_p) != 0 || pipe(ack_p) != 0) {
        return rep;
    }
    struct kevent kev {};
    EV_SET(&kev, req_p[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    (void)kevent(kq, &kev, 1, nullptr, 0, nullptr);
    int ack_kq = kqueue();
    struct kevent akev {};
    EV_SET(&akev, ack_p[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    (void)kevent(ack_kq, &akev, 1, nullptr, 0, nullptr);
#else
    int efd_req = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int efd_ack = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int ep_waiter = epoll_create1(EPOLL_CLOEXEC);
    int ep_sender = epoll_create1(EPOLL_CLOEXEC);
    if (efd_req < 0 || efd_ack < 0 || ep_waiter < 0 || ep_sender < 0) {
        return rep;
    }
    struct epoll_event ev1 {};
    ev1.events = EPOLLIN;
    ev1.data.u64 = 1ULL;
    epoll_ctl(ep_waiter, EPOLL_CTL_ADD, efd_req, &ev1);
    struct epoll_event ev2 {};
    ev2.events = EPOLLIN;
    ev2.data.u64 = 2ULL;
    epoll_ctl(ep_sender, EPOLL_CTL_ADD, efd_ack, &ev2);
#endif

    std::atomic<bool> stop{false};
    std::atomic<bool> start_busy{false};
    std::atomic<size_t> ready_cores{0};
    std::atomic<uint64_t> simd_total_vecs{0};
    std::atomic<uint64_t> coop_yields{0};

    std::vector<std::thread> simd_cores;
    simd_cores.reserve(3);
    for (int c = 0; c < 3; ++c) {
        simd_cores.emplace_back([&, c]() {
            bind_compiler_tls_preempt_ctl(DF_PREEMPT_USER_COOP_RUNTIME);
            ready_cores.fetch_add(1, std::memory_order_release);
            while (!start_busy.load(std::memory_order_acquire) &&
                   !stop.load(std::memory_order_relaxed)) {
                sched_yield();
            }
            float acc = 1.0f + static_cast<float>(c) * 0.1f;
            uint64_t local_vecs = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                acc = simd_burst_4x4(256u, acc * 0.001f + 1.0f);
                local_vecs += 256ULL * 4ULL;
            }
            if (acc < -1e30f) simd_total_vecs.fetch_add(1, std::memory_order_relaxed);
            simd_total_vecs.fetch_add(local_vecs, std::memory_order_relaxed);
        });
    }

    // Core 3: Cooperative non-SIMD outer loop yielding promptly at safe points
    std::thread coop_core([&]() {
        bool mapped = false;
        df_preempt_control_page_t* ctl = bind_thread_preempt_ctl(DF_PREEMPT_USER_COOP_RUNTIME, &mapped);
#if defined(DF_HAS_SCHED_HINTS) && defined(__ELF__)
        if (mapped && ctl != nullptr) {
            __df_preempt_ctl_ptr = ctl;
        }
#else
        (void)mapped;
#endif
        ready_cores.fetch_add(1, std::memory_order_release);
        uint64_t acc = 1;
        uint64_t y = 0;
        while (!stop.load(std::memory_order_relaxed)) {
            for (int i = 0; i < 64; ++i) {
                acc = acc * 1103515245ULL + 12345ULL;
            }
            if (__atomic_load_n(&ctl->preempt_requested, __ATOMIC_ACQUIRE) != 0u) {
                call_yield_safe_point(DF_YIELD_SAFE_POINT_COOPERATIVE, 0ULL);
                y++;
            }
        }
        if (acc == 0ULL) coop_yields.fetch_add(1, std::memory_order_relaxed);
        coop_yields.store(y, std::memory_order_relaxed);
    });

    while (ready_cores.load(std::memory_order_acquire) < 4) {
        sched_yield();
    }

    constexpr size_t warmup = 16;
    const size_t total = warmup + wake_iters;
    std::vector<double> samples;
    samples.reserve(wake_iters);
    std::atomic<bool> waiter_armed{false};
    std::atomic<uint64_t> t_send_raw{0};

    std::thread waiter([&]() {
        set_current_thread_interactive();
        for (size_t i = 0; i < total; ++i) {
            waiter_armed.store(true, std::memory_order_release);
#if defined(__APPLE__)
            struct kevent rev {};
            int n = kevent(kq, nullptr, 0, &rev, 1, nullptr);
            uint64_t t_wake = timer.now_raw();
            if (n > 0) {
                uint8_t b[8];
                (void)read(req_p[0], b, sizeof(b));
            }
#else
            struct epoll_event rev {};
            int n = epoll_wait(ep_waiter, &rev, 1, 2000);
            uint64_t t_wake = timer.now_raw();
            if (n > 0) {
                uint64_t v = 0;
                (void)read(efd_req, &v, sizeof(v));
            }
#endif
            uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
            if (i >= warmup && n > 0 && t_wake >= t0) {
                samples.push_back(timer.delta_ns(t0, t_wake));
            }
            waiter_armed.store(false, std::memory_order_release);
#if defined(__APPLE__)
            uint8_t one = 1;
            (void)write(ack_p[1], &one, 1);
#else
            uint64_t one = 1ULL;
            (void)write(efd_ack, &one, sizeof(one));
#endif
        }
    });

    uint64_t t_busy_0 = timer.now_raw();
    start_busy.store(true, std::memory_order_release);
    for (size_t i = 0; i < total; ++i) {
        while (!waiter_armed.load(std::memory_order_acquire)) {
            sched_yield();
        }
        sched_yield();
        t_send_raw.store(timer.now_raw(), std::memory_order_release);
#if defined(__APPLE__)
        uint8_t one = 1;
        (void)write(req_p[1], &one, 1);
        struct kevent aout {};
        if (kevent(ack_kq, nullptr, 0, &aout, 1, nullptr) > 0) {
            uint8_t b[8];
            (void)read(ack_p[0], b, sizeof(b));
        }
#else
        uint64_t one = 1ULL;
        (void)write(efd_req, &one, sizeof(one));
        struct epoll_event aout {};
        if (epoll_wait(ep_sender, &aout, 1, 2000) > 0) {
            uint64_t v = 0;
            (void)read(efd_ack, &v, sizeof(v));
        }
#endif
    }
    uint64_t t_busy_1 = timer.now_raw();

    stop.store(true, std::memory_order_release);
    waiter.join();
    coop_core.join();
    for (auto& t : simd_cores) {
        t.join();
    }
    uint64_t t_join_1 = timer.now_raw();
    (void)t_busy_1;

#if defined(__APPLE__)
    close(req_p[0]); close(req_p[1]);
    close(ack_p[0]); close(ack_p[1]);
    close(kq); close(ack_kq);
#else
    close(efd_req); close(efd_ack);
    close(ep_waiter); close(ep_sender);
#endif

    double busy_s = timer.delta_ns(t_busy_0, t_join_1) / 1e9;
    // Average per-core SIMD throughput vs solo single-core SIMD throughput
    rep.busy_simd_mvecs_per_sec = (busy_s > 0.0)
        ? (static_cast<double>(simd_total_vecs.load(std::memory_order_relaxed)) / 1e6 / (busy_s * 3.0))
        : 0.0;
    rep.simd_retention_pct = (rep.solo_simd_mvecs_per_sec > 0.0)
        ? (100.0 * rep.busy_simd_mvecs_per_sec / rep.solo_simd_mvecs_per_sec)
        : 100.0;
    rep.worker3_coop_yields = coop_yields.load(std::memory_order_relaxed);

    char extra[256];
    std::snprintf(
        extra,
        sizeof(extra),
        "\"solo_simd_mvecs_s\": %.2f, \"busy_simd_per_core_mvecs_s\": %.2f, "
        "\"simd_retention_pct\": %.2f, \"worker3_coop_yields\": %llu",
        rep.solo_simd_mvecs_per_sec,
        rep.busy_simd_mvecs_per_sec,
        rep.simd_retention_pct,
        static_cast<unsigned long long>(rep.worker3_coop_yields));
    rep.irq_wakeup_stats = df_bench::summarize_samples(
        "all_cores_busy_irq_wakeup",
        "soonest_release",
        "Blocked epoll/eventfd wakeup latency across 4 saturated cores (target <= 15us)",
        samples,
        warmup,
        1,
        extra);
    return rep;
}

} // namespace df_sched_bench
