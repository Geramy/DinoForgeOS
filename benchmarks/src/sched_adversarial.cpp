/*
 * benchmarks/src/sched_adversarial.cpp
 *
 * Adversarial preemption & unhinted mutex baseline module.
 * MUST be compiled WITHOUT `-fdinoforge-sched-hints` so adversarial spin and
 * forged critical-section threads emit zero compiler safe-points or `.dinoforge.sched` ranges.
 */
#include "sched_adversarial.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <sched.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <pthread/qos.h>
#include <sys/event.h>
#else
#include <sys/epoll.h>
#include <sys/eventfd.h>
#endif

namespace df_sched_bench {

namespace {

thread_local df_preempt_control_page_t g_fallback_ctl_page{
    0u, 0u, 0ULL, 0ULL, 0u, 0u, 1u, 128u, {0ULL, 0ULL, 0ULL},
    0u, 0u, 0ULL, 0ULL, {0ULL, 0ULL, 0ULL, 0ULL, 0ULL}};

inline void sleep_us(uint64_t us) noexcept {
    struct timespec req {};
    req.tv_sec = static_cast<time_t>(us / 1000000ULL);
    req.tv_nsec = static_cast<long>((us % 1000000ULL) * 1000ULL);
    nanosleep(&req, nullptr);
}

inline void cpu_relax_nocoop() noexcept {
#if defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

struct WakeChannel {
#if defined(__APPLE__)
    int kq{-1};
    int pipe_fds[2]{-1, -1};
#else
    int ep{-1};
    int efd{-1};
#endif

    bool open() noexcept {
#if defined(__APPLE__)
        kq = kqueue();
        if (pipe(pipe_fds) != 0) {
            close_all();
            return false;
        }
        struct kevent kev {};
        EV_SET(&kev, pipe_fds[0], EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        if (kq < 0 || kevent(kq, &kev, 1, nullptr, 0, nullptr) < 0) {
            close_all();
            return false;
        }
        return true;
#else
        efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        ep = epoll_create1(EPOLL_CLOEXEC);
        if (efd < 0 || ep < 0) {
            close_all();
            return false;
        }
        struct epoll_event ev {};
        ev.events = EPOLLIN;
        ev.data.u64 = 1ULL;
        if (epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) != 0) {
            close_all();
            return false;
        }
        return true;
#endif
    }

    void signal() noexcept {
#if defined(__APPLE__)
        uint8_t b = 1;
        (void)write(pipe_fds[1], &b, 1);
#else
        uint64_t one = 1ULL;
        (void)write(efd, &one, sizeof(one));
#endif
    }

    bool wait_and_drain(int timeout_ms) noexcept {
#if defined(__APPLE__)
        struct kevent out_ev {};
        struct timespec ts {};
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (timeout_ms % 1000) * 1000000L;
        int n = kevent(kq, nullptr, 0, &out_ev, 1, &ts);
        if (n > 0) {
            uint8_t buf[16];
            (void)read(pipe_fds[0], buf, sizeof(buf));
            return true;
        }
        return false;
#else
        struct epoll_event out_ev {};
        int n = epoll_wait(ep, &out_ev, 1, timeout_ms);
        if (n > 0) {
            uint64_t val = 0;
            (void)read(efd, &val, sizeof(val));
            return true;
        }
        return false;
#endif
    }

    void close_all() noexcept {
#if defined(__APPLE__)
        if (pipe_fds[0] >= 0) close(pipe_fds[0]);
        if (pipe_fds[1] >= 0) close(pipe_fds[1]);
        if (kq >= 0) close(kq);
        pipe_fds[0] = pipe_fds[1] = kq = -1;
#else
        if (efd >= 0) close(efd);
        if (ep >= 0) close(ep);
        efd = ep = -1;
#endif
    }
};

static double run_wake_probes_under_saturation(
    const df_bench::TimerContext& timer,
    size_t probes,
    std::vector<double>& samples_ns
) {
    WakeChannel req_ch;
    WakeChannel ack_ch;
    if (!req_ch.open() || !ack_ch.open()) {
        req_ch.close_all();
        ack_ch.close_all();
        return 0.0;
    }

    std::atomic<bool> waiter_ready{false};
    std::atomic<bool> stop_waiter{false};
    std::atomic<uint64_t> t_send_raw{0};

    std::thread waiter([&]() {
        set_current_thread_interactive();
        for (size_t i = 0; i < probes && !stop_waiter.load(std::memory_order_acquire); ++i) {
            waiter_ready.store(true, std::memory_order_release);
            bool ok = req_ch.wait_and_drain(500);
            uint64_t t_wake = timer.now_raw();
            uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
            if (ok && t0 != 0 && t_wake >= t0) {
                samples_ns.push_back(timer.delta_ns(t0, t_wake));
            }
            waiter_ready.store(false, std::memory_order_release);
            ack_ch.signal();
        }
    });

    for (size_t i = 0; i < probes; ++i) {
        while (!waiter_ready.load(std::memory_order_acquire)) {
            sched_yield();
        }
        sched_yield();
        t_send_raw.store(timer.now_raw(), std::memory_order_release);
        req_ch.signal();
        (void)ack_ch.wait_and_drain(500);
    }

    stop_waiter.store(true, std::memory_order_release);
    waiter.join();
    req_ch.close_all();
    ack_ch.close_all();
    return samples_ns.empty() ? 0.0 : samples_ns.back();
}

} // namespace

void init_sched_timer(df_bench::TimerContext& timer, const char* self_exe_path) noexcept {
    timer.init(self_exe_path);
#if defined(__dinoforge__)
    if (!timer.use_hw_counter) {
        // Probe whether kernel DF_SYS_CLOCK_NOW_NS (4) now provides sub-tick resolution.
        uint64_t t0 = df_bench::clock_monotonic_ns();
        volatile uint64_t sink = 0;
        uint64_t t1 = t0;
        for (int i = 0; i < 4000; ++i) {
            sink += static_cast<uint64_t>(i);
            t1 = df_bench::clock_monotonic_ns();
            if (t1 > t0 && (t1 - t0) < 1000000ULL) {
                timer.freq_hz = 1000000000ULL;
                timer.ticks_to_ns = 1.0;
                timer.source = "clock_gettime_subtick_ns";
                return;
            }
        }
        (void)sink;
    }
#endif
}

void set_current_thread_interactive() noexcept {
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#else
    struct sched_param sp {};
    sp.sched_priority = 40;
    if (pthread_setschedparam(pthread_self(), SCHED_RR, &sp) != 0) {
        sp.sched_priority = 1;
        (void)pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    }
#endif
}

df_preempt_control_page_t* bind_thread_preempt_ctl(uint32_t user_flags, bool* kernel_mapped) noexcept {
#if defined(__dinoforge__)
    df_ssize_t va = df_syscall6(
        DF_SYS_PREEMPT_CTL_MAP,
        static_cast<uint64_t>(user_flags),
        0, 0, 0, 0, 0);
    if (va >= 0x1000) {
        if (kernel_mapped) *kernel_mapped = true;
        return reinterpret_cast<df_preempt_control_page_t*>(static_cast<uintptr_t>(va));
    }
#else
    (void)user_flags;
#endif
    if (kernel_mapped) *kernel_mapped = false;
    return &g_fallback_ctl_page;
}

void call_yield_safe_point(uint64_t flags, uint64_t pc) noexcept {
#if defined(__dinoforge__)
    (void)df_syscall6(DF_SYS_YIELD_SAFE_POINT, flags, pc, 0, 0, 0, 0);
#else
    (void)flags;
    (void)pc;
    sched_yield();
#endif
}

void call_legacy_yield() noexcept {
#if defined(__dinoforge__)
    (void)df_syscall6(DF_SYS_TASK_YIELD, 0, 0, 0, 0, 0, 0);
#else
    sched_yield();
#endif
}

AdversarialSpinReport run_adversarial_spin_loop(
    const df_bench::TimerContext& timer,
    size_t num_spinners,
    size_t ui_frames,
    size_t wakeup_probes
) {
    AdversarialSpinReport rep;
    std::atomic<bool> stop{false};
    std::atomic<size_t> ready_cnt{0};
    std::atomic<uint64_t> total_iters{0};
    std::atomic<uint64_t> total_seq_deltas{0};
    std::atomic<uint64_t> total_gaps{0};

    std::vector<std::thread> spinners;
    spinners.reserve(num_spinners);

    for (size_t w = 0; w < num_spinners; ++w) {
        spinners.emplace_back([&]() {
            bool mapped = false;
            df_preempt_control_page_t* ctl = bind_thread_preempt_ctl(0u, &mapped);
            (void)mapped;
            ready_cnt.fetch_add(1, std::memory_order_release);

            uint64_t local_iters = 0;
            uint64_t seq_deltas = 0;
            uint64_t gaps = 0;
            uint64_t acc = 0x123456789abcdef0ULL;
            uint64_t last_seq = __atomic_load_n(&ctl->preempt_seq, __ATOMIC_RELAXED);
            uint64_t prev_raw = timer.now_raw();

            // Adversarial infinite spin: pure Ring-3 CPU loop, NEVER calls YieldSafePoint / sched_yield,
            // and explicitly IGNORES ctl->preempt_requested!
            while (!stop.load(std::memory_order_relaxed)) {
                for (int k = 0; k < 256; ++k) {
                    acc = acc * 6364136223846793005ULL + static_cast<uint64_t>(k) + 1ULL;
                }
                if ((local_iters & 15ULL) == 0ULL) {
                    uint64_t cur_raw = timer.now_raw();
                    if (timer.delta_ns(prev_raw, cur_raw) > 50000.0) {
                        gaps++;
                    }
                    prev_raw = cur_raw;
                }

                uint64_t cur_seq = __atomic_load_n(&ctl->preempt_seq, __ATOMIC_RELAXED);
                if (cur_seq != last_seq) {
                    seq_deltas++;
                    last_seq = cur_seq;
                }
                local_iters++;
            }
            if (acc == 0ULL) total_iters.fetch_add(1, std::memory_order_relaxed);

            total_iters.fetch_add(local_iters, std::memory_order_relaxed);
            total_seq_deltas.fetch_add(seq_deltas, std::memory_order_relaxed);
            total_gaps.fetch_add(gaps, std::memory_order_relaxed);
        });
    }

    while (ready_cnt.load(std::memory_order_acquire) < num_spinners) {
        sched_yield();
    }

    // Co-scheduled UI/audio 2ms cadence loop + saturated wake probes
    std::vector<double> ui_samples;
    ui_samples.reserve(ui_frames);
    uint64_t drops = 0;

    std::thread ui_thr([&]() {
        set_current_thread_interactive();
        constexpr uint64_t cadence_us = 2000ULL;
        constexpr double drop_budget_ns = 8333333.0; // 120 Hz frame budget
        for (size_t f = 0; f < ui_frames; ++f) {
            uint64_t t0 = timer.now_raw();
            sleep_us(cadence_us);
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

    std::vector<double> wake_samples;
    wake_samples.reserve(wakeup_probes);
    (void)run_wake_probes_under_saturation(timer, wakeup_probes, wake_samples);

    ui_thr.join();
    stop.store(true, std::memory_order_release);
    for (auto& t : spinners) {
        t.join();
    }

    rep.ui_frame_drops = drops;
    rep.spin_preempt_seq_deltas = total_seq_deltas.load(std::memory_order_relaxed);
    rep.spin_observed_gaps = total_gaps.load(std::memory_order_relaxed);
    rep.spin_yield_calls = 0;
    rep.spin_total_iters = total_iters.load(std::memory_order_relaxed);
    rep.ui_cadence_stats = df_bench::summarize_samples(
        "adv_spin_ui_jitter",
        "adversarial",
        "UI/audio 2ms cadence overshoot against uncooperative spin loops",
        ui_samples,
        0,
        1);
    rep.hard_preempt_wakeup_stats = df_bench::summarize_samples(
        "adv_spin_hard_preempt_wake",
        "adversarial",
        "Wakeup latency forcing hard preemption of non-yielding spin loop (target <= 50us)",
        wake_samples,
        0,
        1);
    return rep;
}

AdversarialForgedCritReport run_adversarial_forged_crit(
    const df_bench::TimerContext& timer,
    size_t num_malicious,
    size_t ui_frames,
    size_t wakeup_probes
) {
    AdversarialForgedCritReport rep;
    std::atomic<bool> stop{false};
    std::atomic<bool> stop_sibling{false};
    std::atomic<size_t> ready_cnt{0};
    std::atomic<uint64_t> max_strikes{0};
    std::atomic<uint64_t> throttled_cnt{0};
    std::atomic<uint64_t> mapped_cnt{0};
    std::atomic<uint64_t> sibling_iters{0};

    std::vector<std::thread> bad_threads;
    bad_threads.reserve(num_malicious);

    for (size_t w = 0; w < num_malicious; ++w) {
        bad_threads.emplace_back([&]() {
            bool mapped = false;
            df_preempt_control_page_t* ctl = bind_thread_preempt_ctl(0u, &mapped);
            if (mapped) {
                mapped_cnt.fetch_add(1, std::memory_order_relaxed);
            }
            // Forged permanent critical section outside `.dinoforge.sched` PC ranges.
            __atomic_store_n(&ctl->crit_pc_hint, 0x1000ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&ctl->in_critical_section, 1u, __ATOMIC_RELEASE);
            ready_cnt.fetch_add(1, std::memory_order_release);

            while (!stop.load(std::memory_order_relaxed)) {
                __atomic_store_n(&ctl->in_critical_section, 1u, __ATOMIC_RELEASE);
                cpu_relax_nocoop();
            }

            uint32_t strikes = __atomic_load_n(&ctl->abuse_strikes, __ATOMIC_ACQUIRE);
            uint32_t flags = __atomic_load_n(&ctl->flags, __ATOMIC_ACQUIRE);
            uint64_t prev_max = max_strikes.load(std::memory_order_relaxed);
            while (strikes > prev_max &&
                   !max_strikes.compare_exchange_weak(prev_max, strikes)) {}
            if ((flags & DF_PREEMPT_CTL_THROTTLED) != 0u || strikes >= 3u) {
                throttled_cnt.fetch_add(1, std::memory_order_relaxed);
            }
            __atomic_store_n(&ctl->in_critical_section, 0u, __ATOMIC_RELEASE);
        });
    }

    while (ready_cnt.load(std::memory_order_acquire) < num_malicious) {
        sched_yield();
    }

    std::thread sibling([&]() {
        uint64_t it = 0;
        while (!stop_sibling.load(std::memory_order_relaxed)) {
            it++;
            if ((it & 63ULL) == 0ULL) {
                sleep_us(12000);
            }
        }
        sibling_iters.store(it, std::memory_order_relaxed);
    });

    std::vector<double> ui_samples;
    ui_samples.reserve(ui_frames);
    uint64_t drops = 0;

    std::thread ui_thr([&]() {
        set_current_thread_interactive();
        constexpr uint64_t cadence_us = 2000ULL;
        constexpr double drop_budget_ns = 8333333.0;
        for (size_t f = 0; f < ui_frames; ++f) {
            uint64_t t0 = timer.now_raw();
            sleep_us(cadence_us);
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

    std::vector<double> wake_samples;
    wake_samples.reserve(wakeup_probes);
    (void)run_wake_probes_under_saturation(timer, wakeup_probes, wake_samples);

    ui_thr.join();
    stop_sibling.store(true, std::memory_order_release);
    sibling.join();
    // With zero Ready RT/UI tasks competing, allow >= 5 kernel 50ms quanta to expire
    // while all 4 malicious threads hold forged in_critical_section=1.
    uint64_t t_soak_0 = timer.now_raw();
    sleep_us(260000);
    (void)t_soak_0;
    stop.store(true, std::memory_order_release);
    for (auto& t : bad_threads) {
        t.join();
    }

    rep.ui_frame_drops = drops;
    rep.max_abuse_strikes = max_strikes.load(std::memory_order_relaxed);
    rep.throttled_workers = throttled_cnt.load(std::memory_order_relaxed);
    rep.sibling_progress_iters = sibling_iters.load(std::memory_order_relaxed);
    rep.mapped_workers = mapped_cnt.load(std::memory_order_relaxed);
    rep.ui_cadence_stats = df_bench::summarize_samples(
        "adv_forged_crit_ui_jitter",
        "adversarial",
        "UI/audio 2ms cadence overshoot against forged in_critical_section=1 abusers",
        ui_samples,
        0,
        1);
    rep.hard_preempt_wakeup_stats = df_bench::summarize_samples(
        "adv_forged_crit_preempt_wake",
        "adversarial",
        "Wakeup latency forcing grace revocation & hard preemption (target <= 50us)",
        wake_samples,
        0,
        1);
    return rep;
}

df_bench::BenchStats run_unhinted_mutex_convoy_8t(
    const df_bench::TimerContext& timer,
    size_t num_threads,
    size_t iters_per_thread
) {
    pthread_mutex_t mtx;
    pthread_mutex_init(&mtx, nullptr);
    volatile uint64_t shared_acc = 0;

    std::atomic<size_t> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::vector<double>> per_thread(num_threads);
    std::vector<std::thread> workers;
    workers.reserve(num_threads);

    uint64_t t_wall_0 = timer.now_raw();
    for (size_t tid = 0; tid < num_threads; ++tid) {
        per_thread[tid].reserve(iters_per_thread);
        workers.emplace_back([&, tid]() {
            ready.fetch_add(1, std::memory_order_release);
            while (!go.load(std::memory_order_acquire)) {
                sched_yield();
            }
            for (size_t i = 0; i < iters_per_thread; ++i) {
                uint64_t t0 = timer.now_raw();
                pthread_mutex_lock(&mtx);
                uint64_t acc = shared_acc;
                for (int k = 0; k < 64; ++k) {
                    acc = acc * 6364136223846793005ULL + 1442695040888963407ULL + static_cast<uint64_t>(k);
                }
                shared_acc = acc;
                pthread_mutex_unlock(&mtx);
                uint64_t t1 = timer.now_raw();
                per_thread[tid].push_back(timer.delta_ns(t0, t1));
            }
        });
    }

    while (ready.load(std::memory_order_acquire) < num_threads) {
        sched_yield();
    }
    t_wall_0 = timer.now_raw();
    go.store(true, std::memory_order_release);
    for (auto& t : workers) {
        t.join();
    }
    uint64_t t_wall_1 = timer.now_raw();
    pthread_mutex_destroy(&mtx);

    std::vector<double> all_samples;
    all_samples.reserve(num_threads * iters_per_thread);
    for (const auto& v : per_thread) {
        all_samples.insert(all_samples.end(), v.begin(), v.end());
    }

    double wall_ns = timer.delta_ns(t_wall_0, t_wall_1);
    double total_ops = static_cast<double>(all_samples.size());
    double agg_ops_sec = (wall_ns > 0.0) ? (total_ops * 1e9 / wall_ns) : 0.0;
    char extra[192];
    std::snprintf(
        extra,
        sizeof(extra),
        "\"threads\": %zu, \"agg_lock_ops_per_sec\": %.2f, \"hinted\": false",
        num_threads,
        agg_ops_sec);

    return df_bench::summarize_samples(
        "mutex_convoy_8t_unhinted",
        "mutex_convoy",
        "8-thread contended pthread_mutex (unhinted, no YieldSafePoint)",
        all_samples,
        0,
        1,
        extra);
}

} // namespace df_sched_bench
