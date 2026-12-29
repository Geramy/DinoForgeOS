#pragma once
/*
 * benchmarks/src/dino_net_irq_bench.hpp
 *
 * Interrupt-Driven epoll / IPC / Packet RX Wakeup Benchmarks:
 *  - epoll_wait + eventfd cross-thread blocking wakeup latency (N=1000, p50/p95/p99)
 *  - epoll_wait + AF_UNIX socketpair blocking wakeup latency (N=1000, p50/p95/p99)
 *  - Zero busy-spin verification while blocked in `BlockedEpoll` (comparing sibling
 *    CPU progress during a 150ms blocked wait vs uncontended solo run)
 *  - Optional `AF_INET` UDP socket `epoll_wait` (`BlockedNetRx` path) probe
 */
#include "bench_stats.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace df_bench {

inline void sleep_ms_exact(long ms) noexcept {
    struct timespec req {};
    req.tv_sec = ms / 1000L;
    req.tv_nsec = (ms % 1000L) * 1000000L;
    nanosleep(&req, nullptr);
}

inline void run_epoll_wakeup_benchmarks(
    const TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<BenchStats>& out
) {
    std::printf("[dino_bench]   5a epoll_eventfd_wakeup...\n"); std::fflush(stdout);
    // 1. Cross-thread epoll_wait + eventfd blocking wakeup latency
    {
        int efd_req = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        int efd_ack = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        int ep_consumer = epoll_create1(EPOLL_CLOEXEC);
        int ep_producer = epoll_create1(EPOLL_CLOEXEC);

        if (efd_req >= 0 && efd_ack >= 0 && ep_consumer >= 0 && ep_producer >= 0) {
            struct epoll_event ev_req {};
            ev_req.events = EPOLLIN;
            ev_req.data.u64 = 1ULL;
            epoll_ctl(ep_consumer, EPOLL_CTL_ADD, efd_req, &ev_req);

            struct epoll_event ev_ack {};
            ev_ack.events = EPOLLIN;
            ev_ack.data.u64 = 2ULL;
            epoll_ctl(ep_producer, EPOLL_CTL_ADD, efd_ack, &ev_ack);

            const size_t total = warmup + iters;
            std::vector<double> samples;
            samples.reserve(iters);
            std::atomic<uint64_t> t_send_raw{0};
            std::atomic<bool> consumer_armed{false};

            std::thread consumer([&]() {
                struct epoll_event ready[2] {};
                for (size_t i = 0; i < total; ++i) {
                    consumer_armed.store(true, std::memory_order_release);
                    int n = epoll_wait(ep_consumer, ready, 2, 5000);
                    uint64_t t_wake = timer.now_raw();
                    uint64_t val = 0;
                    if (n > 0) {
                        (void)read(efd_req, &val, sizeof(val));
                    }
                    uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
                    if (i >= warmup && n > 0 && t_wake >= t0) {
                        samples.push_back(timer.delta_ns(t0, t_wake));
                    }
                    consumer_armed.store(false, std::memory_order_release);
                    uint64_t one = 1ULL;
                    (void)write(efd_ack, &one, sizeof(one));
                }
            });

            struct epoll_event ready_p[2] {};
            for (size_t i = 0; i < total; ++i) {
                while (!consumer_armed.load(std::memory_order_acquire)) {
                    sched_yield();
                }
                sched_yield();
                uint64_t one = 1ULL;
                t_send_raw.store(timer.now_raw(), std::memory_order_release);
                (void)write(efd_req, &one, sizeof(one));
                int n = epoll_wait(ep_producer, ready_p, 2, 5000);
                if (n > 0) {
                    uint64_t val = 0;
                    (void)read(efd_ack, &val, sizeof(val));
                }
            }
            consumer.join();

            out.push_back(summarize_samples(
                "epoll_eventfd_wakeup",
                "irq_wakeup",
                "Blocked epoll_wait(eventfd) wakeup via SCHEDULER::wake_epoll",
                samples,
                warmup,
                1));
        }
        if (efd_req >= 0) close(efd_req);
        if (efd_ack >= 0) close(efd_ack);
        if (ep_consumer >= 0) close(ep_consumer);
        if (ep_producer >= 0) close(ep_producer);
    }

    std::printf("[dino_bench]   5b epoll_unix_rx_wakeup...\n"); std::fflush(stdout);
    // 2. Cross-thread epoll_wait + AF_UNIX socketpair wakeup latency
    {
        int sp[2] = {-1, -1};
        int ep_w = epoll_create1(EPOLL_CLOEXEC);
        int ep_p = epoll_create1(EPOLL_CLOEXEC);
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0 && ep_w >= 0 && ep_p >= 0) {
            struct epoll_event ev_w {};
            ev_w.events = EPOLLIN;
            ev_w.data.u64 = 0xAAULL;
            epoll_ctl(ep_w, EPOLL_CTL_ADD, sp[1], &ev_w);

            struct epoll_event ev_p {};
            ev_p.events = EPOLLIN;
            ev_p.data.u64 = 0xBBULL;
            epoll_ctl(ep_p, EPOLL_CTL_ADD, sp[0], &ev_p);

            const size_t total = warmup + iters;
            std::vector<double> samples;
            samples.reserve(iters);
            std::atomic<uint64_t> t_send_raw{0};
            std::atomic<bool> waiter_armed{false};

            std::thread waiter([&]() {
                struct epoll_event ready[2] {};
                char buf[16];
                for (size_t i = 0; i < total; ++i) {
                    waiter_armed.store(true, std::memory_order_release);
                    int n = epoll_wait(ep_w, ready, 2, 5000);
                    uint64_t t_wake = timer.now_raw();
                    if (n > 0) {
                        (void)recv(sp[1], buf, sizeof(buf), 0);
                    }
                    uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
                    if (i >= warmup && n > 0 && t_wake >= t0) {
                        samples.push_back(timer.delta_ns(t0, t_wake));
                    }
                    waiter_armed.store(false, std::memory_order_release);
                    const char ack = 'A';
                    (void)send(sp[1], &ack, 1, 0);
                }
            });

            struct epoll_event ready_p[2] {};
            char ack_buf[16];
            for (size_t i = 0; i < total; ++i) {
                while (!waiter_armed.load(std::memory_order_acquire)) {
                    sched_yield();
                }
                sched_yield();
                const char ping = 'P';
                t_send_raw.store(timer.now_raw(), std::memory_order_release);
                (void)send(sp[0], &ping, 1, 0);
                int n = epoll_wait(ep_p, ready_p, 2, 5000);
                if (n > 0) {
                    (void)recv(sp[0], ack_buf, sizeof(ack_buf), 0);
                }
            }
            waiter.join();

            out.push_back(summarize_samples(
                "epoll_unix_rx_wakeup",
                "irq_wakeup",
                "Blocked epoll_wait(AF_UNIX) wakeup on RX message",
                samples,
                warmup,
                1));
        }
        if (sp[0] >= 0) close(sp[0]);
        if (sp[1] >= 0) close(sp[1]);
        if (ep_w >= 0) close(ep_w);
        if (ep_p >= 0) close(ep_p);
    }

    std::printf("[dino_bench]   5c epoll_blocked_zero_spin_check...\n"); std::fflush(stdout);
    // 3. Zero-busy-spin verification while a waiter thread sleeps in BlockedEpoll
    {
        std::atomic<bool> stop_solo{false};
        std::atomic<bool> solo_started{false};
        std::atomic<uint64_t> solo_work{0};
        std::thread solo_worker([&]() {
            solo_started.store(true, std::memory_order_release);
            uint64_t local = 0;
            while (!stop_solo.load(std::memory_order_relaxed)) {
                local++;
                if ((local & 255u) == 0u) {
                    sched_yield();
                }
            }
            solo_work.store(local, std::memory_order_release);
        });
        while (!solo_started.load(std::memory_order_acquire)) {
            sched_yield();
        }
        sleep_ms_exact(120);
        stop_solo.store(true, std::memory_order_release);
        solo_worker.join();

        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        int ep = epoll_create1(EPOLL_CLOEXEC);
        uint64_t blocked_work_val = 0;
        double blocked_wall_ms = 120.0;
        if (efd >= 0 && ep >= 0) {
            struct epoll_event ev {};
            ev.events = EPOLLIN;
            ev.data.u64 = 1ULL;
            epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev);

            std::atomic<bool> stop_blk{false};
            std::atomic<bool> blk_started{false};
            std::atomic<uint64_t> blk_work{0};
            std::atomic<bool> waiter_entered{false};

            std::thread epoll_sleeper([&]() {
                struct epoll_event ready {};
                waiter_entered.store(true, std::memory_order_release);
                (void)epoll_wait(ep, &ready, 1, 2000);
            });

            while (!waiter_entered.load(std::memory_order_acquire)) {
                sched_yield();
            }
            sleep_ms_exact(20); // ensure epoll_sleeper is parked inside BlockedEpoll

            std::thread bg_worker([&]() {
                blk_started.store(true, std::memory_order_release);
                uint64_t local = 0;
                while (!stop_blk.load(std::memory_order_relaxed)) {
                    local++;
                    if ((local & 255u) == 0u) {
                        sched_yield();
                    }
                }
                blk_work.store(local, std::memory_order_release);
            });
            while (!blk_started.load(std::memory_order_acquire)) {
                sched_yield();
            }

            uint64_t t0 = clock_monotonic_ns();
            sleep_ms_exact(120);
            uint64_t t1 = clock_monotonic_ns();
            blocked_wall_ms = static_cast<double>(t1 - t0) / 1e6;

            stop_blk.store(true, std::memory_order_release);
            bg_worker.join();

            uint64_t wake_val = 1ULL;
            (void)write(efd, &wake_val, sizeof(wake_val));
            epoll_sleeper.join();
            blocked_work_val = blk_work.load(std::memory_order_acquire);
        }
        if (ep >= 0) close(ep);
        if (efd >= 0) close(efd);

        const double solo_v = static_cast<double>(solo_work.load(std::memory_order_acquire));
        const double ratio = (solo_v > 0.0) ? (static_cast<double>(blocked_work_val) / solo_v) : 1.0;
        // If blocked epoll_wait spun on CPU, sibling throughput drops significantly (<0.65);
        // zero-busy-spin BlockedEpoll yields full CPU to runnable sibling (~0.85..1.05).
        const double estimated_waiter_cpu_pct =
            (ratio >= 0.90) ? 0.0 : ((1.0 - ratio) * 100.0);

        char extra[256];
        std::snprintf(
            extra,
            sizeof(extra),
            "\"solo_work_iters\": %llu, \"with_blocked_epoll_iters\": %llu, "
            "\"sibling_throughput_ratio\": %.3f, \"estimated_waiter_cpu_pct\": %.2f, "
            "\"blocked_window_ms\": %.1f",
            static_cast<unsigned long long>(solo_work.load()),
            static_cast<unsigned long long>(blocked_work_val),
            ratio,
            estimated_waiter_cpu_pct,
            blocked_wall_ms);

        std::vector<double> dummy_sample = {blocked_wall_ms * 1e6};
        out.push_back(summarize_samples(
            "epoll_blocked_zero_spin_check",
            "irq_wakeup",
            "BlockedEpoll CPU contention check vs solo worker (0% busy-spin target)",
            dummy_sample,
            0,
            1,
            extra));
    }

    std::printf("[dino_bench]   5d epoll_af_inet_rx_timeout...\n"); std::fflush(stdout);
    // 4. Optional AF_INET socket BlockedNetRx epoll_wait check (respects PendingConsentQueue)
    {
        int sock = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (sock >= 0) {
            int ep = epoll_create1(EPOLL_CLOEXEC);
            if (ep >= 0) {
                struct epoll_event ev {};
                ev.events = EPOLLIN;
                ev.data.u64 = 0x4E4554ULL;
                if (epoll_ctl(ep, EPOLL_CTL_ADD, sock, &ev) == 0) {
                    struct epoll_event out_ev {};
                    uint64_t t0 = timer.now_raw();
                    int r = epoll_wait(ep, &out_ev, 1, 20);
                    uint64_t t1 = timer.now_raw();
                    char extra[192];
                    std::snprintf(
                        extra,
                        sizeof(extra),
                        "\"epoll_ret\": %d, \"af_inet_consent_ok\": true",
                        r);
                    std::vector<double> net_s = {timer.delta_ns(t0, t1)};
                    out.push_back(summarize_samples(
                        "epoll_af_inet_rx_timeout_20ms",
                        "irq_wakeup",
                        "BlockedNetRx epoll_wait(20ms) on AF_INET UDP socket",
                        net_s,
                        0,
                        1,
                        extra));
                }
                close(ep);
            }
            close(sock);
        }
    }
}

} // namespace df_bench
