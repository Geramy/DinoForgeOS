/*
 * benchmarks/src/host_baseline.cpp
 *
 * Host / Linux Equal-Methodology Baseline Benchmark Suite:
 *   Measures identical 5 hot-path benchmark categories natively on macOS (Darwin ARM64)
 *   and Linux (x86_64 / aarch64):
 *     (a) Syscall round-trip (`getpid()`, `SYS_getpid`/`SYS_gettid`)
 *     (b) IPC `AF_UNIX` `socketpair` + `SCM_RIGHTS` shared-memory FD transfer
 *         (`memfd_create` on Linux, `shm_open` / `open(O_TMPFILE)` / `pipe` fallback on macOS)
 *     (c) Shared-memory dirty-rect present vs double-buffered full-surface compositing copy
 *     (d) `posix_spawn` vs `fork()` + `execv()` cold-start process spawn latency
 *     (e) Blocking `epoll_wait` (Linux) / `kqueue` (macOS) wakeup latency & `getrusage` CPU %
 */
#include "bench_stats.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <spawn.h>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/event.h>
#endif

extern char** environ;

namespace {

static std::string resolve_self_exe(const char* argv0) {
#if defined(__linux__)
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return std::string(buf);
    }
#elif defined(__APPLE__)
    char buf[4096];
    uint32_t sz = sizeof(buf);
    if (_NSGetExecutablePath(buf, &sz) == 0) {
        char realp[4096];
        if (realpath(buf, realp) != nullptr) {
            return std::string(realp);
        }
        return std::string(buf);
    }
#endif
    return argv0 ? std::string(argv0) : std::string("host_baseline");
}

static int create_shared_mem_fd(size_t bytes) {
#if defined(__linux__)
    int fd = static_cast<int>(syscall(SYS_memfd_create, "df_bench_shm", 0));
    if (fd >= 0 && ftruncate(fd, static_cast<off_t>(bytes)) == 0) {
        return fd;
    }
    if (fd >= 0) close(fd);
#endif
    char shm_name[64];
    std::snprintf(shm_name, sizeof(shm_name), "/df_b_%d", static_cast<int>(getpid()));
    int sfd = shm_open(shm_name, O_CREAT | O_RDWR, 0600);
    if (sfd >= 0) {
        shm_unlink(shm_name);
        if (ftruncate(sfd, static_cast<off_t>(bytes)) == 0) {
            return sfd;
        }
        close(sfd);
    }
    // Sandbox-safe unlinked temp file fallback
    char tmpl[] = "/tmp/df_bench_shm_XXXXXX";
    int tfd = mkstemp(tmpl);
    if (tfd >= 0) {
        unlink(tmpl);
        if (ftruncate(tfd, static_cast<off_t>(bytes)) == 0) {
            return tfd;
        }
        close(tfd);
    }
    return -1;
}

static void run_host_syscalls(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    out.push_back(df_bench::run_microbench(
        timer,
        "syscall_posix_getpid",
        "syscall",
        "Host libc getpid() (note: glibc/macOS may cache or trap)",
        warmup,
        iters,
        16,
        [](size_t) {
            volatile pid_t p = getpid();
            (void)p;
        }));

#if defined(__linux__)
    out.push_back(df_bench::run_microbench(
        timer,
        "syscall_raw_gettid",
        "syscall",
        "Direct Linux syscall(SYS_gettid)",
        warmup,
        iters,
        16,
        [](size_t) {
            volatile long t = syscall(SYS_gettid);
            (void)t;
        }));
#elif defined(__APPLE__)
    out.push_back(df_bench::run_microbench(
        timer,
        "syscall_mach_getpid_getuid",
        "syscall",
        "Host getuid() kernel boundary syscall",
        warmup,
        iters,
        16,
        [](size_t) {
            volatile uid_t u = getuid();
            (void)u;
        }));
#endif
}

static void run_host_ipc(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    int sp[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
        // 1. Shared-memory FD creation + SCM_RIGHTS sendmsg/recvmsg + mmap + touch + munmap
        int probe_fd = create_shared_mem_fd(4096);
        if (probe_fd >= 0) {
            close(probe_fd);
            out.push_back(df_bench::run_microbench(
                timer,
                "ipc_unix_scm_shm_4k_map",
                "ipc",
#if defined(__linux__)
                "memfd_create(4K) + AF_UNIX SCM_RIGHTS + mmap + touch + munmap",
#else
                "shm_open(4K) + AF_UNIX SCM_RIGHTS + mmap + touch + munmap",
#endif
                warmup / 2,
                iters,
                1,
                [&](size_t iter) {
                    int fd = create_shared_mem_fd(4096);
                    if (fd < 0) return;

                    uint64_t tag = 0x484F535400000000ULL | static_cast<uint64_t>(iter);
                    struct iovec tx_iov { &tag, sizeof(tag) };
                    char cbuf_tx[CMSG_SPACE(sizeof(int))] {};
                    struct msghdr m_tx {};
                    m_tx.msg_iov = &tx_iov;
                    m_tx.msg_iovlen = 1;
                    m_tx.msg_control = cbuf_tx;
                    m_tx.msg_controllen = sizeof(cbuf_tx);
                    struct cmsghdr* cm = CMSG_FIRSTHDR(&m_tx);
                    cm->cmsg_level = SOL_SOCKET;
                    cm->cmsg_type = SCM_RIGHTS;
                    cm->cmsg_len = CMSG_LEN(sizeof(int));
                    std::memcpy(CMSG_DATA(cm), &fd, sizeof(int));

                    ssize_t sn = sendmsg(sp[0], &m_tx, 0);

                    uint64_t rx_tag = 0;
                    struct iovec rx_iov { &rx_tag, sizeof(rx_tag) };
                    char cbuf_rx[CMSG_SPACE(sizeof(int))] {};
                    struct msghdr m_rx {};
                    m_rx.msg_iov = &rx_iov;
                    m_rx.msg_iovlen = 1;
                    m_rx.msg_control = cbuf_rx;
                    m_rx.msg_controllen = sizeof(cbuf_rx);
                    ssize_t rn = recvmsg(sp[1], &m_rx, 0);
                    if (sn > 0 && rn > 0) {
                        struct cmsghdr* rcm = CMSG_FIRSTHDR(&m_rx);
                        if (rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS) {
                            int rfd = -1;
                            std::memcpy(&rfd, CMSG_DATA(rcm), sizeof(int));
                            if (rfd >= 0) {
                                void* ptr = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
                                if (ptr != MAP_FAILED) {
                                    auto* vp = reinterpret_cast<volatile uint64_t*>(ptr);
                                    *vp = tag;
                                    (void)*vp;
                                    munmap(ptr, 4096);
                                }
                                close(rfd);
                            }
                        }
                    }
                    close(fd);
                }));
        }

        // 2. Plain SCM_RIGHTS pipe FD transfer
        int pfd[2] = {-1, -1};
        if (pipe(pfd) == 0) {
            out.push_back(df_bench::run_microbench(
                timer,
                "ipc_posix_scm_rights_fd",
                "ipc",
                "POSIX socketpair(AF_UNIX) sendmsg/recvmsg SCM_RIGHTS FD transfer",
                warmup / 2,
                iters,
                1,
                [&](size_t iter) {
                    uint32_t payload = static_cast<uint32_t>(iter);
                    struct iovec tx_iov { &payload, sizeof(payload) };
                    char cbuf_tx[CMSG_SPACE(sizeof(int))] {};
                    struct msghdr m_tx {};
                    m_tx.msg_iov = &tx_iov;
                    m_tx.msg_iovlen = 1;
                    m_tx.msg_control = cbuf_tx;
                    m_tx.msg_controllen = sizeof(cbuf_tx);
                    struct cmsghdr* cm = CMSG_FIRSTHDR(&m_tx);
                    cm->cmsg_level = SOL_SOCKET;
                    cm->cmsg_type = SCM_RIGHTS;
                    cm->cmsg_len = CMSG_LEN(sizeof(int));
                    std::memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));

                    ssize_t sn = sendmsg(sp[0], &m_tx, 0);
                    uint32_t rx_payload = 0;
                    struct iovec rx_iov { &rx_payload, sizeof(rx_payload) };
                    char cbuf_rx[CMSG_SPACE(sizeof(int))] {};
                    struct msghdr m_rx {};
                    m_rx.msg_iov = &rx_iov;
                    m_rx.msg_iovlen = 1;
                    m_rx.msg_control = cbuf_rx;
                    m_rx.msg_controllen = sizeof(cbuf_rx);
                    ssize_t rn = recvmsg(sp[1], &m_rx, 0);
                    if (sn > 0 && rn > 0) {
                        struct cmsghdr* rcm = CMSG_FIRSTHDR(&m_rx);
                        if (rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS) {
                            int rfd = -1;
                            std::memcpy(&rfd, CMSG_DATA(rcm), sizeof(int));
                            if (rfd >= 0) close(rfd);
                        }
                    }
                }));
            close(pfd[0]);
            close(pfd[1]);
        }

        close(sp[0]);
        close(sp[1]);
    }
}

static void run_host_compositor(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    const uint32_t w = 640u;
    const uint32_t h = 400u;
    const size_t surface_bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4u;
    const uint32_t dw = 128u;
    const uint32_t dh = 128u;

    std::vector<uint32_t> shm_buf(static_cast<size_t>(w) * h, 0xFF0C1528u);
    std::vector<uint32_t> back_buf(static_cast<size_t>(w) * h, 0xFF0C1528u);
    std::vector<uint32_t> comp_buf(static_cast<size_t>(w) * h, 0xFF0C1528u);

    int notify_pipe[2] = {-1, -1};
    (void)pipe(notify_pipe);

    char extra_zc[192];
    std::snprintf(
        extra_zc,
        sizeof(extra_zc),
        "\"surface_bytes\": %zu, \"total_ram_bytes\": %zu, \"dirty_rect\": \"%ux%u\"",
        surface_bytes,
        surface_bytes,
        dw,
        dh);

    out.push_back(df_bench::run_microbench(
        timer,
        "gfx_shm_dirty_rect_640x400",
        "compositor",
        "Shared buffer 128x128 write + 32B present notify (0 extra copy)",
        warmup,
        iters,
        1,
        [&](size_t iter) {
            const uint32_t color = 0xFF2080FFu ^ static_cast<uint32_t>(iter);
            const uint32_t ox = static_cast<uint32_t>((iter * 17u) % (w - dw));
            const uint32_t oy = static_cast<uint32_t>((iter * 13u) % (h - dh));
            for (uint32_t r = 0; r < dh; ++r) {
                uint32_t* dst = shm_buf.data() + static_cast<size_t>(oy + r) * w + ox;
                for (uint32_t c = 0; c < dw; ++c) dst[c] = color;
            }
            __asm__ volatile("" :: "r"(shm_buf.data()) : "memory");
            if (notify_pipe[0] >= 0) {
                uint32_t msg[8] = {1u, 1u, ox, oy, dw, dh, 0u, static_cast<uint32_t>(iter)};
                uint32_t rx[8]{};
                (void)write(notify_pipe[1], msg, sizeof(msg));
                (void)read(notify_pipe[0], rx, sizeof(rx));
            }
        },
        extra_zc));

    if (notify_pipe[0] >= 0) {
        close(notify_pipe[0]);
        close(notify_pipe[1]);
    }

    char extra_db[192];
    std::snprintf(
        extra_db,
        sizeof(extra_db),
        "\"surface_bytes\": %zu, \"total_ram_bytes\": %zu, \"dirty_rect\": \"%ux%u\"",
        surface_bytes,
        surface_bytes * 2u,
        w,
        h);

    out.push_back(df_bench::run_microbench(
        timer,
        "gfx_doublebuf_copy_640x400",
        "compositor",
        "Double-buffered 640x400 draw + full surface memcpy to compositor layer",
        warmup / 2,
        iters,
        1,
        [&](size_t iter) {
            const uint32_t color = 0xFF40C080u ^ static_cast<uint32_t>(iter);
            const uint32_t ox = static_cast<uint32_t>((iter * 17u) % (w - dw));
            const uint32_t oy = static_cast<uint32_t>((iter * 13u) % (h - dh));
            for (uint32_t r = 0; r < dh; ++r) {
                uint32_t* dst = back_buf.data() + static_cast<size_t>(oy + r) * w + ox;
                for (uint32_t c = 0; c < dw; ++c) dst[c] = color;
            }
            __asm__ volatile("" :: "r"(back_buf.data()) : "memory");
            std::memcpy(comp_buf.data(), back_buf.data(), surface_bytes);
            __asm__ volatile("" :: "r"(comp_buf.data()) : "memory");
            volatile uint32_t obs = comp_buf[static_cast<size_t>(oy) * w + ox];
            (void)obs;
        },
        extra_db));
}

static void run_host_spawn(
    const df_bench::TimerContext& timer,
    const std::string& exe_path,
    size_t warmup,
    size_t spawn_iters,
    std::vector<df_bench::BenchStats>& out
) {
    std::vector<char> arg0(exe_path.begin(), exe_path.end());
    arg0.push_back('\0');
    char arg1[] = "--child-noop";
    char* child_argv[] = {arg0.data(), arg1, nullptr};

    out.push_back(df_bench::run_microbench(
        timer,
        "proc_posix_spawn_cold_start",
        "process",
        "Host posix_spawn + waitpid(--child-noop)",
        warmup,
        spawn_iters,
        1,
        [&](size_t) {
            pid_t cpid = -1;
            if (posix_spawn(&cpid, exe_path.c_str(), nullptr, nullptr, child_argv, environ) == 0 &&
                cpid > 0) {
                int wst = 0;
                (void)waitpid(cpid, &wst, 0);
            }
        }));

    out.push_back(df_bench::run_microbench(
        timer,
        "proc_fork_exec_cold_start",
        "process",
        "Host fork() + execv() + waitpid(--child-noop)",
        warmup,
        spawn_iters,
        1,
        [&](size_t) {
            pid_t pid = fork();
            if (pid == 0) {
                execv(exe_path.c_str(), child_argv);
                _exit(127);
            } else if (pid > 0) {
                int wst = 0;
                (void)waitpid(pid, &wst, 0);
            }
        }));
}

static void run_host_event_wakeup(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    int sp[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
        const size_t total = warmup + iters;
        std::vector<double> samples;
        samples.reserve(iters);
        std::atomic<uint64_t> t_send_raw{0};
        std::atomic<bool> armed{false};
        std::atomic<bool> ack{false};

#if defined(__linux__)
        int ep = epoll_create1(EPOLL_CLOEXEC);
        struct epoll_event ev {};
        ev.events = EPOLLIN;
        ev.data.u64 = 1ULL;
        epoll_ctl(ep, EPOLL_CTL_ADD, sp[1], &ev);

        std::thread waiter([&]() {
            struct epoll_event ready {};
            char buf[8];
            for (size_t i = 0; i < total; ++i) {
                armed.store(true, std::memory_order_release);
                int n = epoll_wait(ep, &ready, 1, 5000);
                uint64_t tw = timer.now_raw();
                if (n > 0) (void)recv(sp[1], buf, sizeof(buf), 0);
                uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
                if (i >= warmup && n > 0 && tw >= t0) {
                    samples.push_back(timer.delta_ns(t0, tw));
                }
                armed.store(false, std::memory_order_release);
                ack.store(true, std::memory_order_release);
            }
        });
#else
        int kq = kqueue();
        struct kevent kev {};
        EV_SET(&kev, static_cast<uintptr_t>(sp[1]), EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
        kevent(kq, &kev, 1, nullptr, 0, nullptr);

        std::thread waiter([&]() {
            struct kevent ready {};
            char buf[8];
            for (size_t i = 0; i < total; ++i) {
                armed.store(true, std::memory_order_release);
                int n = kevent(kq, nullptr, 0, &ready, 1, nullptr);
                uint64_t tw = timer.now_raw();
                if (n > 0) (void)recv(sp[1], buf, sizeof(buf), 0);
                uint64_t t0 = t_send_raw.load(std::memory_order_acquire);
                if (i >= warmup && n > 0 && tw >= t0) {
                    samples.push_back(timer.delta_ns(t0, tw));
                }
                armed.store(false, std::memory_order_release);
                ack.store(true, std::memory_order_release);
            }
        });
#endif

        for (size_t i = 0; i < total; ++i) {
            while (!armed.load(std::memory_order_acquire)) sched_yield();
            usleep(10);
            ack.store(false, std::memory_order_release);
            char ping = 'P';
            t_send_raw.store(timer.now_raw(), std::memory_order_release);
            (void)send(sp[0], &ping, 1, 0);
            while (!ack.load(std::memory_order_acquire)) sched_yield();
        }
        waiter.join();

#if defined(__linux__)
        close(ep);
        out.push_back(df_bench::summarize_samples(
            "epoll_unix_rx_wakeup",
            "irq_wakeup",
            "Linux epoll_wait(AF_UNIX) blocking wakeup latency",
            samples,
            warmup,
            1));
#else
        close(kq);
        out.push_back(df_bench::summarize_samples(
            "kqueue_unix_rx_wakeup",
            "irq_wakeup",
            "macOS kqueue/kevent(AF_UNIX) blocking wakeup latency",
            samples,
            warmup,
            1));
#endif
        close(sp[0]);
        close(sp[1]);
    }

    // Blocked CPU utilization check over 120ms using getrusage(RUSAGE_SELF)
    int pfd[2] = {-1, -1};
    if (pipe(pfd) == 0) {
        struct rusage ru0 {}, ru1 {};
        getrusage(RUSAGE_SELF, &ru0);
        uint64_t w0 = df_bench::clock_monotonic_ns();

        std::thread sleeper([&]() {
#if defined(__linux__)
            int ep = epoll_create1(EPOLL_CLOEXEC);
            struct epoll_event ev {};
            ev.events = EPOLLIN;
            epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev);
            struct epoll_event out_ev {};
            (void)epoll_wait(ep, &out_ev, 1, 500);
            close(ep);
#else
            int kq = kqueue();
            struct kevent kev {}, out_kev {};
            EV_SET(&kev, static_cast<uintptr_t>(pfd[0]), EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
            kevent(kq, &kev, 1, &out_kev, 1, nullptr);
            close(kq);
#endif
        });

        usleep(120000);
        char b = 1;
        (void)write(pfd[1], &b, 1);
        sleeper.join();

        uint64_t w1 = df_bench::clock_monotonic_ns();
        getrusage(RUSAGE_SELF, &ru1);
        double wall_ms = static_cast<double>(w1 - w0) / 1e6;
        double cpu_us =
            static_cast<double>((ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec) * 1000000LL +
                                (ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec) +
                                (ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) * 1000000LL +
                                (ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec));
        double cpu_ms = cpu_us / 1000.0;
        double cpu_pct = (wall_ms > 0.0) ? (cpu_ms / wall_ms) * 100.0 : 0.0;

        char extra[192];
        std::snprintf(
            extra,
            sizeof(extra),
            "\"cpu_ms\": %.4f, \"wall_ms\": %.2f, \"cpu_pct\": %.3f",
            cpu_ms,
            wall_ms,
            cpu_pct);
        std::vector<double> dummy = {wall_ms * 1e6};
        out.push_back(df_bench::summarize_samples(
            "blocked_wait_cpu_utilization",
            "irq_wakeup",
            "Host blocked epoll/kqueue wait CPU usage over 120ms window",
            dummy,
            0,
            1,
            extra));

        close(pfd[0]);
        close(pfd[1]);
    }
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--child-noop") == 0) {
            return 0;
        }
    }

    size_t iters = 1000;
    size_t spawn_iters = 200;
    bool json_only = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--spawn-iters") == 0 && i + 1 < argc) {
            spawn_iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--json") == 0) {
            json_only = true;
        }
    }

    const size_t warmup = (iters >= 100) ? 100 : (iters / 4);
    const size_t spawn_warmup = (spawn_iters >= 20) ? 10 : 2;
    const std::string self_exe = resolve_self_exe(argc > 0 ? argv[0] : nullptr);

    df_bench::TimerContext timer;
    timer.init(self_exe.c_str());

    struct utsname un {};
    (void)uname(&un);
    std::string os_name = un.sysname[0] ? un.sysname : "Host";
    std::string arch_name = un.machine[0] ? un.machine : "unknown";

    if (!json_only) {
        std::printf(
            "[host_baseline] OS=%s (%s) Arch=%s Timer=%s Iters=%zu SpawnIters=%zu\n",
            os_name.c_str(),
            un.release,
            arch_name.c_str(),
            timer.source,
            iters,
            spawn_iters);
        std::fflush(stdout);
    }

    std::vector<df_bench::BenchStats> results;
    run_host_syscalls(timer, warmup, iters, results);
    run_host_ipc(timer, warmup, iters, results);
    run_host_compositor(timer, warmup, iters, results);
    run_host_spawn(timer, self_exe, spawn_warmup, spawn_iters, results);
    run_host_event_wakeup(timer, warmup, iters, results);

    if (!json_only) {
        std::printf("\n");
        df_bench::print_table_header();
        for (const auto& s : results) {
            df_bench::print_table_row(s);
        }
        std::printf("\n");
    }

    df_bench::print_json_report(os_name, arch_name, timer, results);
    return 0;
}
