/*
 * benchmarks/src/dino_bench.cpp
 *
 * Cross-compiled C++20 DinoForgeOS Hot-Path Benchmark Suite (`/bin/dino_bench`):
 *   (a) Syscall round-trip latency (`DF_SYS_GETPID_TID`, POSIX `getpid()`/`gettid()`)
 *   (b) IPC `AF_UNIX` `socketpair` + `SCM_RIGHTS` VMO transfer (`VmoCreate` + `sendmsg`/`recvmsg` + `VmoMap`)
 *       and POSIX `socketpair` `SCM_RIGHTS` descriptor transfer
 *   (c) Zero-copy `DfWindowHandle` / `GfxCreateLayer` shared-VMO dirty-rect compositing
 *       vs double-buffered user-copy compositing + memory footprint comparison
 *   (d) Zero-fork `posix_spawn` (`DF_SYS_TASK_SPAWN_EX`) process spawn cold-start latency
 *   (e) Interrupt-driven `epoll_wait` (`BlockedEpoll` / `BlockedNetRx`) wakeup latency & 0% busy-spin check
 */
#include "bench_stats.hpp"
#include "dino_compositor_bench.hpp"
#include "dino_net_irq_bench.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dinoforge/abi.h>
#include <fcntl.h>
#include <spawn.h>
#include <string>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace {

static int run_cntvct_probe() {
#if defined(__dinoforge__) && defined(__aarch64__)
    uint64_t cnt = df_bench::read_hw_cycles();
    uint64_t frq = df_bench::read_cntfrq_hz();
    return (frq > 0 && cnt != 0xFFFFFFFFFFFFFFFFULL) ? 0 : 1;
#else
    return 0;
#endif
}

static void run_syscall_benchmarks(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    // 1. Direct DF_SYS_GETPID_TID (122) kernel syscall round-trip
    out.push_back(df_bench::run_microbench(
        timer,
        "syscall_df_getpid_tid",
        "syscall",
        "Direct df_syscall6(DF_SYS_GETPID_TID=122)",
        warmup,
        iters,
        16,
        [](size_t) {
            volatile df_ssize_t r = df_syscall6(DF_SYS_GETPID_TID, 0, 0, 0, 0, 0, 0);
            (void)r;
        }));

    // 2. POSIX getpid() through musl syscall dispatcher
    out.push_back(df_bench::run_microbench(
        timer,
        "syscall_posix_getpid",
        "syscall",
        "musl getpid() -> DF_SYS_GETPID_TID",
        warmup,
        iters,
        16,
        [](size_t) {
            volatile pid_t p = getpid();
            (void)p;
        }));
}

static void run_ipc_scm_rights_benchmarks(
    const df_bench::TimerContext& timer,
    size_t warmup,
    size_t iters,
    std::vector<df_bench::BenchStats>& out
) {
    // 1. Zero-copy VMO creation + AF_UNIX SCM_RIGHTS sendmsg/recvmsg + VmoMap + touch + unmap
    uint32_t sock_caps[2] = {0u, 0u};
    df_ssize_t spr = df_syscall6(
        DF_SYS_SOCKETPAIR,
        DF_AF_UNIX,
        DF_SOCK_STREAM,
        0,
        reinterpret_cast<uint64_t>(sock_caps),
        0,
        0);
    if (spr == 0 && sock_caps[0] > 0u && sock_caps[1] > 0u) {
        out.push_back(df_bench::run_microbench(
            timer,
            "ipc_unix_scm_vmo_4k_map",
            "ipc",
            "VmoCreate(4K) + AF_UNIX SCM_RIGHTS sendmsg/recvmsg + VmoMap + touch + unmap",
            warmup / 2,
            iters,
            1,
            [&](size_t iter) {
                df_ssize_t vmo_r = df_syscall6(DF_SYS_VMO_CREATE, 4096ULL, 0, 0, 0, 0, 0);
                if (vmo_r <= 0) return;
                uint32_t tx_vmo = static_cast<uint32_t>(vmo_r);

                uint64_t tag = 0x44494E4F00000000ULL | static_cast<uint64_t>(iter);
                struct {
                    uint64_t base;
                    size_t len;
                } tx_iov{reinterpret_cast<uint64_t>(&tag), sizeof(tag)};

                df_socket_msg_desc_t tx_desc{};
                tx_desc.iov_ptr = reinterpret_cast<uint64_t>(&tx_iov);
                tx_desc.iov_count = 1u;
                tx_desc.rights_caps_ptr = reinterpret_cast<uint64_t>(&tx_vmo);
                tx_desc.rights_count = 1u;

                df_ssize_t sr = df_syscall6(
                    DF_SYS_SOCKET_SENDMSG,
                    sock_caps[0],
                    reinterpret_cast<uint64_t>(&tx_desc),
                    0, 0, 0, 0);

                uint64_t rx_tag = 0;
                uint32_t rx_vmo = 0;
                struct {
                    uint64_t base;
                    size_t len;
                } rx_iov{reinterpret_cast<uint64_t>(&rx_tag), sizeof(rx_tag)};

                df_socket_msg_desc_t rx_desc{};
                rx_desc.iov_ptr = reinterpret_cast<uint64_t>(&rx_iov);
                rx_desc.iov_count = 1u;
                rx_desc.rights_caps_ptr = reinterpret_cast<uint64_t>(&rx_vmo);
                rx_desc.rights_count = 1u;

                df_ssize_t rr = df_syscall6(
                    DF_SYS_SOCKET_RECVMSG,
                    sock_caps[1],
                    reinterpret_cast<uint64_t>(&rx_desc),
                    0, 0, 0, 0);

                if (sr > 0 && rr > 0 && rx_desc.rights_count == 1u && rx_vmo > 0u) {
                    df_ssize_t va_r = df_syscall6(
                        DF_SYS_VMO_MAP,
                        rx_vmo,
                        static_cast<uint64_t>(DF_PROT_R | DF_PROT_W),
                        0, 0, 0, 0);
                    if (va_r > 0) {
                        auto* p = reinterpret_cast<volatile uint64_t*>(static_cast<uintptr_t>(va_r));
                        *p = tag;
                        (void)*p;
                        (void)df_syscall6(
                            DF_SYS_VMO_UNMAP, static_cast<uint64_t>(va_r), 4096ULL, 0, 0, 0, 0);
                    }
                    (void)df_syscall6(DF_SYS_FS_CLOSE, rx_vmo, 0, 0, 0, 0, 0);
                }
                (void)df_syscall6(DF_SYS_FS_CLOSE, tx_vmo, 0, 0, 0, 0, 0);
            }));

        (void)df_syscall6(DF_SYS_FS_CLOSE, sock_caps[0], 0, 0, 0, 0, 0);
        (void)df_syscall6(DF_SYS_FS_CLOSE, sock_caps[1], 0, 0, 0, 0, 0);
    }

    // 2. POSIX AF_UNIX socketpair + SCM_RIGHTS FD transfer (pipe read-end) via musl msghdr
    int sp[2] = {-1, -1};
    int pfd[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0 && pipe2(pfd, O_CLOEXEC) == 0) {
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
                        int recv_fd = -1;
                        std::memcpy(&recv_fd, CMSG_DATA(rcm), sizeof(int));
                        if (recv_fd >= 0) close(recv_fd);
                    }
                }
            }));
    }
    if (pfd[0] >= 0) close(pfd[0]);
    if (pfd[1] >= 0) close(pfd[1]);
    if (sp[0] >= 0) close(sp[0]);
    if (sp[1] >= 0) close(sp[1]);
}

static void run_posix_spawn_benchmark(
    const df_bench::TimerContext& timer,
    const char* exe_path,
    size_t warmup,
    size_t spawn_iters,
    std::vector<df_bench::BenchStats>& out
) {
    char arg0[256];
    std::snprintf(arg0, sizeof(arg0), "%s", exe_path);
    char arg1[] = "--child-noop";
    char* child_argv[] = {arg0, arg1, nullptr};

    out.push_back(df_bench::run_microbench(
        timer,
        "proc_posix_spawn_cold_start",
        "process",
        "Zero-fork posix_spawn(DF_SYS_TASK_SPAWN_EX) + waitpid(/bin/dino_bench --child-noop)",
        warmup,
        spawn_iters,
        1,
        [&](size_t) {
            pid_t cpid = -1;
            int rc = posix_spawn(&cpid, exe_path, nullptr, nullptr, child_argv, environ);
            if (rc == 0 && cpid > 0) {
                int wst = 0;
                (void)waitpid(cpid, &wst, 0);
            }
        }));
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--child-noop") == 0) {
            return 0;
        }
        if (std::strcmp(argv[i], "--probe-cntvct") == 0) {
            return run_cntvct_probe();
        }
    }

    size_t iters = 1000;
    size_t spawn_iters = 200;
    bool json_only = false;
    const char* exe_path = (argc > 0 && argv[0] && argv[0][0] == '/') ? argv[0] : "/bin/dino_bench";

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
            if (iters < 10) iters = 10;
        } else if (std::strcmp(argv[i], "--spawn-iters") == 0 && i + 1 < argc) {
            spawn_iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
            if (spawn_iters < 5) spawn_iters = 5;
        } else if (std::strcmp(argv[i], "--json") == 0) {
            json_only = true;
        }
    }

    const size_t warmup = (iters >= 100) ? 100 : (iters / 4);
    const size_t spawn_warmup = (spawn_iters >= 20) ? 10 : 2;

    df_bench::TimerContext timer;
    timer.init(exe_path);

    struct utsname un {};
    (void)uname(&un);
    std::string os_name = un.sysname[0] ? un.sysname : "DinoForgeOS";
#if defined(__aarch64__)
    std::string arch_name = "aarch64";
#elif defined(__x86_64__)
    std::string arch_name = "x86_64";
#else
    std::string arch_name = un.machine[0] ? un.machine : "unknown";
#endif

    if (!json_only) {
        std::printf(
            "[dino_bench] OS=%s Arch=%s Timer=%s (%llu Hz) Iters=%zu SpawnIters=%zu\n",
            os_name.c_str(),
            arch_name.c_str(),
            timer.source,
            static_cast<unsigned long long>(timer.freq_hz),
            iters,
            spawn_iters);
        std::fflush(stdout);
    }

    std::vector<df_bench::BenchStats> results;
    results.reserve(12);

    auto log_step = [&](const char* msg) {
        if (!json_only) {
            std::printf("[dino_bench] %s\n", msg);
            std::fflush(stdout);
        }
    };

    log_step("1/5 syscall...");
    run_syscall_benchmarks(timer, warmup, iters, results);
    log_step("2/5 ipc_scm_rights...");
    run_ipc_scm_rights_benchmarks(timer, warmup, iters, results);
    log_step("3/5 compositor...");
    df_bench::run_compositor_benchmarks(timer, warmup, iters, results);
    log_step("4/5 posix_spawn...");
    run_posix_spawn_benchmark(timer, exe_path, spawn_warmup, spawn_iters, results);
    log_step("5/5 epoll_wakeup...");
    df_bench::run_epoll_wakeup_benchmarks(timer, warmup, iters, results);

    if (!json_only) {
        std::printf("\n");
        df_bench::print_table_header();
        for (const auto& s : results) {
            df_bench::print_table_row(s);
        }
        std::printf("\n");
    }

    df_bench::print_json_report(os_name, arch_name, timer, results);
    std::printf("[dino_bench] BENCHMARK_SUITE_DONE\n");
    std::fflush(stdout);
    return 0;
}
