#pragma once
/*
 * benchmarks/src/bench_stats.hpp
 *
 * Shared high-resolution timer calibration, percentile statistics (p50/p95/p99),
 * and structured JSON / table reporting for DinoForgeOS and host baseline benchmarks.
 */
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <time.h>
#include <vector>

#if defined(__dinoforge__) && defined(__aarch64__)
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern "C" char** environ;
#endif

namespace df_bench {

inline uint64_t clock_monotonic_ns() noexcept {
    struct timespec ts {};
#if defined(CLOCK_MONOTONIC_RAW) && !defined(__dinoforge__)
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

#if defined(__dinoforge__) && defined(__x86_64__)
inline uint64_t read_hw_cycles() noexcept {
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}
#elif defined(__dinoforge__) && defined(__aarch64__)
inline uint64_t read_hw_cycles() noexcept {
    uint64_t cnt = 0;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(cnt) :: "memory");
    return cnt;
}

inline uint64_t read_cntfrq_hz() noexcept {
    uint64_t freq = 0;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq) :: "memory");
    return freq;
}
#endif

struct TimerContext {
    bool use_hw_counter{false};
    double ticks_to_ns{1.0};
    uint64_t freq_hz{1000000000ULL};
    const char* source{"clock_gettime"};

    void init([[maybe_unused]] const char* self_exe_path) noexcept {
#if !defined(__dinoforge__)
        use_hw_counter = false;
        ticks_to_ns = 1.0;
        freq_hz = 1000000000ULL;
        source = "clock_gettime(CLOCK_MONOTONIC_RAW)";
#elif defined(__x86_64__)
        // Calibrate RDTSC against kernel CLOCK_MONOTONIC across >= 4 ticks (40ms)
        uint64_t t_start = clock_monotonic_ns();
        uint64_t t0 = t_start;
        while ((t0 = clock_monotonic_ns()) == t_start) {
            // align to tick boundary
        }
        uint64_t c0 = read_hw_cycles();
        uint64_t t1 = t0;
        while ((t1 = clock_monotonic_ns()) - t0 < 40000000ULL) {
            // wait 40ms across 4 kernel ticks
        }
        uint64_t c1 = read_hw_cycles();
        uint64_t dt_ns = (t1 > t0) ? (t1 - t0) : 40000000ULL;
        uint64_t dc = (c1 > c0) ? (c1 - c0) : 1ULL;
        ticks_to_ns = static_cast<double>(dt_ns) / static_cast<double>(dc);
        freq_hz = static_cast<uint64_t>(
            (static_cast<double>(dc) * 1000000000.0) / static_cast<double>(dt_ns));
        if (freq_hz == 0) freq_hz = 1000000000ULL;
        use_hw_counter = true;
        source = "rdtsc_calibrated";
#elif defined(__aarch64__)
        // Safely probe EL0 cntvct_el0 access via child spawn so CNTKCTL_EL1=0 never faults parent
        bool can_read_cntvct = false;
        if (self_exe_path && self_exe_path[0] != '\0') {
            pid_t pid = -1;
            char arg0[256];
            std::snprintf(arg0, sizeof(arg0), "%s", self_exe_path);
            char arg1[] = "--probe-cntvct";
            char* argv_p[] = {arg0, arg1, nullptr};
            if (posix_spawn(&pid, self_exe_path, nullptr, nullptr, argv_p, ::environ) == 0 &&
                pid > 0) {
                int st = 0;
                if (waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
                    can_read_cntvct = true;
                }
            }
        }
        if (can_read_cntvct) {
            uint64_t freq = read_cntfrq_hz();
            if (freq > 0) {
                freq_hz = freq;
                ticks_to_ns = 1000000000.0 / static_cast<double>(freq);
                use_hw_counter = true;
                source = "cntvct_el0";
                return;
            }
        }
        use_hw_counter = false;
        ticks_to_ns = 1.0;
        freq_hz = 100ULL;
        source = "clock_gettime_10ms_tick";
#endif
    }

    inline uint64_t now_raw() const noexcept {
#if defined(__dinoforge__) && (defined(__x86_64__) || defined(__aarch64__))
        if (use_hw_counter) {
            return read_hw_cycles();
        }
#endif
        return clock_monotonic_ns();
    }

    inline double delta_ns(uint64_t t0, uint64_t t1) const noexcept {
        uint64_t d = (t1 >= t0) ? (t1 - t0) : 0ULL;
        if (use_hw_counter) {
            return static_cast<double>(d) * ticks_to_ns;
        }
        return static_cast<double>(d);
    }
};

struct BenchStats {
    std::string name;
    std::string category;
    std::string detail;
    size_t iters{0};
    size_t warmup{0};
    size_t batch_size{1};
    double min_ns{0.0};
    double p50_ns{0.0};
    double p95_ns{0.0};
    double p99_ns{0.0};
    double max_ns{0.0};
    double mean_ns{0.0};
    double ops_per_sec{0.0};
    std::string extra_json;
};

inline double quantile_sorted(const std::vector<double>& sorted, double q) noexcept {
    if (sorted.empty()) return 0.0;
    if (sorted.size() == 1) return sorted[0];
    double pos = q * static_cast<double>(sorted.size() - 1);
    size_t lo = static_cast<size_t>(pos);
    size_t hi = (lo + 1 < sorted.size()) ? (lo + 1) : lo;
    double frac = pos - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

inline BenchStats summarize_samples(
    const std::string& name,
    const std::string& category,
    const std::string& detail,
    std::vector<double>& samples_ns,
    size_t warmup,
    size_t batch_size = 1,
    const std::string& extra_json = ""
) {
    BenchStats s;
    s.name = name;
    s.category = category;
    s.detail = detail;
    s.iters = samples_ns.size();
    s.warmup = warmup;
    s.batch_size = batch_size;
    s.extra_json = extra_json;
    if (samples_ns.empty()) return s;

    std::sort(samples_ns.begin(), samples_ns.end());
    double sum = 0.0;
    for (double v : samples_ns) sum += v;
    s.min_ns = samples_ns.front();
    s.max_ns = samples_ns.back();
    s.mean_ns = sum / static_cast<double>(samples_ns.size());
    s.p50_ns = quantile_sorted(samples_ns, 0.50);
    s.p95_ns = quantile_sorted(samples_ns, 0.95);
    s.p99_ns = quantile_sorted(samples_ns, 0.99);
    s.ops_per_sec = (s.p50_ns > 0.0) ? (1e9 / s.p50_ns) : 0.0;
    return s;
}

template <typename Fn>
BenchStats run_microbench(
    const TimerContext& timer,
    const std::string& name,
    const std::string& category,
    const std::string& detail,
    size_t warmup_iters,
    size_t measure_iters,
    size_t batch_size,
    Fn&& fn,
    const std::string& extra_json = ""
) {
    for (size_t i = 0; i < warmup_iters; ++i) {
        fn(i);
    }
    const size_t eff_batch = (batch_size == 0) ? 1 : batch_size;

    // When the kernel clock has coarse 10ms tick granularity (e.g. aarch64 without EL0 cntvct),
    // fast sub-millisecond ops would quantize to 0 ns at batch=1. Dynamically scale batch size
    // so each sample spans >= 20ms across tick boundaries while executing >= measure_iters total ops.
    if (!timer.use_hw_counter && timer.freq_hz <= 1000ULL) {
        // Probe how many ops fit in ~25ms aligned to a tick boundary
        uint64_t t_edge = timer.now_raw();
        while (timer.now_raw() == t_edge) {}
        uint64_t t0 = timer.now_raw();
        size_t probe_ops = 0;
        while (timer.delta_ns(t0, timer.now_raw()) < 25000000.0 && probe_ops < 200000) {
            fn(probe_ops);
            probe_ops++;
        }
        double probe_ns = timer.delta_ns(t0, timer.now_raw());
        // If single op is already >= 5ms (e.g. spawn or blocking epoll), run normal per-op loop
        if (probe_ops > 8 && probe_ns >= 10000000.0) {
            const size_t sample_batches = 40;
            size_t per_batch = (probe_ops * 2) / 3;
            if (per_batch * sample_batches < measure_iters) {
                per_batch = (measure_iters + sample_batches - 1) / sample_batches;
            }
            if (per_batch < eff_batch) per_batch = eff_batch;

            std::vector<double> samples;
            samples.reserve(sample_batches);
            for (size_t i = 0; i < sample_batches; ++i) {
                uint64_t b0 = timer.now_raw();
                for (size_t b = 0; b < per_batch; ++b) {
                    fn(i * per_batch + b);
                }
                uint64_t b1 = timer.now_raw();
                double dt = timer.delta_ns(b0, b1);
                if (dt > 0.0) {
                    samples.push_back(dt / static_cast<double>(per_batch));
                }
            }
            if (!samples.empty()) {
                return summarize_samples(
                    name, category, detail, samples, warmup_iters, per_batch, extra_json);
            }
        }
    }

    std::vector<double> samples;
    samples.reserve(measure_iters);
    for (size_t i = 0; i < measure_iters; ++i) {
        uint64_t t0 = timer.now_raw();
        for (size_t b = 0; b < eff_batch; ++b) {
            fn(i * eff_batch + b);
        }
        uint64_t t1 = timer.now_raw();
        samples.push_back(timer.delta_ns(t0, t1) / static_cast<double>(eff_batch));
    }
    return summarize_samples(name, category, detail, samples, warmup_iters, eff_batch, extra_json);
}

inline void print_table_header() {
    std::printf(
        "%-34s | %7s | %10s | %10s | %10s | %10s | %10s\n",
        "Benchmark", "Iters", "Min (ns)", "p50 (ns)", "p95 (ns)", "p99 (ns)", "Mean (ns)");
    std::printf(
        "-----------------------------------+---------+------------+------------+------------+------------+------------\n");
}

inline void print_table_row(const BenchStats& s) {
    std::printf(
        "%-34s | %7zu | %10.1f | %10.1f | %10.1f | %10.1f | %10.1f\n",
        s.name.c_str(),
        s.iters,
        s.min_ns,
        s.p50_ns,
        s.p95_ns,
        s.p99_ns,
        s.mean_ns);
}

inline std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

inline void print_json_report(
    const std::string& os_name,
    const std::string& arch_name,
    const TimerContext& timer,
    const std::vector<BenchStats>& results
) {
    std::printf("DINO_BENCH_JSON_BEGIN\n");
    std::printf("{\n");
    std::printf("  \"os\": \"%s\",\n", json_escape(os_name).c_str());
    std::printf("  \"arch\": \"%s\",\n", json_escape(arch_name).c_str());
    std::printf("  \"timer_source\": \"%s\",\n", json_escape(timer.source).c_str());
    std::printf("  \"timer_freq_hz\": %llu,\n", static_cast<unsigned long long>(timer.freq_hz));
    std::printf("  \"benchmarks\": [\n");
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& s = results[i];
        std::printf("    {\n");
        std::printf("      \"name\": \"%s\",\n", json_escape(s.name).c_str());
        std::printf("      \"category\": \"%s\",\n", json_escape(s.category).c_str());
        std::printf("      \"detail\": \"%s\",\n", json_escape(s.detail).c_str());
        std::printf("      \"iters\": %zu,\n", s.iters);
        std::printf("      \"warmup\": %zu,\n", s.warmup);
        std::printf("      \"batch_size\": %zu,\n", s.batch_size);
        std::printf("      \"min_ns\": %.2f,\n", s.min_ns);
        std::printf("      \"p50_ns\": %.2f,\n", s.p50_ns);
        std::printf("      \"p95_ns\": %.2f,\n", s.p95_ns);
        std::printf("      \"p99_ns\": %.2f,\n", s.p99_ns);
        std::printf("      \"max_ns\": %.2f,\n", s.max_ns);
        std::printf("      \"mean_ns\": %.2f,\n", s.mean_ns);
        std::printf("      \"ops_per_sec\": %.2f", s.ops_per_sec);
        if (!s.extra_json.empty()) {
            std::printf(",\n      %s\n", s.extra_json.c_str());
        } else {
            std::printf("\n");
        }
        std::printf("    }%s\n", (i + 1 < results.size()) ? "," : "");
    }
    std::printf("  ]\n");
    std::printf("}\n");
    std::printf("DINO_BENCH_JSON_END\n");
}

} // namespace df_bench
