/*
 * benchmarks/src/dino_sched_bench.cpp
 *
 * Dual-target (`__dinoforge__` / Linux / macOS) `dinoforgeos-36u.6`
 * Adversarial Preemption & Scheduler Benchmark Suite:
 *   1. Adversarial infinite spin loop (zero cooperative yields -> <= 50 us hard preemption)
 *   2. Adversarial forged `in_critical_section = 1` outside `.dinoforge.sched` ranges
 *   3. 16-thread CPU flood + 120 Hz interactive UI/audio frame cadence (0 drops)
 *   4. 8-thread contended mutex lock-convoy test (unhinted vs PreemptControlPage + YieldSafePoint)
 *   5. Minimal-frame safe-point switch vs full-frame dirty-SIMD switch + co-scheduled UI
 *   6. All-cores-busy Soonest-Release Core Targeting IRQ/IPC wakeup (<= 15 us)
 */
#include "bench_stats.hpp"
#include "sched_adversarial.hpp"
#include "sched_bench_cases.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/utsname.h>
#include <vector>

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

static void print_sched_json_report(
    const std::string& os_name,
    const std::string& arch_name,
    bool has_sched_hints,
    const df_bench::TimerContext& timer,
    const std::vector<df_bench::BenchStats>& results,
    const df_sched_bench::AdversarialSpinReport& spin_rep,
    const df_sched_bench::AdversarialForgedCritReport& crit_rep,
    const df_sched_bench::CpuFloodReport& flood_rep,
    const df_sched_bench::CtxSimdReport& ctx_rep,
    const df_sched_bench::SoonestIrqReport& irq_rep
) {
    std::printf("DINO_SCHED_BENCH_JSON_BEGIN\n");
    std::printf("{\n");
    std::printf("  \"suite\": \"dinoforgeos-36u.6\",\n");
    std::printf("  \"os\": \"%s\",\n", df_bench::json_escape(os_name).c_str());
    std::printf("  \"arch\": \"%s\",\n", df_bench::json_escape(arch_name).c_str());
    std::printf("  \"compiler_sched_hints\": %s,\n", has_sched_hints ? "true" : "false");
    std::printf("  \"timer_source\": \"%s\",\n", df_bench::json_escape(timer.source).c_str());
    std::printf("  \"timer_freq_hz\": %llu,\n", static_cast<unsigned long long>(timer.freq_hz));
    std::printf("  \"assertions\": {\n");
    std::printf("    \"adv_spin_ui_drops\": %llu,\n", static_cast<unsigned long long>(spin_rep.ui_frame_drops));
    std::printf("    \"adv_spin_yield_calls\": %llu,\n", static_cast<unsigned long long>(spin_rep.spin_yield_calls));
    std::printf("    \"adv_spin_preempt_seq_deltas\": %llu,\n", static_cast<unsigned long long>(spin_rep.spin_preempt_seq_deltas));
    std::printf("    \"adv_forged_crit_ui_drops\": %llu,\n", static_cast<unsigned long long>(crit_rep.ui_frame_drops));
    std::printf("    \"adv_forged_crit_max_strikes\": %llu,\n", static_cast<unsigned long long>(crit_rep.max_abuse_strikes));
    std::printf("    \"adv_forged_crit_throttled_workers\": %llu,\n", static_cast<unsigned long long>(crit_rep.throttled_workers));
    std::printf("    \"adv_forged_crit_mapped_workers\": %llu,\n", static_cast<unsigned long long>(crit_rep.mapped_workers));
    std::printf("    \"adv_forged_crit_sibling_iters\": %llu,\n", static_cast<unsigned long long>(crit_rep.sibling_progress_iters));
    std::printf("    \"cpu_flood_16t_ui_drops\": %llu,\n", static_cast<unsigned long long>(flood_rep.ui_frame_drops));
    std::printf("    \"simd_cosched_ui_drops\": %llu,\n", static_cast<unsigned long long>(ctx_rep.cosched_ui_drops));
    std::printf("    \"simd_cosched_mvecs_per_sec\": %.2f,\n", ctx_rep.cosched_simd_mvecs_per_sec);
    std::printf("    \"soonest_irq_solo_simd_mvecs_s\": %.2f,\n", irq_rep.solo_simd_mvecs_per_sec);
    std::printf("    \"soonest_irq_busy_simd_mvecs_s\": %.2f,\n", irq_rep.busy_simd_mvecs_per_sec);
    std::printf("    \"soonest_irq_simd_retention_pct\": %.2f,\n", irq_rep.simd_retention_pct);
    std::printf("    \"soonest_irq_worker3_coop_yields\": %llu\n", static_cast<unsigned long long>(irq_rep.worker3_coop_yields));
    std::printf("  },\n");
    std::printf("  \"benchmarks\": [\n");
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& s = results[i];
        std::printf("    {\n");
        std::printf("      \"name\": \"%s\",\n", df_bench::json_escape(s.name).c_str());
        std::printf("      \"category\": \"%s\",\n", df_bench::json_escape(s.category).c_str());
        std::printf("      \"detail\": \"%s\",\n", df_bench::json_escape(s.detail).c_str());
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
    std::printf("DINO_SCHED_BENCH_JSON_END\n");
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--probe-cntvct") == 0) {
        return run_cntvct_probe();
    }

    size_t ui_frames = 40;
    size_t wakeup_probes = 64;
    size_t mutex_iters = 300;
    size_t switch_iters = 300;
    size_t irq_iters = 128;
    bool run_mask[7] = {true, true, true, true, true, true, true};

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--ui-frames") == 0 && i + 1 < argc) {
            ui_frames = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--probes") == 0 && i + 1 < argc) {
            wakeup_probes = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--mutex-iters") == 0 && i + 1 < argc) {
            mutex_iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--switch-iters") == 0 && i + 1 < argc) {
            switch_iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--irq-iters") == 0 && i + 1 < argc) {
            irq_iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
            const char* spec = argv[++i];
            for (int k = 1; k <= 6; ++k) run_mask[k] = false;
            for (const char* p = spec; *p; ++p) {
                if (*p >= '1' && *p <= '6') {
                    run_mask[*p - '0'] = true;
                }
            }
        }
    }

    const char* self_exe = (argc > 0 && argv[0]) ? argv[0] : "/bin/dino_sched_bench";
    df_bench::TimerContext timer;
    df_sched_bench::init_sched_timer(timer, self_exe);

    struct utsname uts {};
    uname(&uts);
#if defined(__dinoforge__)
    std::string os_name = "DinoForgeOS";
#else
    std::string os_name = uts.sysname[0] ? std::string(uts.sysname) : std::string("HostOS");
#endif
    std::string arch_name = uts.machine[0] ? std::string(uts.machine) :
#if defined(__aarch64__) || defined(__arm64__)
        std::string("aarch64");
#elif defined(__x86_64__)
        std::string("x86_64");
#else
        std::string("unknown");
#endif

#if defined(DF_HAS_SCHED_HINTS)
    constexpr bool has_sched_hints = true;
#else
    constexpr bool has_sched_hints = false;
#endif

    std::printf(
        "[dino_sched_bench] Starting 36u.6 suite on %s/%s (timer=%s, freq=%llu Hz, sched_hints=%s)\n",
        os_name.c_str(),
        arch_name.c_str(),
        timer.source,
        static_cast<unsigned long long>(timer.freq_hz),
        has_sched_hints ? "on" : "off");
    std::fflush(stdout);

    std::vector<df_bench::BenchStats> results;
    auto log_ts = [&](const char* msg) {
        uint64_t ms = df_bench::clock_monotonic_ns() / 1000000ULL;
        std::printf("[dino_sched_bench @%llu ms] %s\n", static_cast<unsigned long long>(ms), msg);
        std::fflush(stdout);
    };

    df_sched_bench::AdversarialSpinReport spin_rep{};
    if (run_mask[1]) {
        log_ts("1/6 Adversarial infinite spin loop...");
        spin_rep = df_sched_bench::run_adversarial_spin_loop(timer, 4, ui_frames, wakeup_probes);
        results.push_back(spin_rep.ui_cadence_stats);
        results.push_back(spin_rep.hard_preempt_wakeup_stats);
    }

    df_sched_bench::AdversarialForgedCritReport crit_rep{};
    if (run_mask[2]) {
        log_ts("2/6 Adversarial forged in_critical_section=1...");
        crit_rep = df_sched_bench::run_adversarial_forged_crit(timer, 4, ui_frames, wakeup_probes);
        results.push_back(crit_rep.ui_cadence_stats);
        results.push_back(crit_rep.hard_preempt_wakeup_stats);
    }

    df_sched_bench::CpuFloodReport flood_rep{};
    if (run_mask[3]) {
        log_ts("3/6 16-thread CPU flood + interactive UI/audio...");
        flood_rep = df_sched_bench::run_cpu_flood_16t_ui_audio(timer, 16, ui_frames);
        results.push_back(flood_rep.ui_jitter_stats);
    }

    if (run_mask[4]) {
        log_ts("4a/6 8-thread contended mutex lock-convoy (unhinted)...");
        results.push_back(df_sched_bench::run_unhinted_mutex_convoy_8t(timer, 8, mutex_iters));
        log_ts("4b/6 8-thread contended mutex lock-convoy (PreemptControlPage + SafePoint)...");
        results.push_back(df_sched_bench::run_hinted_mutex_convoy_8t(timer, 8, mutex_iters));
    }

    df_sched_bench::CtxSimdReport ctx_rep{};
    if (run_mask[5]) {
        log_ts("5/6 Minimal safe-point vs full dirty-SIMD ctx switch + UI...");
        ctx_rep = df_sched_bench::run_safepoint_vs_full_ctx_simd(timer, switch_iters, ui_frames);
        results.push_back(ctx_rep.safepoint_clean_ctx_stats);
        results.push_back(ctx_rep.full_simd_dirty_ctx_stats);
        results.push_back(ctx_rep.cosched_ui_jitter_stats);
    }

    df_sched_bench::SoonestIrqReport irq_rep{};
    if (run_mask[6]) {
        log_ts("6/6 All-cores-busy Soonest-Release IRQ/IPC wakeup...");
        irq_rep = df_sched_bench::run_all_cores_busy_irq_wakeup(timer, irq_iters);
        results.push_back(irq_rep.irq_wakeup_stats);
    }
    log_ts("Requested benchmarks completed.");

    std::printf("\n");
    df_bench::print_table_header();
    for (const auto& s : results) {
        df_bench::print_table_row(s);
    }
    std::printf("\n");

    print_sched_json_report(
        os_name,
        arch_name,
        has_sched_hints,
        timer,
        results,
        spin_rep,
        crit_rep,
        flood_rep,
        ctx_rep,
        irq_rep);

    bool ok = (!run_mask[1] || spin_rep.ui_frame_drops == 0) &&
              (!run_mask[2] || (crit_rep.ui_frame_drops == 0 && crit_rep.sibling_progress_iters > 0)) &&
              (!run_mask[3] || flood_rep.ui_frame_drops == 0) &&
              (!run_mask[5] || ctx_rep.cosched_ui_drops == 0);
#if defined(__dinoforge__)
    if (run_mask[2] && (crit_rep.mapped_workers == 0 || crit_rep.max_abuse_strikes < 3 ||
                        crit_rep.throttled_workers == 0)) {
        ok = false;
    }
#endif
    std::printf("[dino_sched_bench] SCHED_36U6_DONE\n");
    std::printf("[dino_sched_bench] %s\n", ok ? "E2E_PASS" : "E2E_FAIL");
    std::fflush(stdout);
    return ok ? 0 : 1;
}
