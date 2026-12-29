#pragma once
/*
 * benchmarks/src/sched_adversarial.hpp
 *
 * Adversarial preemption-guarantee & unhinted mutex baseline module for `dinoforgeos-36u.6`.
 * Compiled WITHOUT `-fdinoforge-sched-hints` in `sched_adversarial.cpp` so adversarial
 * workers contain zero compiler-emitted `.dinoforge.sched` ranges or cooperative polls.
 */
#include "bench_stats.hpp"

#include <cstdint>
#include <string>
#include <vector>

#if defined(__dinoforge__)
#include <dinoforge/abi.h>
#ifndef DF_SYS_PREEMPT_CTL_MAP
#define DF_SYS_PREEMPT_CTL_MAP 126
#endif
#else
#ifndef DF_PREEMPT_CTL_ENABLED
#define DF_PREEMPT_CTL_ENABLED 1u
#define DF_PREEMPT_CTL_HAS_SCHED_SECTION 2u
#define DF_PREEMPT_CTL_THROTTLED 4u
#define DF_PREEMPT_CTL_PINNED_LEASE 8u
#define DF_PREEMPT_USER_COOP_RUNTIME 1u
#define DF_PREEMPT_USER_URGENT_LOCK 2u
#define DF_YIELD_SAFE_POINT_COOPERATIVE 0ULL
#define DF_YIELD_SAFE_POINT_EXIT_CRITICAL 1ULL
#define DF_YIELD_SAFE_POINT_ACK_PREEMPT 2ULL

struct alignas(64) df_preempt_control_page_t {
    uint32_t preempt_requested;
    uint32_t cpu_id;
    uint64_t preempt_seq;
    uint64_t grace_deadline_ns;
    uint32_t abuse_strikes;
    uint32_t flags;
    uint32_t version;
    uint32_t struct_size;
    uint64_t _k_reserved[3];
    uint32_t in_critical_section;
    uint32_t user_flags;
    uint64_t crit_pc_hint;
    uint64_t yield_seq_hint;
    uint64_t _u_reserved[5];
};
static_assert(sizeof(df_preempt_control_page_t) == 128, "df_preempt_control_page_t must be 128B");
#endif
#endif

namespace df_sched_bench {

void init_sched_timer(df_bench::TimerContext& timer, const char* self_exe_path) noexcept;
void set_current_thread_interactive() noexcept;

df_preempt_control_page_t* bind_thread_preempt_ctl(uint32_t user_flags, bool* kernel_mapped = nullptr) noexcept;
void call_yield_safe_point(uint64_t flags, uint64_t pc) noexcept;
void call_legacy_yield() noexcept;

struct AdversarialSpinReport {
    df_bench::BenchStats ui_cadence_stats;
    df_bench::BenchStats hard_preempt_wakeup_stats;
    uint64_t ui_frame_drops{0};
    uint64_t spin_preempt_seq_deltas{0};
    uint64_t spin_observed_gaps{0};
    uint64_t spin_yield_calls{0};
    uint64_t spin_total_iters{0};
};

struct AdversarialForgedCritReport {
    df_bench::BenchStats ui_cadence_stats;
    df_bench::BenchStats hard_preempt_wakeup_stats;
    uint64_t ui_frame_drops{0};
    uint64_t max_abuse_strikes{0};
    uint64_t throttled_workers{0};
    uint64_t sibling_progress_iters{0};
    uint64_t mapped_workers{0};
};

AdversarialSpinReport run_adversarial_spin_loop(
    const df_bench::TimerContext& timer,
    size_t num_spinners,
    size_t ui_frames,
    size_t wakeup_probes
);

AdversarialForgedCritReport run_adversarial_forged_crit(
    const df_bench::TimerContext& timer,
    size_t num_malicious,
    size_t ui_frames,
    size_t wakeup_probes
);

df_bench::BenchStats run_unhinted_mutex_convoy_8t(
    const df_bench::TimerContext& timer,
    size_t num_threads,
    size_t iters_per_thread
);

} // namespace df_sched_bench
