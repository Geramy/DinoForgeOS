// C++20 host ABI parity & layout verification test for DinoForgeOS scheduling ABI.
#include <dinoforge/abi.h>
#include <dinoforge/core.hpp>

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

static_assert(sizeof(df_sched_section_header_t) == 64);
static_assert(alignof(df_sched_section_header_t) == 8);
static_assert(sizeof(df_sched_critical_range_t) == 24);
static_assert(alignof(df_sched_critical_range_t) == 8);
static_assert(sizeof(df_sched_safe_point_t) == 16);
static_assert(alignof(df_sched_safe_point_t) == 8);
static_assert(sizeof(df_preempt_control_page_t) == 128);
static_assert(alignof(df_preempt_control_page_t) == 64);
static_assert(DF_SYS_YIELD_SAFE_POINT == 127);

int main() {
    alignas(64) df_preempt_control_page_t page{};
    assert((reinterpret_cast<uintptr_t>(&page) % 64u) == 0u);

    page.version = DF_PREEMPT_CONTROL_VERSION;
    page.struct_size = sizeof(page);
    page.preempt_requested = DF_PREEMPT_REQ_HIGHER_PRIO;
    page.cpu_id = 7u;
    page.preempt_seq = 99u;
    page.grace_deadline_ns = 1234567ull;
    page.abuse_strikes = 0u;
    page.flags = DF_PREEMPT_CTL_ENABLED;

    assert(df_preempt_load_requested(&page) == DF_PREEMPT_REQ_HIGHER_PRIO);
    df_preempt_set_in_critical(&page, 3u);
    assert(page.in_critical_section == 3u);
    df_preempt_set_in_critical(&page, 0u);
    assert(page.in_critical_section == 0u);

    df_sched_section_header_t hdr{};
    hdr.magic = DF_SCHED_MAGIC;
    hdr.version = DF_SCHED_VERSION;
    hdr.header_size = sizeof(hdr);
    hdr.workload_class = DF_WORKLOAD_LATENCY_CRITICAL;
    hdr.section_size = sizeof(hdr);
    assert(hdr.magic == 0x43534644u);

    std::printf(
        "C++20 sched ABI test passed (header=%zu, crit=%zu, sp=%zu, preempt=%zu, syscall=%d)\n",
        sizeof(df_sched_section_header_t),
        sizeof(df_sched_critical_range_t),
        sizeof(df_sched_safe_point_t),
        sizeof(df_preempt_control_page_t),
        static_cast<int>(DF_SYS_YIELD_SAFE_POINT));
    return 0;
}
