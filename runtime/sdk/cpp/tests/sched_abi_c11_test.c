/* C11 host ABI parity & layout verification test for DinoForgeOS scheduling ABI. */
#include <dinoforge/abi.h>

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t crc32c_sw(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

int main(void) {
    assert(DF_SYS_YIELD_SAFE_POINT == 127);
    assert(DF_SYS_MMAP_ANON == 125);
    assert(strcmp(DF_SCHED_SECTION_NAME, ".dinoforge.sched") == 0);
    assert(DF_SCHED_MAGIC == 0x43534644u);
    assert(DF_SCHED_VERSION == 1u);
    assert(DF_PREEMPT_CONTROL_VERSION == 1u);
    assert(DF_PREEMPT_CONTROL_PAGE_SIZE == 128u);

    /* Verify Castagnoli CRC32C matches Rust sched_crc32c("123456789") */
    const uint8_t vec[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    assert(crc32c_sw(vec, sizeof(vec)) == 0xE3069283u);

    /* Verify PreemptControlPage runtime alignment, cache-line separation, and inline helpers */
    df_preempt_control_page_t page;
    memset(&page, 0, sizeof(page));
    assert(((uintptr_t)&page % 64u) == 0u);
    assert(offsetof(df_preempt_control_page_t, in_critical_section) -
               offsetof(df_preempt_control_page_t, preempt_requested) == 64u);

    page.version = DF_PREEMPT_CONTROL_VERSION;
    page.struct_size = (uint32_t)sizeof(page);
    page.cpu_id = 2u;
    page.preempt_seq = 17u;
    page.grace_deadline_ns = 500000ull;
    page.flags = DF_PREEMPT_CTL_ENABLED | DF_PREEMPT_CTL_HAS_SCHED_SECTION;

    assert(df_preempt_load_requested(&page) == DF_PREEMPT_REQ_NONE);
    page.preempt_requested = DF_PREEMPT_REQ_YIELD | DF_PREEMPT_REQ_TIMESLICE_EXPIRED;
    assert(df_preempt_load_requested(&page) ==
           (DF_PREEMPT_REQ_YIELD | DF_PREEMPT_REQ_TIMESLICE_EXPIRED));

    df_preempt_set_in_critical(&page, 1u);
    assert(page.in_critical_section == 1u);

    /* Construct a valid `.dinoforge.sched` DFSC v1 section payload */
    uint8_t sec[64 + 2 * 24 + 2 * 16];
    memset(sec, 0, sizeof(sec));

    df_sched_section_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DF_SCHED_MAGIC;
    hdr.version = DF_SCHED_VERSION;
    hdr.header_size = (uint16_t)sizeof(hdr);
    hdr.flags = DF_SCHED_FLAG_COOP_YIELD | DF_SCHED_FLAG_CRITICAL_SECTIONS | DF_SCHED_FLAG_HAS_SAFE_POINTS;
    hdr.workload_class = DF_WORKLOAD_INTERACTIVE;
    hdr.crit_range_offset = 64u;
    hdr.crit_range_count = 2u;
    hdr.safe_point_offset = 64u + 2u * 24u;
    hdr.safe_point_count = 2u;
    hdr.section_size = (uint32_t)sizeof(sec);
    hdr.checksum = 0u;
    hdr.base_vaddr = 0x400000ull;
    hdr.grace_hint_ns = 25000u;

    df_sched_critical_range_t crits[2] = {
        {0x1000ull, 0x1040ull, DF_SCHED_CRIT_SPINLOCK, 150u},
        {0x2000ull, 0x2060ull, DF_SCHED_CRIT_ALLOCATOR, 300u},
    };
    df_sched_safe_point_t sps[2] = {
        {0x1040ull, 0u, DF_SCHED_SP_CALL_RETURN},
        {0x2060ull, 1u, DF_SCHED_SP_LOOP_BACKEDGE},
    };

    memcpy(sec, &hdr, sizeof(hdr));
    memcpy(sec + hdr.crit_range_offset, crits, sizeof(crits));
    memcpy(sec + hdr.safe_point_offset, sps, sizeof(sps));

    uint32_t sum = crc32c_sw(sec, sizeof(sec));
    memcpy(sec + offsetof(df_sched_section_header_t, checksum), &sum, sizeof(sum));

    /* Verify "DFSC" little-endian byte order */
    assert(sec[0] == 'D' && sec[1] == 'F' && sec[2] == 'S' && sec[3] == 'C');

    printf("C11 sched ABI test passed (header=%zu, crit=%zu, sp=%zu, preempt=%zu, crc32c=0x%08x)\n",
           sizeof(df_sched_section_header_t),
           sizeof(df_sched_critical_range_t),
           sizeof(df_sched_safe_point_t),
           sizeof(df_preempt_control_page_t),
           sum);
    return 0;
}
