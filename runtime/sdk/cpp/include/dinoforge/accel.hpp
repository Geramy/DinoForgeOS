#pragma once
/*
 * DinoForgeOS C++23 Accelerator & Loom AQL Dispatch API.
 */
#include "core.hpp"

namespace df {

struct alignas(64) AqlDispatchPacket {
    uint16_t header;
    uint16_t setup;
    uint16_t workgroup_size_x;
    uint16_t workgroup_size_y;
    uint16_t workgroup_size_z;
    uint16_t reserved0;
    uint32_t grid_size_x;
    uint32_t grid_size_y;
    uint32_t grid_size_z;
    uint32_t private_segment_size;
    uint32_t group_segment_size;
    uint64_t kernel_object;
    uint64_t kernarg_address;
    uint64_t reserved2;
    uint64_t completion_signal;
};
static_assert(sizeof(AqlDispatchPacket) == 64, "HSA AQL packet must be 64 bytes");

namespace accel {

inline Result<df_accel_desc_t> query() noexcept {
    df_accel_desc_t desc{};
    const auto r = df_syscall6(
        DF_SYS_ACCEL_QUERY, reinterpret_cast<uint64_t>(&desc), 0, 0, 0, 0, 0
    );
    if (r < 0) return Result<df_accel_desc_t>::Err(r);
    return Result<df_accel_desc_t>::Ok(desc);
}

inline Result<uint64_t> map_vmo(const Vmo& vmo, bool writable = true) noexcept {
    const auto r = df_syscall6(
        DF_SYS_ACCEL_MAP_VMO, vmo.cap(), writable ? 1u : 0u, 0, 0, 0, 0
    );
    if (r < 0) return Result<uint64_t>::Err(r);
    return Result<uint64_t>::Ok(static_cast<uint64_t>(r));
}

inline Result<uint64_t> submit(uint16_t queue_id, uint64_t cmd_iova, uint32_t cmd_len) noexcept {
    const auto r = df_syscall6(DF_SYS_ACCEL_SUBMIT, queue_id, cmd_iova, cmd_len, 0, 0, 0);
    if (r < 0) return Result<uint64_t>::Err(r);
    return Result<uint64_t>::Ok(static_cast<uint64_t>(r));
}

} // namespace accel

} // namespace df
