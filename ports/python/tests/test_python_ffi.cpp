// C++20 verification harness for DinoForgeOS CPython 3.13 `dinoforge_loom_py` C-ABI.
// Links directly against `libdinoforge_loom_py.a` with zero external dependencies.

#include "dinoforge_loom_py.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

void require_true(bool cond, const char *expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n", __FILE__, line, expr);
        std::exit(1);
    }
}

#define CHECK(expr) require_true((expr), #expr, __LINE__)

void test_zero_copy_vmo_tensors_and_alignment() {
    DfLoomRuntime *rt = df_loom_rt_create(DF_LOOM_ACCEL_AMD_RDNA35);
    CHECK(rt != nullptr);

    const size_t shape[2] = {2, 3};
    DfVmoTensor *t = df_loom_tensor_alloc(rt, shape, 2, DF_DTYPE_F32);
    CHECK(t != nullptr);

    size_t byte_len = 0;
    void *data = df_loom_tensor_data(t, &byte_len);
    CHECK(data != nullptr);
    CHECK(byte_len == 2 * 3 * sizeof(float));
    CHECK((reinterpret_cast<std::uintptr_t>(data) % DF_VMO_ALIGN_BYTES) == 0);

    DfDmaDescriptor desc{};
    CHECK(df_loom_tensor_dma_desc(t, &desc) == DF_LOOM_OK);
    CHECK(desc.vmo_id > 0);
    CHECK(desc.align_bytes == DF_VMO_ALIGN_BYTES);
    CHECK(desc.path_kind == DF_MEM_ZERO_COPY_UNIFIED);
    CHECK(desc.byte_len == byte_len);
    CHECK(desc.byte_offset == 0);

    // Zero-copy view must alias the exact same 64-byte aligned VMO pointer.
    DfVmoTensor *view = df_loom_tensor_view(t);
    CHECK(view != nullptr);
    size_t view_bytes = 0;
    void *view_data = df_loom_tensor_data(view, &view_bytes);
    CHECK(view_data == data);
    CHECK(view_bytes == byte_len);

    df_loom_tensor_free(view);
    df_loom_tensor_free(t);
    df_loom_rt_destroy(rt);
    std::printf("[PASS] test_zero_copy_vmo_tensors_and_alignment\n");
}

void test_cached_kernel_compile_across_gpu_and_npu_targets() {
    DfLoomRuntime *rt = df_loom_rt_create(DF_LOOM_ACCEL_APPLE_M5_AGX);
    CHECK(rt != nullptr);

    const char *src =
        "@loom.kernel(workgroup=[64,1,1]) fn flash_attn_fp16(q: vmo<f16>, k: vmo<f16>, v: vmo<f16>) {}";
    const size_t src_len = std::strlen(src);

    const uint32_t targets[] = {
        DF_LOOM_ACCEL_AMD_XDNA2_NPU,
        DF_LOOM_ACCEL_APPLE_M5_ANE,
        DF_LOOM_ACCEL_QCOM_ADRENO8XX,
        DF_LOOM_ACCEL_QCOM_HEXAGON_NPU,
        DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B,
        DF_LOOM_ACCEL_AMD_RDNA35,
    };

    uint64_t compiled_ids[6] = {};
    for (size_t i = 0; i < 6; ++i) {
        uint64_t k1 = 0;
        uint32_t hit1 = 99;
        CHECK(df_loom_compile_cached(rt, src, src_len, targets[i], &k1, &hit1) == DF_LOOM_OK);
        CHECK(k1 > 0);
        CHECK(hit1 == 0); // Cold miss

        uint64_t k2 = 0;
        uint32_t hit2 = 99;
        CHECK(df_loom_compile_cached(rt, src, src_len, targets[i], &k2, &hit2) == DF_LOOM_OK);
        CHECK(k2 == k1);
        CHECK(hit2 == 1); // Hot cache hit!

        for (size_t prev = 0; prev < i; ++prev) {
            CHECK(compiled_ids[prev] != k1); // Separate binary per ISA target
        }
        compiled_ids[i] = k1;
    }

    DfLoomStats stats{};
    CHECK(df_loom_rt_stats(rt, &stats) == DF_LOOM_OK);
    CHECK(stats.cache_misses == 6);
    CHECK(stats.cache_hits == 6);
    CHECK(stats.cached_kernels == 6);

    df_loom_rt_destroy(rt);
    std::printf("[PASS] test_cached_kernel_compile_across_gpu_and_npu_targets\n");
}

void test_matmul_relu_softmax_execution_and_telemetry() {
    DfLoomRuntime *rt = df_loom_rt_create(DF_LOOM_ACCEL_AMD_XDNA2_NPU);
    CHECK(rt != nullptr);

    const size_t shape_a[2] = {2, 3};
    const size_t shape_b[2] = {3, 2};
    const size_t shape_out[2] = {2, 2};

    DfVmoTensor *a = df_loom_tensor_alloc(rt, shape_a, 2, DF_DTYPE_F32);
    DfVmoTensor *b = df_loom_tensor_alloc(rt, shape_b, 2, DF_DTYPE_F32);
    DfVmoTensor *mm = df_loom_tensor_alloc(rt, shape_out, 2, DF_DTYPE_F32);
    DfVmoTensor *rl = df_loom_tensor_alloc(rt, shape_out, 2, DF_DTYPE_F32);
    DfVmoTensor *sm = df_loom_tensor_alloc(rt, shape_out, 2, DF_DTYPE_F32);
    CHECK(a && b && mm && rl && sm);

    auto *a_f32 = static_cast<float *>(df_loom_tensor_data(a, nullptr));
    auto *b_f32 = static_cast<float *>(df_loom_tensor_data(b, nullptr));
    const float a_init[6] = {1.0f, 2.0f, 3.0f, -4.0f, 5.0f, -6.0f};
    const float b_init[6] = {7.0f, -8.0f, 9.0f, 10.0f, -11.0f, 12.0f};
    std::memcpy(a_f32, a_init, sizeof(a_init));
    std::memcpy(b_f32, b_init, sizeof(b_init));

    uint64_t fence1 = 0, fence2 = 0, fence3 = 0, fence4 = 0;
    CHECK(df_loom_dispatch_matmul(rt, a, b, mm, &fence1) == DF_LOOM_OK);
    CHECK(df_loom_dispatch_relu(rt, mm, rl, &fence2) == DF_LOOM_OK);
    CHECK(df_loom_dispatch_softmax(rt, rl, sm, &fence3) == DF_LOOM_OK);
    // Repeat matmul to verify builtin kernel cache hit on second dispatch.
    CHECK(df_loom_dispatch_matmul(rt, a, b, mm, &fence4) == DF_LOOM_OK);
    CHECK(fence1 == 1 && fence2 == 2 && fence3 == 3 && fence4 == 4);

    const auto *mm_f32 = static_cast<const float *>(df_loom_tensor_data(mm, nullptr));
    CHECK(std::fabs(mm_f32[0] - (-8.0f)) < 1e-5f);
    CHECK(std::fabs(mm_f32[1] - 48.0f) < 1e-5f);
    CHECK(std::fabs(mm_f32[2] - 83.0f) < 1e-5f);
    CHECK(std::fabs(mm_f32[3] - 10.0f) < 1e-5f);

    const auto *rl_f32 = static_cast<const float *>(df_loom_tensor_data(rl, nullptr));
    CHECK(std::fabs(rl_f32[0] - 0.0f) < 1e-5f);
    CHECK(std::fabs(rl_f32[1] - 48.0f) < 1e-5f);
    CHECK(std::fabs(rl_f32[2] - 83.0f) < 1e-5f);
    CHECK(std::fabs(rl_f32[3] - 10.0f) < 1e-5f);

    const auto *sm_f32 = static_cast<const float *>(df_loom_tensor_data(sm, nullptr));
    CHECK(std::fabs((sm_f32[0] + sm_f32[1]) - 1.0f) < 1e-5f);
    CHECK(std::fabs((sm_f32[2] + sm_f32[3]) - 1.0f) < 1e-5f);
    CHECK(sm_f32[1] > 0.999f);
    CHECK(sm_f32[2] > 0.999f);

    DfLoomStats stats{};
    CHECK(df_loom_rt_stats(rt, &stats) == DF_LOOM_OK);
    CHECK(stats.dispatches == 4);
    CHECK(stats.batches_submitted == 4);
    CHECK(stats.completed_fences == 4);
    CHECK(stats.cache_hits == 1);
    CHECK(stats.cache_misses == 3);
    CHECK(stats.zero_copy_bytes >= (24 + 24 + 16 + 16 + 16));
    CHECK(stats.active_accelerator == DF_LOOM_ACCEL_AMD_XDNA2_NPU);

    df_loom_tensor_free(sm);
    df_loom_tensor_free(rl);
    df_loom_tensor_free(mm);
    df_loom_tensor_free(b);
    df_loom_tensor_free(a);
    df_loom_rt_destroy(rt);
    std::printf("[PASS] test_matmul_relu_softmax_execution_and_telemetry\n");
}

} // namespace

int main() {
    test_zero_copy_vmo_tensors_and_alignment();
    test_cached_kernel_compile_across_gpu_and_npu_targets();
    test_matmul_relu_softmax_execution_and_telemetry();
    std::printf("All DinoForgeOS Python C-ABI tests passed!\n");
    return 0;
}
