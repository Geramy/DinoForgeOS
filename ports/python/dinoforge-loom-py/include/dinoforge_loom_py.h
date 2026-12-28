#ifndef DINOFORGE_LOOM_PY_H
#define DINOFORGE_LOOM_PY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define DF_LOOM_OK               0
#define DF_LOOM_ERR_NULL        -1
#define DF_LOOM_ERR_INVALID_ARG -2
#define DF_LOOM_ERR_SHAPE       -3
#define DF_LOOM_ERR_DTYPE       -4
#define DF_LOOM_ERR_ALLOC       -5
#define DF_LOOM_ERR_COMPILE     -6
#define DF_LOOM_ERR_SHARED_VIEW -7

/* Compute accelerator targets */
#define DF_LOOM_ACCEL_AMD_RDNA35           0u
#define DF_LOOM_ACCEL_AMD_XDNA2_NPU        1u
#define DF_LOOM_ACCEL_APPLE_M5_AGX         2u
#define DF_LOOM_ACCEL_APPLE_M5_ANE         3u
#define DF_LOOM_ACCEL_QCOM_ADRENO8XX       4u
#define DF_LOOM_ACCEL_QCOM_HEXAGON_NPU     5u
#define DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B 6u
#define DF_LOOM_ACCEL_CPU_SIMD             7u
#define DF_LOOM_ACCEL_ACTIVE               0xFFFFFFFFu

/* Tensor element dtypes */
#define DF_DTYPE_F32  0u
#define DF_DTYPE_F16  1u
#define DF_DTYPE_BF16 2u
#define DF_DTYPE_I8   3u
#define DF_DTYPE_U8   4u

/* Memory path kinds */
#define DF_MEM_ZERO_COPY_UNIFIED   0u
#define DF_MEM_DMA_FILE_TO_GPU     1u
#define DF_MEM_HOST_PINNED_STAGING 2u

/* Mandatory VMO alignment in bytes */
#define DF_VMO_ALIGN_BYTES 64u

typedef struct DfLoomRuntime DfLoomRuntime;
typedef struct DfVmoTensor DfVmoTensor;

typedef struct DfDmaDescriptor {
    uint64_t vmo_id;
    uint64_t phys_or_va_addr;
    uint64_t byte_offset;
    uint64_t byte_len;
    uint32_t align_bytes;
    uint32_t path_kind;
    uint32_t flags;
    uint32_t _reserved;
} DfDmaDescriptor;

typedef struct DfLoomStats {
    uint64_t zero_copy_bytes;
    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t dispatches;
    uint64_t batches_submitted;
    uint64_t completed_fences;
    uint32_t active_accelerator;
    uint32_t cached_kernels;
} DfLoomStats;

/* Runtime lifecycle */
DfLoomRuntime *df_loom_rt_create(uint32_t accel_id);
int32_t df_loom_rt_set_accelerator(DfLoomRuntime *rt, uint32_t accel_id);
void df_loom_rt_destroy(DfLoomRuntime *rt);
int32_t df_loom_rt_stats(const DfLoomRuntime *rt, DfLoomStats *out_stats);

/* Zero-copy 64-byte aligned VMO tensors */
DfVmoTensor *df_loom_tensor_alloc(
    DfLoomRuntime *rt,
    const size_t *shape,
    size_t ndim,
    uint32_t dtype);
DfVmoTensor *df_loom_tensor_view(const DfVmoTensor *src);
void *df_loom_tensor_data(DfVmoTensor *tensor, size_t *out_byte_len);
int32_t df_loom_tensor_dma_desc(const DfVmoTensor *tensor, DfDmaDescriptor *out_desc);
void df_loom_tensor_free(DfVmoTensor *tensor);

/* Cached Loom kernel compilation & GIL-free compute dispatch */
int32_t df_loom_compile_cached(
    DfLoomRuntime *rt,
    const char *source_utf8,
    size_t source_len,
    uint32_t accel_id,
    uint64_t *out_kernel_id,
    uint32_t *out_cache_hit);

int32_t df_loom_dispatch_matmul(
    DfLoomRuntime *rt,
    const DfVmoTensor *a,
    const DfVmoTensor *b,
    DfVmoTensor *out,
    uint64_t *out_fence);

int32_t df_loom_dispatch_relu(
    DfLoomRuntime *rt,
    const DfVmoTensor *input,
    DfVmoTensor *out,
    uint64_t *out_fence);

int32_t df_loom_dispatch_softmax(
    DfLoomRuntime *rt,
    const DfVmoTensor *input,
    DfVmoTensor *out,
    uint64_t *out_fence);

#ifdef __cplusplus
}
#endif

#endif /* DINOFORGE_LOOM_PY_H */
