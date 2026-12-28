#![cfg_attr(not(feature = "std"), no_std)]

//! Zero-Copy VMO Tensor & GIL-Free Async Loom GPU/NPU Compute Bridge (`dinoforge.loom`).
//!
//! Backs DinoForgeOS's CPython 3.13 port with 64-byte SIMD/DMA-aligned unified-memory tensors
//! (`VmoTensor`), an in-memory compiled `.loom` kernel cache keyed by `(source_hash, target_isa)`,
//! and asynchronous command batch dispatch across AMD RDNA 3.5/4, AMD XDNA 2 NPU, Apple M5 AGX
//! & ANE, Qualcomm Adreno 810/830 & Hexagon v79 NPU, and NVIDIA Maxwell GM20B.

extern crate alloc;

pub mod ffi;
pub mod runtime;
pub mod tensor;

pub use ffi::{
    DF_DTYPE_BF16, DF_DTYPE_F16, DF_DTYPE_F32, DF_DTYPE_I8, DF_DTYPE_U8, DF_LOOM_ACCEL_ACTIVE,
    DF_LOOM_ACCEL_AMD_RDNA35, DF_LOOM_ACCEL_AMD_XDNA2_NPU, DF_LOOM_ACCEL_APPLE_M5_AGX,
    DF_LOOM_ACCEL_APPLE_M5_ANE, DF_LOOM_ACCEL_CPU_SIMD, DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B,
    DF_LOOM_ACCEL_QCOM_ADRENO8XX, DF_LOOM_ACCEL_QCOM_HEXAGON_NPU, DF_LOOM_OK, DfDmaDescriptor,
    DfLoomRuntime, DfLoomStats, DfVmoTensor,
};
pub use runtime::{
    CommandBatch, CommandOp, CommandPacket, CompiledKernel, DispatchReceipt, KernelCache,
    LBIN_MAGIC, LBIN_VERSION, LbinKernelHeader, LoomAccelerator, LoomAiRuntime, RuntimeError,
    RuntimeStats, crc32c, fnv1a_64,
};
pub use tensor::{
    DMA_FLAG_COHERENT_UNIFIED, DMA_FLAG_PCI_P2P, DMA_FLAG_READABLE, DMA_FLAG_WRITABLE, DType,
    DmaDescriptor, MAX_DIMS, MemoryPathKind, TensorError, VMO_ALIGN, VmoTensor, add_f32,
    bf16_to_f32, f16_to_f32, f32_to_bf16, f32_to_f16, matmul_f32, mul_f32, relu_f32, softmax_f32,
};
