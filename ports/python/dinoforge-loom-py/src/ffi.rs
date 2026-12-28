//! C-ABI bridge (`dinoforge_loom_py.h`) callable from CPython C-extensions or `ctypes`.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::slice;

use crate::runtime::{LoomAccelerator, LoomAiRuntime, RuntimeError, RuntimeStats};
use crate::tensor::{DType, DmaDescriptor, TensorError, VmoTensor};

/// FFI status codes.
pub const DF_LOOM_OK: i32 = 0;
pub const DF_LOOM_ERR_NULL: i32 = -1;
pub const DF_LOOM_ERR_INVALID_ARG: i32 = -2;
pub const DF_LOOM_ERR_SHAPE: i32 = -3;
pub const DF_LOOM_ERR_DTYPE: i32 = -4;
pub const DF_LOOM_ERR_ALLOC: i32 = -5;
pub const DF_LOOM_ERR_COMPILE: i32 = -6;
pub const DF_LOOM_ERR_SHARED_VIEW: i32 = -7;

/// Accelerator IDs mirrored in `include/dinoforge_loom_py.h`.
pub const DF_LOOM_ACCEL_AMD_RDNA35: u32 = LoomAccelerator::AmdRdna35 as u32;
pub const DF_LOOM_ACCEL_AMD_XDNA2_NPU: u32 = LoomAccelerator::AmdXdna2Npu as u32;
pub const DF_LOOM_ACCEL_APPLE_M5_AGX: u32 = LoomAccelerator::AppleM5Agx as u32;
pub const DF_LOOM_ACCEL_APPLE_M5_ANE: u32 = LoomAccelerator::AppleM5Ane as u32;
pub const DF_LOOM_ACCEL_QCOM_ADRENO8XX: u32 = LoomAccelerator::QcomAdreno8xx as u32;
pub const DF_LOOM_ACCEL_QCOM_HEXAGON_NPU: u32 = LoomAccelerator::QcomHexagonNpu as u32;
pub const DF_LOOM_ACCEL_NVIDIA_MAXWELL_GM20B: u32 = LoomAccelerator::NvidiaMaxwellGm20b as u32;
pub const DF_LOOM_ACCEL_CPU_SIMD: u32 = LoomAccelerator::CpuSimd as u32;
pub const DF_LOOM_ACCEL_ACTIVE: u32 = 0xFFFF_FFFF;

/// DType IDs mirrored in `include/dinoforge_loom_py.h`.
pub const DF_DTYPE_F32: u32 = DType::F32 as u32;
pub const DF_DTYPE_F16: u32 = DType::F16 as u32;
pub const DF_DTYPE_BF16: u32 = DType::Bf16 as u32;
pub const DF_DTYPE_I8: u32 = DType::I8 as u32;
pub const DF_DTYPE_U8: u32 = DType::U8 as u32;

/// Opaque runtime handle exposed over the C ABI.
pub struct DfLoomRuntime {
    inner: LoomAiRuntime,
}

/// Opaque zero-copy VMO tensor handle exposed over the C ABI.
pub struct DfVmoTensor {
    inner: VmoTensor,
}

/// C-ABI alias for `DmaDescriptor`.
pub type DfDmaDescriptor = DmaDescriptor;

/// C-ABI alias for `RuntimeStats`.
pub type DfLoomStats = RuntimeStats;

#[inline]
fn map_tensor_err(err: TensorError) -> i32 {
    match err {
        TensorError::InvalidRank | TensorError::SliceOutOfBounds | TensorError::NonContiguous => {
            DF_LOOM_ERR_INVALID_ARG
        }
        TensorError::ShapeMismatch | TensorError::ShapeOverflow => DF_LOOM_ERR_SHAPE,
        TensorError::DTypeMismatch => DF_LOOM_ERR_DTYPE,
        TensorError::AllocationFailed => DF_LOOM_ERR_ALLOC,
        TensorError::SharedViewImmutable => DF_LOOM_ERR_SHARED_VIEW,
        TensorError::UnsupportedOperation => DF_LOOM_ERR_INVALID_ARG,
    }
}

#[inline]
fn map_runtime_err(err: RuntimeError) -> i32 {
    match err {
        RuntimeError::EmptyKernelSource => DF_LOOM_ERR_COMPILE,
        RuntimeError::InvalidAccelerator | RuntimeError::EmptyBatch => DF_LOOM_ERR_INVALID_ARG,
        RuntimeError::Tensor(te) => map_tensor_err(te),
    }
}

/// Creates a new `DfLoomRuntime` bound to `accel_id`. Returns NULL on invalid accelerator ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_rt_create(accel_id: u32) -> *mut DfLoomRuntime {
    let Some(accel) = LoomAccelerator::from_u32(accel_id) else {
        return core::ptr::null_mut();
    };
    let boxed = Box::new(DfLoomRuntime {
        inner: LoomAiRuntime::new(accel),
    });
    Box::into_raw(boxed)
}

/// Switches the active accelerator of an existing runtime without clearing its kernel cache.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_rt_set_accelerator(
    rt: *mut DfLoomRuntime,
    accel_id: u32,
) -> i32 {
    if rt.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    let Some(accel) = LoomAccelerator::from_u32(accel_id) else {
        return DF_LOOM_ERR_INVALID_ARG;
    };
    // SAFETY: Caller guarantees `rt` is a valid pointer from `df_loom_rt_create`.
    unsafe { (*rt).inner.set_accelerator(accel) };
    DF_LOOM_OK
}

/// Destroys a runtime previously allocated with `df_loom_rt_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_rt_destroy(rt: *mut DfLoomRuntime) {
    if !rt.is_null() {
        // SAFETY: `rt` was produced by `Box::into_raw` in `df_loom_rt_create`.
        unsafe { drop(Box::from_raw(rt)) };
    }
}

/// Allocates a 64-byte aligned zero-copy `DfVmoTensor` on `rt`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_tensor_alloc(
    rt: *mut DfLoomRuntime,
    shape: *const usize,
    ndim: usize,
    dtype: u32,
) -> *mut DfVmoTensor {
    if rt.is_null() || shape.is_null() || ndim == 0 {
        return core::ptr::null_mut();
    }
    let Some(dt) = DType::from_u32(dtype) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `shape` is non-null and points to `ndim` elements.
    let dims = unsafe { slice::from_raw_parts(shape, ndim) };
    // SAFETY: `rt` is non-null and owned by the caller.
    let res = unsafe { (*rt).inner.alloc_tensor(dims, dt) };
    match res {
        Ok(tensor) => Box::into_raw(Box::new(DfVmoTensor { inner: tensor })),
        Err(_) => core::ptr::null_mut(),
    }
}

/// Creates a zero-copy view sharing the exact backing VMO of `src`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_tensor_view(src: *const DfVmoTensor) -> *mut DfVmoTensor {
    if src.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `src` is a valid non-null handle.
    let view = unsafe { (*src).inner.view() };
    Box::into_raw(Box::new(DfVmoTensor { inner: view }))
}

/// Returns the direct 64-byte aligned pointer to `tensor`'s VMO payload (zero copy).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_tensor_data(
    tensor: *mut DfVmoTensor,
    out_byte_len: *mut usize,
) -> *mut c_void {
    if tensor.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `tensor` is a valid handle.
    let t = unsafe { &(*tensor).inner };
    if !out_byte_len.is_null() {
        // SAFETY: `out_byte_len` is non-null and writable.
        unsafe { *out_byte_len = t.nbytes() };
    }
    t.as_raw_mut_ptr() as *mut c_void
}

/// Exports the hardware DMA descriptor of `tensor` into `out_desc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_tensor_dma_desc(
    tensor: *const DfVmoTensor,
    out_desc: *mut DfDmaDescriptor,
) -> i32 {
    if tensor.is_null() || out_desc.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: Both pointers are validated non-null.
    unsafe {
        *out_desc = (*tensor).inner.export_dma_descriptor();
    }
    DF_LOOM_OK
}

/// Releases a `DfVmoTensor` handle (and frees the backing VMO when the last view drops).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_tensor_free(tensor: *mut DfVmoTensor) {
    if !tensor.is_null() {
        // SAFETY: `tensor` was created by `Box::into_raw`.
        unsafe { drop(Box::from_raw(tensor)) };
    }
}

/// Compiles (or hits cache for) a UTF-8 `.loom` kernel targeting `accel_id` (or `DF_LOOM_ACCEL_ACTIVE`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_compile_cached(
    rt: *mut DfLoomRuntime,
    source_utf8: *const u8,
    source_len: usize,
    accel_id: u32,
    out_kernel_id: *mut u64,
    out_cache_hit: *mut u32,
) -> i32 {
    if rt.is_null() || source_utf8.is_null() || source_len == 0 {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: Caller passes valid UTF-8 source buffer of `source_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(source_utf8, source_len) };
    let Ok(source) = core::str::from_utf8(bytes) else {
        return DF_LOOM_ERR_COMPILE;
    };

    // SAFETY: `rt` is a valid mutable runtime handle.
    let runtime = unsafe { &mut (*rt).inner };
    let res = if accel_id == DF_LOOM_ACCEL_ACTIVE {
        runtime.compile_cached(source)
    } else {
        let Some(target) = LoomAccelerator::from_u32(accel_id) else {
            return DF_LOOM_ERR_INVALID_ARG;
        };
        runtime.compile_cached_for(source, target)
    };

    match res {
        Ok((kernel_id, hit)) => {
            if !out_kernel_id.is_null() {
                // SAFETY: Non-null output pointer.
                unsafe { *out_kernel_id = kernel_id };
            }
            if !out_cache_hit.is_null() {
                // SAFETY: Non-null output pointer.
                unsafe { *out_cache_hit = if hit { 1 } else { 0 } };
            }
            DF_LOOM_OK
        }
        Err(e) => map_runtime_err(e),
    }
}

/// Dispatches FP32 matrix multiplication `out = a @ b` over zero-copy VMO tensors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_dispatch_matmul(
    rt: *mut DfLoomRuntime,
    a: *const DfVmoTensor,
    b: *const DfVmoTensor,
    out: *mut DfVmoTensor,
    out_fence: *mut u64,
) -> i32 {
    if rt.is_null() || a.is_null() || b.is_null() || out.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: All handles are non-null and valid; `out` is exclusively mutated.
    let res = unsafe {
        (*rt)
            .inner
            .dispatch_matmul(&(*a).inner, &(*b).inner, &mut (*out).inner)
    };
    match res {
        Ok(receipt) => {
            if !out_fence.is_null() {
                // SAFETY: Non-null output pointer.
                unsafe { *out_fence = receipt.fence_value };
            }
            DF_LOOM_OK
        }
        Err(e) => map_runtime_err(e),
    }
}

/// Dispatches FP32 ReLU `out = max(0, input)` over zero-copy VMO tensors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_dispatch_relu(
    rt: *mut DfLoomRuntime,
    input: *const DfVmoTensor,
    out: *mut DfVmoTensor,
    out_fence: *mut u64,
) -> i32 {
    if rt.is_null() || input.is_null() || out.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: All handles are non-null and valid.
    let res = unsafe {
        (*rt)
            .inner
            .dispatch_relu(&(*input).inner, &mut (*out).inner)
    };
    match res {
        Ok(receipt) => {
            if !out_fence.is_null() {
                // SAFETY: Non-null output pointer.
                unsafe { *out_fence = receipt.fence_value };
            }
            DF_LOOM_OK
        }
        Err(e) => map_runtime_err(e),
    }
}

/// Dispatches FP32 row-wise Softmax over zero-copy VMO tensors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_dispatch_softmax(
    rt: *mut DfLoomRuntime,
    input: *const DfVmoTensor,
    out: *mut DfVmoTensor,
    out_fence: *mut u64,
) -> i32 {
    if rt.is_null() || input.is_null() || out.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: All handles are non-null and valid.
    let res = unsafe {
        (*rt)
            .inner
            .dispatch_softmax(&(*input).inner, &mut (*out).inner)
    };
    match res {
        Ok(receipt) => {
            if !out_fence.is_null() {
                // SAFETY: Non-null output pointer.
                unsafe { *out_fence = receipt.fence_value };
            }
            DF_LOOM_OK
        }
        Err(e) => map_runtime_err(e),
    }
}

/// Populates `out_stats` with current runtime telemetry (`zero_copy_bytes`, `cache_hits`, etc.).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn df_loom_rt_stats(
    rt: *const DfLoomRuntime,
    out_stats: *mut DfLoomStats,
) -> i32 {
    if rt.is_null() || out_stats.is_null() {
        return DF_LOOM_ERR_NULL;
    }
    // SAFETY: Both pointers are non-null and valid.
    unsafe {
        *out_stats = (*rt).inner.stats();
    }
    DF_LOOM_OK
}
