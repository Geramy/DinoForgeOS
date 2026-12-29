#![cfg_attr(not(feature = "std"), no_std)]

//! Zero-Copy VMO Tensor & GIL-Free Async Loom GPU/NPU Compute Bridge (`dinoforge.loom`).
//!
//! Backs DinoForgeOS's CPython 3.13 port with 64-byte SIMD/DMA-aligned unified-memory tensors
//! (`VmoTensor`), an in-memory compiled `.loom` kernel cache keyed by `(source_hash, target_isa)`,
//! and asynchronous command batch dispatch across AMD RDNA 3.5/4, AMD XDNA 2 NPU, Apple M5 AGX
//! & ANE, Qualcomm Adreno 810/830 & Hexagon v79 NPU, and NVIDIA Maxwell GM20B.

extern crate alloc;

#[cfg(all(not(feature = "std"), feature = "libc-runtime"))]
mod libc_rt {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::c_void;
    use core::panic::PanicInfo;
    use core::ptr;

    unsafe extern "C" {
        fn abort() -> !;
        fn free(ptr: *mut c_void);
        fn malloc(size: usize) -> *mut c_void;
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    }

    struct LibcAllocator;

    unsafe impl GlobalAlloc for LibcAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            let align = layout.align();
            if align <= core::mem::size_of::<usize>() * 2 {
                // SAFETY: `size >= 1`; musl/glibc malloc guarantees 2*sizeof(usize) alignment.
                return unsafe { malloc(size) }.cast::<u8>();
            }
            let mut out: *mut c_void = ptr::null_mut();
            let align_pow2 = align.max(core::mem::size_of::<*mut c_void>());
            // SAFETY: `out` is valid stack storage and `align_pow2` is a power-of-two >= sizeof(void*).
            let rc = unsafe { posix_memalign(&raw mut out, align_pow2, size) };
            if rc == 0 { out.cast::<u8>() } else { ptr::null_mut() }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            // SAFETY: `ptr` was returned by `malloc` or `posix_memalign`.
            unsafe { free(ptr.cast::<c_void>()) };
        }
    }

    #[global_allocator]
    static GLOBAL: LibcAllocator = LibcAllocator;

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        // SAFETY: Aborts cleanly on unrecoverable `#![no_std]` panic without pulling in `std` TLS.
        unsafe { abort() }
    }
}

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
