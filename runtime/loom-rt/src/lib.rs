#![no_std]

//! Userspace ROCm/HRX Loom Runtime (`loom-rt`) for DinoForgeOS.
//!
//! Bridges install-time compiled Loom device binaries (`/sys/loom/gpu0/*.loom`) onto
//! DinoForgeOS's capability-backed `Vmo`, `Fence`, and `AccelSubmit` syscalls, automatically
//! selecting the hardware-native 64-byte dispatch packet format:
//! - **AMD RDNA 3.5 / RDNA 4 (`gfx1151`, `gfx1201`)**: HSA/ROCm `HsaAqlDispatchPacket`
//! - **Apple M5 Max (`apple-m5-max-gpu`)**: AGX USC `AppleM5DispatchPacket` (32-wide SIMDgroup)

pub mod artifact;
pub mod runtime;

pub use artifact::{
    LOOM_MAGIC, LOOM_OP_FILL, LOOM_OP_SAXPY, LOOM_OP_VEC_ADD, LOOM_VERSION_1, LoomCodeHeader,
    LoomCodeObject, MAX_LOOM_CODE_SIZE, crc32c_sw,
};
pub use runtime::{
    AppleM5DispatchPacket, AqlDispatchPacket, HSA_PACKET_BARRIER_BIT, HSA_PACKET_TYPE_BARRIER_AND,
    HSA_PACKET_TYPE_INVALID, HSA_PACKET_TYPE_KERNEL_DISPATCH, HsaAqlDispatchPacket, LoadedKernel,
    LoomBackend, LoomBuffer, LoomKernArgs, LoomRuntime, encode_dispatch_packet,
};
