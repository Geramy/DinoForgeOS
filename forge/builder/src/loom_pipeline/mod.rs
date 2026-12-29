//! Host GPU Firmware staging (`/firmware/amdgpu/*.bin`) + Install-Time Loom Compiler
//! orchestration (`/sys/loom/<gpu>/*.loom`).

mod compiler;
mod firmware;
mod stage;

pub use compiler::compile_loom_source;
pub use firmware::{
    CommonFirmwareHeader, SYNTHETIC_FW_MAGIC_TAG, SYNTHETIC_FW_MARKER,
    discover_amdgpu_firmware_in_dirs, discover_or_synthesize_amdgpu_firmware,
    is_synthetic_amdgpu_firmware, synthesize_gc_11_5_1_mec_firmware,
};
pub use runtime_loom_compiler::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, BUILTIN_CORE_LOOM_SRC, CDM_MODE_SIMD32_COHERENT,
    CDM_OP_BARRIER, CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE, CompiledLoomKernel,
    LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM, LOOM_FLAG_PAYLOAD_APPLE_ANE,
    LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_HSACO, LOOM_FLAG_PAYLOAD_ISA,
    LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
    LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_MAGIC, LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32,
    LOOM_OP_VEC_ADD_U32, LOOM_VERSION, LoomCodeObjectHeader, LoomCompileError, LoomExternFn,
    LoomIsaFamily, LoomKernel, LoomKernelFn, LoomModule, LoomParam, LoomStmt, M5_SHADER_MAGIC,
    M5_SIMDGROUP_WIDTH, NPU_MAGIC_AMD_XDNA, NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0,
    SUPPORTED_TARGETS, build_loom_code_object, crc32_ieee, crc32c_sw,
    emit_loom_isa_shader_payload, lower_kernel_to_opencl, parse_loom_source,
};
pub use stage::{LoomStageReport, stage_gpu_firmware_and_loom_artifacts};
