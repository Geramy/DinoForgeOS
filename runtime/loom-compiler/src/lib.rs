#![no_std]

//! Pure `#![no_std]` + `alloc` DinoForgeOS Loom GPU/NPU Shader & Compute Kernel Compiler.
//!
//! Shared identically between host install-time `forge/builder` and native Ring-3 `/bin/loomc`
//! with zero duplicated compiler logic across AMD RDNA/CDNA, Apple AGX, Qualcomm Adreno 8xx,
//! NVIDIA Maxwell `sm_53` (`GM20B`), AMD XDNA 2, Apple ANE, and Qualcomm Hexagon NPUs.

extern crate alloc;

pub mod code_object;
pub mod emitters;
pub mod maxwell_sm53;
pub mod parser;

pub use code_object::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, BUILTIN_CORE_LOOM_SRC, CDM_MODE_SIMD32_COHERENT,
    CDM_OP_BARRIER, CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE, CompiledLoomKernel,
    LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM, LOOM_FLAG_PAYLOAD_APPLE_ANE,
    LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_HSACO, LOOM_FLAG_PAYLOAD_ISA,
    LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
    LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_MAGIC, LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32,
    LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND, LOOM_OP_WR_BRUSH_IMAGE,
    LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, LOOM_OP_WR_BRUSH_MIX_BLEND, LOOM_OP_WR_BRUSH_OPACITY,
    LOOM_OP_WR_BRUSH_SOLID, LOOM_OP_WR_COMPOSITE, LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR,
    LOOM_OP_WR_CS_CLIP_BOX_SHADOW, LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE,
    LOOM_OP_WR_PS_QUAD, LOOM_OP_WR_PS_TEXT_RUN, LOOM_VERSION, LoomCodeObjectHeader,
    LoomCompileError, LoomIsaFamily, M5_SHADER_MAGIC, M5_SIMDGROUP_WIDTH, NPU_MAGIC_AMD_XDNA,
    NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0, SUPPORTED_TARGETS, build_loom_code_object,
    crc32_ieee, crc32c_sw,
};
pub use emitters::{
    compile_loom_source, emit_arch_matched_payload, emit_loom_isa_shader_payload,
};
pub use parser::{
    LoomExternFn, LoomKernel, LoomKernelFn, LoomModule, LoomParam, LoomStmt, kernel_op_and_layout,
    lower_kernel_to_opencl, parse_loom_source,
};
