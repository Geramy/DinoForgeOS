//! Pure `#![no_std]` + `alloc` multi-architecture GPU & NPU code object emitters
//! and top-level `compile_loom_source()` entry point.

mod adreno_npu;
mod amd_isa;
mod apple_agx;

use adreno_npu::{emit_adreno_a8xx_code_object_payload, emit_npu_envelope_payload};
use amd_isa::{emit_cdna_gfx9_isa_payload, emit_rdna_gfx11_isa_payload};
use apple_agx::emit_apple_agx_cdm_usc_payload;

use crate::code_object::{
    CompiledLoomKernel, LOOM_FLAG_PAYLOAD_ADRENO_A8XX, LOOM_FLAG_PAYLOAD_AGX_CDM,
    LOOM_FLAG_PAYLOAD_APPLE_ANE, LOOM_FLAG_PAYLOAD_CDNA_ISA, LOOM_FLAG_PAYLOAD_ISA,
    LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
    LOOM_FLAG_PAYLOAD_XDNA_AIE2P, LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32,
    LoomCodeObjectHeader, LoomCompileError, LoomIsaFamily, NPU_MAGIC_AMD_XDNA,
    NPU_MAGIC_APPLE_ANE5, NPU_MAGIC_QCOM_MBN0, build_loom_code_object,
};
use crate::maxwell_sm53::compile_loom_kernel_to_gm20b;
use crate::parser::{kernel_op_and_layout, lower_kernel_to_opencl, parse_loom_source};
use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

/// Compiles `.loom` DSL source natively into verified LOOM v1 code objects for ANY supported
/// GPU or NPU target ISA (`AmdRdna`, `AmdCdna`, `AppleAgx`, `QualcommAdreno`, `NvidiaMaxwell`,
/// `AmdXdna`, `AppleAne`, `QcomHexagon`, `Generic`).
pub fn compile_loom_source(
    source: &str,
    target_isa: &str,
) -> Result<Vec<CompiledLoomKernel>, LoomCompileError> {
    let module = parse_loom_source(source)?;
    if module.kernels.is_empty() {
        return Err(LoomCompileError::new(format!(
            "no @kernel functions found in .loom module '{}'",
            module.name
        )));
    }

    let isa_family = LoomIsaFamily::from_isa(target_isa);
    let mut compiled = Vec::with_capacity(module.kernels.len());

    for kernel in &module.kernels {
        let (op_id, wg, vgpr, sgpr) = kernel_op_and_layout(&kernel.name);
        let opencl_source = lower_kernel_to_opencl(kernel, wg);

        let (payload, flags) = if matches!(isa_family, LoomIsaFamily::NvidiaMaxwell) {
            let gm20 = compile_loom_kernel_to_gm20b(&kernel.name, source);
            (gm20.to_bytes(), LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL)
        } else {
            emit_arch_matched_payload(target_isa, op_id, wg, vgpr)
        };

        let code_object =
            build_loom_code_object(target_isa, op_id, wg, vgpr, sgpr, flags, &payload);
        LoomCodeObjectHeader::parse(&code_object).map_err(|e| {
            LoomCompileError::new(format!(
                "internal LOOM v1 verification failed for kernel '{}': {e}",
                kernel.name
            ))
        })?;

        compiled.push(CompiledLoomKernel {
            name: kernel.name.clone(),
            op_id,
            target_isa: target_isa.to_string(),
            isa_family,
            opencl_source,
            flags,
            used_clang: false,
            code_object,
        });
    }

    Ok(compiled)
}

/// Emits architecture-matched native machine code / command stream / NPU binary envelope + flags.
pub fn emit_arch_matched_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> (Vec<u8>, u16) {
    match LoomIsaFamily::from_isa(target_isa) {
        LoomIsaFamily::AppleAgx => (
            emit_apple_agx_cdm_usc_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_AGX_CDM,
        ),
        LoomIsaFamily::QualcommAdreno => (
            emit_adreno_a8xx_code_object_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
        ),
        LoomIsaFamily::NvidiaMaxwell => {
            let kname = match op_id {
                LOOM_OP_VEC_ADD_U32 => "vec_add",
                LOOM_OP_FILL_RGBA => "compositor_fill",
                LOOM_OP_SAXPY_F32 => "saxpy",
                _ => "generic",
            };
            (
                compile_loom_kernel_to_gm20b(kname, "").to_bytes(),
                LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
            )
        }
        LoomIsaFamily::AmdXdna => (
            emit_npu_envelope_payload(NPU_MAGIC_AMD_XDNA, 2, 0, 32, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_XDNA_AIE2P,
        ),
        LoomIsaFamily::AppleAne => (
            emit_npu_envelope_payload(NPU_MAGIC_APPLE_ANE5, 5, 0, 16, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_APPLE_ANE,
        ),
        LoomIsaFamily::QcomHexagon => {
            let hvx_threads = if target_isa.to_ascii_lowercase().contains("v79") {
                6
            } else {
                4
            };
            (
                emit_npu_envelope_payload(
                    NPU_MAGIC_QCOM_MBN0,
                    79,
                    0,
                    hvx_threads,
                    target_isa,
                    op_id,
                    wg,
                ),
                LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
            )
        }
        LoomIsaFamily::AmdCdna => (
            emit_cdna_gfx9_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_CDNA_ISA,
        ),
        LoomIsaFamily::AmdRdna | LoomIsaFamily::Generic => (
            emit_rdna_gfx11_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_ISA,
        ),
    }
}

/// Emits architecture-matched shader payload bytes for ANY supported Loom target ISA:
/// - RDNA (`gfx10*`/`gfx11*`/`gfx12*`): RDNA machine words (`s_endpgm = 0xBFB0_0000`)
/// - CDNA (`gfx908`/`gfx90a`/`gfx942`/`gfx950`): authentic CDNA GFX9 words (`s_endpgm = 0xBF81_0000`)
/// - Apple Silicon (`apple-m5-max-gpu`/`apple-agx-*`): `AM5G` header + 128B `AgxCdmCommandStream` + AGX USC bytecode
/// - Qualcomm Adreno (`adreno_810`/`adreno_830`): `A810`/`A830` code object + IEEE CRC32
/// - NVIDIA Maxwell (`gm20b`/`sm_53`): `GM20` header + 256B `NVB1C0` QMD + 32B SASS bundles
/// - NPUs (`amd-xdna2`, `apple-ane`, `qcom-hexagon-v79`): `XDNA`/`ANE5`/`MBN0` envelopes
pub fn emit_loom_isa_shader_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    emit_arch_matched_payload(target_isa, op_id, (64, 1, 1), 12).0
}

pub(super) fn pack_words_with_trailer(words: &[u32], target_isa: &str, op_id: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(words.len() * 4 + 28);
    for &w in words {
        payload.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}

pub(super) fn append_loom_trailer(payload: &mut Vec<u8>, target_isa: &str, op_id: u32) {
    payload.extend_from_slice(b"LOOMIR01");
    payload.extend_from_slice(&op_id.to_le_bytes());
    let mut isa_tag = [0u8; 16];
    let b = target_isa.as_bytes();
    isa_tag[..b.len().min(15)].copy_from_slice(&b[..b.len().min(15)]);
    payload.extend_from_slice(&isa_tag);
}
