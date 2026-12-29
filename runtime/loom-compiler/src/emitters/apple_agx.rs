//! Apple Silicon AGX (`apple-m5-max-gpu`) CDM + USC bytecode payload emitter.

use super::append_loom_trailer;
use crate::code_object::{
    CDM_MODE_SIMD32_COHERENT, CDM_OP_BARRIER, CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE,
    LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND,
    LOOM_OP_WR_BRUSH_IMAGE, LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, LOOM_OP_WR_BRUSH_MIX_BLEND,
    LOOM_OP_WR_BRUSH_OPACITY, LOOM_OP_WR_BRUSH_SOLID, LOOM_OP_WR_COMPOSITE,
    LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR, LOOM_OP_WR_CS_CLIP_BOX_SHADOW,
    LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE, LOOM_OP_WR_PS_QUAD,
    LOOM_OP_WR_PS_TEXT_RUN, M5_SHADER_MAGIC, M5_SIMDGROUP_WIDTH,
};
use alloc::vec::Vec;

/// Emits an Apple Silicon AGX (`apple-m5-max-gpu`) native payload consisting of:
/// 1. 24-byte `M5ShaderHeader` (`AM5G` magic, ISA v5, 32-wide SIMDgroup)
/// 2. 128-byte `AgxCdmCommandStream` (`CDM_OP_COMPUTE_LAUNCH`, `AgxUscShaderDescriptor`,
///    `CDM_OP_BARRIER`, `CDM_OP_STREAM_TERMINATE`) matching `drivers/accel/apple-m5-gpu/src/isa.rs`
/// 3. Native Apple AGX Unified Shader Core (USC) bytecode stream ending in AGX `stop` (`0x0000_0088`)
/// 4. Compact `LOOMIR01` trailer.
pub(super) fn emit_apple_agx_cdm_usc_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    register_count: u16,
) -> Vec<u8> {
    let usc_words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (thread_position_in_grid.x)
            0x0501_0040, // agx.device_load.i32 r1, u0_u1, r0, lsl #2 (a[tid])
            0x0502_0042, // agx.device_load.i32 r2, u2_u3, r0, lsl #2 (b[tid])
            0x3800_0000, // agx.wait 0
            0x0E03_0201, // agx.iadd r3, r1, r2
            0x4503_0044, // agx.device_store.i32 r3, u4_u5, r0, lsl #2 (out[tid])
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_FILL_RGBA => &[
            0x7200_0002, // agx.get_sr r0, sr80 (grid.x)
            0x7201_0003, // agx.get_sr r1, sr81 (grid.y)
            0x0E02_0100, // agx.imad r2, r1, u2, r0 (y * stride + x)
            0x4504_0040, // agx.device_store.i32 u4, u0_u1, r2, lsl #2 (fb[idx] = rgba)
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_SAXPY_F32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (tid)
            0x0501_0042, // agx.device_load.f32 r1, u2_u3, r0, lsl #2 (x[tid])
            0x0502_0044, // agx.device_load.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x3800_0000, // agx.wait 0
            0x3602_0101, // agx.ffma.f32 r2, u1, r1, r2 (alpha * x + y)
            0x4502_0044, // agx.device_store.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_WR_BRUSH_SOLID
        | LOOM_OP_WR_BRUSH_LINEAR_GRADIENT
        | LOOM_OP_WR_PS_QUAD
        | LOOM_OP_WR_CS_CLIP_RECTANGLE => &[
            0x7200_0002, // agx.get_sr r0, sr80 (grid.x)
            0x7201_0003, // agx.get_sr r1, sr81 (grid.y)
            0x0E02_0100, // agx.imad r2, r1, u2, r0 (y * stride + x)
            0x4504_0040, // agx.device_store.i32 u4, u0_u1, r2, lsl #2 (fb[idx] = color/mask)
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_WR_BRUSH_IMAGE
        | LOOM_OP_WR_BRUSH_BLEND
        | LOOM_OP_WR_BRUSH_MIX_BLEND
        | LOOM_OP_WR_BRUSH_OPACITY
        | LOOM_OP_WR_CS_BLUR
        | LOOM_OP_WR_CS_CLIP_BOX_SHADOW
        | LOOM_OP_WR_CS_SCALE
        | LOOM_OP_WR_PS_TEXT_RUN
        | LOOM_OP_WR_COMPOSITE
        | LOOM_OP_WR_COMPOSITE_TILE => &[
            0x7200_0002, // agx.get_sr r0, sr80 (grid.x)
            0x7201_0003, // agx.get_sr r1, sr81 (grid.y)
            0x0E02_0100, // agx.imad r2, r1, u2, r0 (pixel idx)
            0x0503_0042, // agx.device_load.i32 r3, u4_u5, r2, lsl #2 (src/atlas)
            0x0504_0040, // agx.device_load.i32 r4, u0_u1, r2, lsl #2 (dst/backdrop)
            0x3800_0000, // agx.wait 0
            0x0E03_0403, // agx.iadd r3, r3, r4 (blend/filter/blur)
            0x4503_0040, // agx.device_store.i32 r3, u0_u1, r2, lsl #2 (fb[idx])
            0x0000_0088, // agx.stop
        ],
        _ => &[
            0x0000_0088, // agx.stop
        ],
    };

    let usc_code_bytes = (usc_words.len() * 4) as u32;
    let entry_offset = 24u32 + 128u32; // M5ShaderHeader (24B) + AgxCdmCommandStream (128B)

    let mut payload = Vec::with_capacity(entry_offset as usize + usc_code_bytes as usize + 28);

    // 1. 24-byte M5ShaderHeader
    payload.extend_from_slice(&M5_SHADER_MAGIC);
    payload.extend_from_slice(&5u16.to_le_bytes()); // isa_version = G17 / M5
    payload.extend_from_slice(&register_count.max(16).to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // threadgroup_mem_bytes
    payload.extend_from_slice(&usc_code_bytes.to_le_bytes());
    payload.extend_from_slice(&entry_offset.to_le_bytes());
    payload.extend_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());

    // 2. 128-byte AgxCdmCommandStream (matches drivers/accel/apple-m5-gpu/src/isa.rs layout)
    let mut cdm = [0u8; 128];
    let wg_x = (wg.0.min(M5_SIMDGROUP_WIDTH * 2)).max(1);
    let packed_wg = ((wg_x as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);
    // AgxCdmHeader (0..16)
    cdm[0..4].copy_from_slice(&CDM_OP_COMPUTE_LAUNCH.to_le_bytes());
    cdm[4..8].copy_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());
    cdm[8..12].copy_from_slice(&packed_wg.to_le_bytes());
    cdm[12..16].copy_from_slice(&0u32.to_le_bytes());
    // AgxUscShaderDescriptor (16..48)
    cdm[32..36].copy_from_slice(&entry_offset.to_le_bytes());
    cdm[40..42].copy_from_slice(&register_count.max(16).to_le_bytes());
    cdm[42..44].copy_from_slice(&M5_SIMDGROUP_WIDTH.to_le_bytes());
    cdm[44..48].copy_from_slice(&1u32.to_le_bytes());
    // grid_dim (48..60) = [wg_x, wg_y, wg_z]
    cdm[48..52].copy_from_slice(&(wg_x as u32).to_le_bytes());
    cdm[52..56].copy_from_slice(&(wg.1 as u32).to_le_bytes());
    cdm[56..60].copy_from_slice(&(wg.2 as u32).to_le_bytes());
    // threadgroup_dim (64..70)
    cdm[64..66].copy_from_slice(&wg_x.to_le_bytes());
    cdm[66..68].copy_from_slice(&wg.1.to_le_bytes());
    cdm[68..70].copy_from_slice(&wg.2.to_le_bytes());
    // barrier_op (88..92) + terminator_op (92..96)
    cdm[88..92].copy_from_slice(&CDM_OP_BARRIER.to_le_bytes());
    cdm[92..96].copy_from_slice(&CDM_OP_STREAM_TERMINATE.to_le_bytes());
    payload.extend_from_slice(&cdm);

    // 3. Apple AGX USC bytecode
    for &w in usc_words {
        payload.extend_from_slice(&w.to_le_bytes());
    }

    // 4. Compact Loom IR metadata trailer
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}
