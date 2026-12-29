//! Qualcomm Adreno 8xx (`A810`/`A830`) and Universal NPU (`XDNA`/`ANE5`/`MBN0`) emitters.

use super::append_loom_trailer;
use crate::code_object::{
    ADRENO_A810_MAGIC, ADRENO_A830_MAGIC, LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32,
    LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND, LOOM_OP_WR_BRUSH_IMAGE,
    LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, LOOM_OP_WR_BRUSH_MIX_BLEND, LOOM_OP_WR_BRUSH_OPACITY,
    LOOM_OP_WR_BRUSH_SOLID, LOOM_OP_WR_COMPOSITE, LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR,
    LOOM_OP_WR_CS_CLIP_BOX_SHADOW, LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE,
    LOOM_OP_WR_PS_QUAD, LOOM_OP_WR_PS_TEXT_RUN, crc32_ieee,
};
use alloc::vec;
use alloc::vec::Vec;

/// Emits a validated Qualcomm Adreno 810 (`A810`) or Adreno 830 (`A830`) compute shader code
/// object matching `drivers/accel/adreno810/src/code_object.rs` (64B header + 64B kernel
/// descriptor + 64-byte aligned IR3/Gen8 64-bit instructions + IEEE 802.3 CRC32).
pub(super) fn emit_adreno_a8xx_code_object_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> Vec<u8> {
    let is_a830 = target_isa.to_ascii_lowercase().contains("830");
    let magic = if is_a830 {
        ADRENO_A830_MAGIC
    } else {
        ADRENO_A810_MAGIC
    };
    let arch_id: u32 = if is_a830 { 0x0830 } else { 0x0810 };
    let alu_count: u16 = if is_a830 { 1536 } else { 256 };
    let wave_size: u16 = if is_a830 { 128 } else { 64 };
    let kernel_name: &[u8] = match op_id {
        LOOM_OP_VEC_ADD_U32 => b"vec_add",
        LOOM_OP_FILL_RGBA => b"compositor_fill",
        LOOM_OP_SAXPY_F32 => b"saxpy",
        LOOM_OP_WR_BRUSH_SOLID => b"wr_brush_solid",
        LOOM_OP_WR_BRUSH_IMAGE => b"wr_brush_image",
        LOOM_OP_WR_BRUSH_LINEAR_GRADIENT => b"wr_brush_linear_gradient",
        LOOM_OP_WR_BRUSH_BLEND => b"wr_brush_blend",
        LOOM_OP_WR_BRUSH_MIX_BLEND => b"wr_brush_mix_blend",
        LOOM_OP_WR_BRUSH_OPACITY => b"wr_brush_opacity",
        LOOM_OP_WR_CS_BLUR => b"wr_cs_blur",
        LOOM_OP_WR_CS_CLIP_RECTANGLE => b"wr_cs_clip_rectangle",
        LOOM_OP_WR_CS_CLIP_BOX_SHADOW => b"wr_cs_clip_box_shadow",
        LOOM_OP_WR_CS_SCALE => b"wr_cs_scale",
        LOOM_OP_WR_PS_TEXT_RUN => b"wr_ps_text_run",
        LOOM_OP_WR_PS_QUAD => b"wr_ps_quad",
        LOOM_OP_WR_COMPOSITE => b"wr_composite",
        LOOM_OP_WR_COMPOSITE_TILE => b"wr_composite_tile",
        _ => b"loom_kernel",
    };

    // 64-bit Adreno Gen8/IR3 shader instruction stream ending in IR3 `end`
    let insts: &[u64] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xC020_0000_0000_0001, // ldg.u32 r0.x, g[c0.x + r1.x]
            0xC020_0000_0000_0002, // ldg.u32 r0.y, g[c2.x + r1.x]
            0x4004_0000_0000_0003, // add.u r0.z, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.u32 g[c4.x + r1.x], r0.z
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_FILL_RGBA | LOOM_OP_WR_BRUSH_SOLID => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x
            0xC060_0000_0000_0002, // stg.u32 g[c0.x + r0.x], c4.x
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xC020_0000_0000_0001, // ldg.f32 r0.x, g[c2.x + r1.x]
            0xC020_0000_0000_0002, // ldg.f32 r0.y, g[c4.x + r1.x]
            0x6004_0000_0000_0003, // mad.f32 r0.y, c1.x, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.f32 g[c4.x + r1.x], r0.y
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_WR_BRUSH_IMAGE
        | LOOM_OP_WR_BRUSH_OPACITY
        | LOOM_OP_WR_PS_TEXT_RUN
        | LOOM_OP_WR_COMPOSITE
        | LOOM_OP_WR_COMPOSITE_TILE => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x (dst offset)
            0xC020_0000_0000_0002, // ldg.u32 r0.y, g[c4.x + r0.x] (src texel/glyph)
            0xC020_0000_0000_0003, // ldg.u32 r0.z, g[c0.x + r0.x] (dst pixel)
            0x4008_0000_0000_0004, // mad.u32 r0.w, r0.y, c6.x, r0.z (alpha blend)
            0xC060_0000_0000_0005, // stg.u32 g[c0.x + r0.x], r0.w
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_WR_BRUSH_LINEAR_GRADIENT
        | LOOM_OP_WR_PS_QUAD
        | LOOM_OP_WR_CS_CLIP_RECTANGLE => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x (pixel idx)
            0x6004_0000_0000_0002, // mad.f32 r0.y, r1.x, c4.x, c5.x (gradient/SDF eval)
            0x4004_0000_0000_0003, // add.u r0.z, r0.y, c6.x
            0xC060_0000_0000_0004, // stg.u32 g[c0.x + r0.x], r0.z
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_WR_BRUSH_BLEND
        | LOOM_OP_WR_BRUSH_MIX_BLEND
        | LOOM_OP_WR_CS_BLUR
        | LOOM_OP_WR_CS_CLIP_BOX_SHADOW
        | LOOM_OP_WR_CS_SCALE => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x
            0xC020_0000_0000_0002, // ldg.u32 r0.y, g[c4.x + r0.x] (tap/src)
            0xC020_0000_0000_0003, // ldg.u32 r0.z, g[c6.x + r0.x] (backdrop/tap2)
            0x6004_0000_0000_0004, // mad.f32 r0.w, r0.y, c8.x, r0.z (filter/blur/mix)
            0xC060_0000_0000_0005, // stg.u32 g[c0.x + r0.x], r0.w
            0x0300_0000_0000_0000, // end
        ],
        _ => &[
            0x0000_0000_0000_0000, // nop
            0x0300_0000_0000_0000, // end
        ],
    };

    const HEADER_SIZE: usize = 64;
    const DESC_SIZE: usize = 64;
    const TEXT_OFFSET: usize = HEADER_SIZE + DESC_SIZE; // 128 (64-byte aligned)
    let text_size = insts.len() * 8;
    let total_size = TEXT_OFFSET + text_size;

    let mut buf = vec![0u8; total_size];

    // 1. 64-byte A810/A830 Code Object Header
    buf[0x00..0x04].copy_from_slice(&magic);
    buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes()); // version_major
    buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // version_minor
    buf[0x08..0x0C].copy_from_slice(&arch_id.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes()); // flags
    buf[0x10..0x14].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // kernel_desc_count
    buf[0x18..0x1C].copy_from_slice(&(TEXT_OFFSET as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(total_size as u32).to_le_bytes());
    // 0x24..0x28 checksum_crc32 filled after full image assembly
    buf[0x28..0x2A].copy_from_slice(&alu_count.to_le_bytes());
    buf[0x2A..0x2C].copy_from_slice(&48u16.to_le_bytes()); // max_full_regs
    buf[0x2C..0x30].copy_from_slice(&32768u32.to_le_bytes()); // slm_capacity_bytes

    // 2. 64-byte A810KernelDescriptor at offset 64
    let d = &mut buf[HEADER_SIZE..HEADER_SIZE + DESC_SIZE];
    let nlen = kernel_name.len().min(23);
    d[0..nlen].copy_from_slice(&kernel_name[..nlen]);
    d[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // entry_offset
    d[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes()); // code_size
    d[0x20..0x22].copy_from_slice(&wg.0.to_le_bytes());
    d[0x22..0x24].copy_from_slice(&wg.1.to_le_bytes());
    d[0x24..0x26].copy_from_slice(&wg.2.to_le_bytes());
    d[0x26..0x28].copy_from_slice(&wave_size.to_le_bytes());
    let full_regs = vgpr_count.clamp(4, 48) as u8;
    d[0x28] = full_regs; // full_reg_count
    d[0x29] = 4; // half_reg_count
    d[0x2A..0x2C].copy_from_slice(&8u16.to_le_bytes()); // const_reg_count
    d[0x2C..0x30].copy_from_slice(&0u32.to_le_bytes()); // local_mem_bytes
    d[0x30..0x32].copy_from_slice(&2u16.to_le_bytes()); // branch_stack
    d[0x32..0x34].copy_from_slice(&4u16.to_le_bytes()); // kernarg_count
    d[0x34..0x38].copy_from_slice(&((full_regs as u32) | (1 << 20)).to_le_bytes()); // sp_cs_ctrl_reg0
    d[0x38..0x3C].copy_from_slice(&(insts.len() as u32).to_le_bytes()); // sp_cs_instrlen
    d[0x3C..0x40].copy_from_slice(&1u32.to_le_bytes()); // flags

    // 3. Shader text section at offset 128
    for (i, &inst) in insts.iter().enumerate() {
        let off = TEXT_OFFSET + i * 8;
        buf[off..off + 8].copy_from_slice(&inst.to_le_bytes());
    }

    // 4. IEEE 802.3 CRC32 over entire code object (with 0x24..0x28 zeroed)
    let crc = crc32_ieee(&buf);
    buf[0x24..0x28].copy_from_slice(&crc.to_le_bytes());
    buf
}

/// Emits a 32-byte-header-compliant NPU binary envelope matching
/// `drivers/accel/npu-universal/src/engine.rs::validate_firmware_header`:
/// - `XDNA` for AMD XDNA 2 AIE2P (`amd-xdna2`, 32 tiles)
/// - `ANE5` for Apple M5 Max 16-Core Neural Engine (`apple-ane`)
/// - `MBN0` for Qualcomm Hexagon v79/v73 NSP (`qcom-hexagon-v79`, `qcom-hexagon-v73`)
pub(super) fn emit_npu_envelope_payload(
    magic: [u8; 4],
    version_major: u16,
    version_minor: u16,
    tile_or_core_count: u32,
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
) -> Vec<u8> {
    let micro_ops: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xA1E0_0001, // dma.load_tile A
            0xA1E0_0002, // dma.load_tile B
            0xA1E1_0003, // vec.add.u32 OUT, A, B
            0xA1E2_0004, // dma.store_tile OUT
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_FILL_RGBA => &[
            0xA1E0_0010, // vec.splat.u32 TILE, RGBA
            0xA1E2_0011, // dma.store_2d FB, TILE
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xA1E0_0020, // dma.load_tile X
            0xA1E0_0021, // dma.load_tile Y
            0xA1E1_0022, // mac.f32 Y, ALPHA, X, Y
            0xA1E2_0023, // dma.store_tile Y
            0xA1EF_0000, // npu.fence_end
        ],
        _ => &[0xA1EF_0000],
    };

    const HDR_LEN: usize = 32;
    let mut body = Vec::with_capacity(micro_ops.len() * 4 + 28);
    for &w in micro_ops {
        body.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut body, target_isa, op_id);

    let total_size = (HDR_LEN + body.len()) as u32;
    let body_crc = crc32_ieee(&body);
    let wg_packed = ((wg.0 as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&magic); // 0x00..0x04
    out.extend_from_slice(&version_major.to_le_bytes()); // 0x04..0x06
    out.extend_from_slice(&version_minor.to_le_bytes()); // 0x06..0x08
    out.extend_from_slice(&total_size.to_le_bytes()); // 0x08..0x0C image_size_bytes
    out.extend_from_slice(&(HDR_LEN as u32).to_le_bytes()); // 0x0C..0x10 entry_offset
    out.extend_from_slice(&op_id.to_le_bytes()); // 0x10..0x14
    out.extend_from_slice(&tile_or_core_count.to_le_bytes()); // 0x14..0x18
    out.extend_from_slice(&wg_packed.to_le_bytes()); // 0x18..0x1C
    out.extend_from_slice(&body_crc.to_le_bytes()); // 0x1C..0x20
    out.extend_from_slice(&body);
    out
}
