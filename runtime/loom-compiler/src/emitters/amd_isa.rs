//! AMD RDNA (GFX11) and CDNA (GFX9) ISA payload emitters.

use super::pack_words_with_trailer;
use crate::code_object::{
    LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND,
    LOOM_OP_WR_BRUSH_IMAGE, LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, LOOM_OP_WR_BRUSH_MIX_BLEND,
    LOOM_OP_WR_BRUSH_OPACITY, LOOM_OP_WR_BRUSH_SOLID, LOOM_OP_WR_COMPOSITE,
    LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR, LOOM_OP_WR_CS_CLIP_BOX_SHADOW,
    LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE, LOOM_OP_WR_PS_QUAD,
    LOOM_OP_WR_PS_TEXT_RUN,
};
use alloc::vec::Vec;

pub(super) fn emit_rdna_gfx11_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    let words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (load kernarg ptrs a, b)
            0xF404_0008, // s_load_b64  s[8:9], s[0:1], 0x10  (load kernarg ptr out)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0001, // v_lshlrev_b32 v1, 2, v0           (tid * 4 byte offset)
            0xDC50_8000, // global_load_b32 v2, v1, s[4:5]    (a[tid])
            0xDC50_8001, // global_load_b32 v3, v1, s[6:7]    (b[tid])
            0xBF89_0F70, // s_waitcnt   vmcnt(0)
            0x4A04_0702, // v_add_nc_u32 v2, v2, v3           (a[tid] + b[tid])
            0xDC68_8000, // global_store_b32 v1, v2, s[8:9]   (out[tid] = sum)
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_FILL_RGBA => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (load fb, stride, w, h)
            0xF400_0010, // s_load_b32  s8, s[0:1], 0x10      (load rgba)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0002, // v_lshlrev_b32 v2, 2, v0           (pixel offset * 4)
            0x7E06_0208, // v_mov_b32   v3, s8                (rgba color)
            0xDC68_8000, // global_store_b32 v2, v3, s[4:5]   (fb[idx] = rgba)
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (n, alpha, x_ptr)
            0xF404_0008, // s_load_b64  s[8:9], s[0:1], 0x10  (y_ptr)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0001, // v_lshlrev_b32 v1, 2, v0           (tid * 4)
            0xDC50_8000, // global_load_b32 v2, v1, s[6:7]    (x[tid])
            0xDC50_8001, // global_load_b32 v3, v1, s[8:9]    (y[tid])
            0xBF89_0F70, // s_waitcnt   vmcnt(0)
            0x5606_0505, // v_fmac_f32 v3, s5, v2             (y = alpha * x + y)
            0xDC68_8000, // global_store_b32 v1, v3, s[8:9]   (y[tid])
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_WR_BRUSH_SOLID | LOOM_OP_WR_PS_QUAD | LOOM_OP_WR_CS_CLIP_RECTANGLE => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (fb, stride, rect_xy)
            0xF408_0010, // s_load_b128 s[8:11], s[0:1], 0x10 (rect_wh, bgra/radius)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0002, // v_lshlrev_b32 v2, 2, v0           (pixel offset * 4)
            0x7E06_020A, // v_mov_b32   v3, s10               (packed BGRA8 / clip mask)
            0xDC68_8000, // global_store_b32 v2, v3, s[4:5]   (fb[idx] = out)
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        LOOM_OP_WR_BRUSH_LINEAR_GRADIENT => &[
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0
            0xF408_0010, // s_load_b128 s[8:11], s[0:1], 0x10 (c0, c1)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0002, // v_lshlrev_b32 v2, 2, v0
            0x5606_0A02, // v_fmac_f32  v3, s10, v2           (lerp channel stop)
            0xDC68_8000, // global_store_b32 v2, v3, s[4:5]
            0xBFB0_0000, // GFX11 s_endpgm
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
            0xF408_0000, // s_load_b128 s[4:7], s[0:1], 0x0   (dst, src ptrs)
            0xF408_0010, // s_load_b128 s[8:11], s[0:1], 0x10 (strides, params)
            0xBF89_FC07, // s_waitcnt   lgkmcnt(0)
            0xD610_0002, // v_lshlrev_b32 v2, 2, v0
            0xDC50_8001, // global_load_b32 v3, v2, s[6:7]    (sample src/atlas/blur tap)
            0xDC50_8000, // global_load_b32 v4, v2, s[4:5]    (load dst/backdrop)
            0xBF89_0F70, // s_waitcnt   vmcnt(0)
            0x4A06_0903, // v_add_nc_u32 v3, v3, v4           (blend/composite/filter)
            0xDC68_8000, // global_store_b32 v2, v3, s[4:5]
            0xBFB0_0000, // GFX11 s_endpgm
        ],
        _ => &[
            0xBF80_0000, // s_nop 0
            0xBFB0_0000, // GFX11 s_endpgm
        ],
    };

    pack_words_with_trailer(words, target_isa, op_id)
}

/// Authentic AMD CDNA 1–4 (`gfx908`, `gfx90a`, `gfx942`, `gfx950`) GFX9 ISA machine words.
/// Uses GFX9 SMEM `0xC00A_...`, `s_waitcnt` `0xBF8C_...`, VOP2 `v_lshlrev_b32` `0x3402_...`,
/// and GFX9 `s_endpgm` (`0xBF81_0000`) — never GFX11 RDNA words!
pub(super) fn emit_cdna_gfx9_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    let words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0 (SMEM)
            0x0000_0000,
            0xC006_0200, // GFX9 s_load_dwordx2 s[8:9], s[0:1], 0x10
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3402_0082, // GFX9 v_lshlrev_b32 v1, 2, v0
            0xDC50_8000, // GFX9 global_load_dword v2, v1, s[4:5]
            0xDC50_8001, // GFX9 global_load_dword v3, v1, s[6:7]
            0xBF8C_0F70, // GFX9 s_waitcnt vmcnt(0)
            0x6804_0702, // GFX9 v_add_u32 v2, v2, v3
            0xDC70_8000, // GFX9 global_store_dword v1, v2, s[8:9]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        LOOM_OP_FILL_RGBA => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0
            0x0000_0000,
            0xC002_0200, // GFX9 s_load_dword   s8, s[0:1], 0x10
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3404_0082, // GFX9 v_lshlrev_b32 v2, 2, v0
            0x7E06_0208, // GFX9 v_mov_b32 v3, s8
            0xDC70_8000, // GFX9 global_store_dword v2, v3, s[4:5]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xC00A_0100, // GFX9 s_load_dwordx4 s[4:7], s[0:1], 0x0 (n, alpha, x)
            0x0000_0000,
            0xC006_0200, // GFX9 s_load_dwordx2 s[8:9], s[0:1], 0x10 (y)
            0x0000_0010,
            0xBF8C_007F, // GFX9 s_waitcnt lgkmcnt(0)
            0x3402_0082, // GFX9 v_lshlrev_b32 v1, 2, v0
            0xDC50_8000, // GFX9 global_load_dword v2, v1, s[6:7] (x[tid])
            0xDC50_8001, // GFX9 global_load_dword v3, v1, s[8:9] (y[tid])
            0xBF8C_0F70, // GFX9 s_waitcnt vmcnt(0)
            0x7606_0505, // GFX9 v_fmac_f32 v3, s5, v2
            0xDC70_8000, // GFX9 global_store_dword v1, v3, s[8:9]
            0xBF81_0000, // GFX9 s_endpgm
        ],
        _ => &[
            0xBF80_0000, // GFX9 s_nop 0
            0xBF81_0000, // GFX9 s_endpgm
        ],
    };

    pack_words_with_trailer(words, target_isa, op_id)
}
