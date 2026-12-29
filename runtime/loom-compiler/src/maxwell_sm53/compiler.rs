//! Loom -> Maxwell `sm_53` kernel compiler driver and core 1D compute emitters (`saxpy`, `vec_add`).

use super::asm::MaxwellAssembler;
use super::code_object::Gm20bCodeObject;
use super::kernels_gfx::{emit_compositor_fill, emit_generic_compute, emit_webrender_2d_sass};
use super::qmd::MaxwellQmd;
use super::sched::MaxwellSchedCtrl;
use super::types::{
    BoolOp, CacheOp, GM20_CODE_OFFSET, IcmpOp, MemWidth, PT, Pred, RZ, SpecialReg, XmadMode,
};
use crate::code_object::{
    LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND,
    LOOM_OP_WR_BRUSH_IMAGE, LOOM_OP_WR_BRUSH_MIX_BLEND, LOOM_OP_WR_BRUSH_OPACITY,
    LOOM_OP_WR_COMPOSITE, LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR,
    LOOM_OP_WR_CS_CLIP_BOX_SHADOW, LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE,
    LOOM_OP_WR_PS_QUAD, LOOM_OP_WR_PS_TEXT_RUN, crc32c_sw,
};
use crate::parser::kernel_op_and_layout;
use alloc::string::ToString;

/// Compiles a Loom compute kernel (`saxpy`, `vec_add`, `compositor_fill` / `compositor`,
/// or a generic compute kernel) into a complete, bit-accurate NVIDIA Maxwell `sm_53`
/// (`GM20B`) `Gm20bCodeObject` containing:
/// - 64-byte `GM20` header (100% compatible with `drivers/accel/tegra-gm20b`)
/// - 256-byte `NVB1C0` `MaxwellQmd` (`QMDV00_06`)
/// - 32-byte-aligned Maxwell `sm_53` SASS instruction stream with valid dependency barriers
pub fn compile_loom_kernel_to_gm20b(kernel_name: &str, source: &str) -> Gm20bCodeObject {
    let mut asm = MaxwellAssembler::new();
    let (op_id, workgroup, cbuf0_size) = match kernel_name {
        "saxpy" | "saxpy_f32" => {
            emit_saxpy_f32(&mut asm);
            (LOOM_OP_SAXPY_F32, (64, 1, 1), 0x160u32)
        }
        "vec_add" | "vec_add_u32" | "loom_vec_add_u32" => {
            emit_vec_add_u32(&mut asm);
            (LOOM_OP_VEC_ADD_U32, (64, 1, 1), 0x160u32)
        }
        "compositor" | "compositor_fill" | "fill_rgba" | "loom_fill_rgba" => {
            emit_compositor_fill(&mut asm);
            (LOOM_OP_FILL_RGBA, (8, 8, 1), 0x160u32)
        }
        name if name.starts_with("wr_") => {
            let (op_id, wg, _, _) = kernel_op_and_layout(name);
            let reads_src = matches!(
                op_id,
                LOOM_OP_WR_BRUSH_IMAGE
                    | LOOM_OP_WR_BRUSH_BLEND
                    | LOOM_OP_WR_BRUSH_MIX_BLEND
                    | LOOM_OP_WR_BRUSH_OPACITY
                    | LOOM_OP_WR_CS_BLUR
                    | LOOM_OP_WR_CS_CLIP_BOX_SHADOW
                    | LOOM_OP_WR_CS_SCALE
                    | LOOM_OP_WR_PS_TEXT_RUN
                    | LOOM_OP_WR_COMPOSITE
                    | LOOM_OP_WR_COMPOSITE_TILE
            );
            let blends_dst = matches!(
                op_id,
                LOOM_OP_WR_BRUSH_BLEND
                    | LOOM_OP_WR_BRUSH_MIX_BLEND
                    | LOOM_OP_WR_BRUSH_OPACITY
                    | LOOM_OP_WR_PS_TEXT_RUN
                    | LOOM_OP_WR_PS_QUAD
                    | LOOM_OP_WR_COMPOSITE
                    | LOOM_OP_WR_COMPOSITE_TILE
            );
            let multi_tap = matches!(op_id, LOOM_OP_WR_CS_BLUR | LOOM_OP_WR_CS_SCALE);
            let use_fp = source.contains("f32")
                || source.contains("float")
                || matches!(op_id, LOOM_OP_WR_CS_CLIP_RECTANGLE | LOOM_OP_WR_BRUSH_BLEND);
            emit_webrender_2d_sass(&mut asm, reads_src, blends_dst, multi_tap, use_fp);
            (op_id, wg, 0x180u32)
        }
        other => {
            let use_fp = source.contains("f32") || source.contains("float");
            let use_bar = source.contains("barrier") || source.contains("sync");
            emit_generic_compute(&mut asm, use_fp, use_bar);
            let op = 16 + (crc32c_sw(other.as_bytes()) & 0xFFFF);
            (op, (64, 1, 1), 0x160u32)
        }
    };

    let bundles = asm.finish();
    let reg_count = asm.register_count();

    let mut qmd = MaxwellQmd::new_v00_06();
    qmd.set_program_offset(GM20_CODE_OFFSET);
    qmd.set_cta_raster_dims(1, 1, 1);
    qmd.set_cta_thread_dims(workgroup.0, workgroup.1, workgroup.2);
    qmd.set_register_count(reg_count.min(255) as u8);
    qmd.set_shared_memory_size(0);
    qmd.set_barrier_count(asm.barrier_count());
    qmd.set_api_visible_call_limit(true);
    qmd.set_sm_global_caching_enable(true);
    // Constant buffer 0 holds kernel dimensions (`0x00..0x20`) + ABI parameters (`0x140+`)
    qmd.set_constant_buffer(0, 0x0000_0001_0000_0000, cbuf0_size, true);

    Gm20bCodeObject {
        kernel_name: kernel_name.to_string(),
        op_id,
        workgroup,
        reg_count,
        shared_mem_bytes: 0,
        qmd,
        bundles,
    }
}

/// Emits Maxwell `sm_53` SASS for `saxpy(n: u32, alpha: f32, x: *const f32, y: *mut f32)`.
fn emit_saxpy_f32(asm: &mut MaxwellAssembler) {
    // 1. Compute global thread ID via S2R + XMAD
    asm.s2r(Pred::PT, 0, SpecialReg::CtaIdX, MaxwellSchedCtrl::alu(1).with_wr_bar(0));
    asm.s2r(Pred::PT, 1, SpecialReg::TidX, MaxwellSchedCtrl::alu(1).with_wr_bar(1));
    asm.mov_cbuf(Pred::PT, 2, 0, 0x08, MaxwellSchedCtrl::alu(6));
    asm.xmad_reg(
        Pred::PT,
        0,
        0,
        2,
        1,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_0011),
    );

    // 2. Bounds check: if tid >= n { EXIT }
    asm.mov_cbuf(Pred::PT, 3, 0, 0x140, MaxwellSchedCtrl::alu(6));
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::And,
        0,
        PT,
        0,
        3,
        PT,
        MaxwellSchedCtrl::alu(13).with_yield(true),
    );
    asm.exit(Pred::pos(0), MaxwellSchedCtrl::alu(5));

    // 3. 64-bit global pointers: &x[tid] in R7:R6, &y[tid] in R9:R8
    asm.shl_imm(Pred::PT, 4, 0, 2, MaxwellSchedCtrl::alu(6));
    asm.mov_cbuf(Pred::PT, 6, 0, 0x148, MaxwellSchedCtrl::alu(1));
    asm.mov_cbuf(Pred::PT, 7, 0, 0x14C, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 6, 6, 4, true, false, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 7, 7, RZ, false, true, MaxwellSchedCtrl::alu(1));

    asm.mov_cbuf(Pred::PT, 8, 0, 0x150, MaxwellSchedCtrl::alu(1));
    asm.mov_cbuf(Pred::PT, 9, 0, 0x154, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 8, 8, 4, true, false, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 9, 9, RZ, false, true, MaxwellSchedCtrl::alu(6));

    // 4. Async global loads with write/read scoreboards
    asm.ldg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        10,
        6,
        0,
        MaxwellSchedCtrl::alu(1).with_wr_bar(0).with_rd_bar(1),
    );
    asm.ldg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        11,
        8,
        0,
        MaxwellSchedCtrl::alu(1).with_wr_bar(1).with_rd_bar(2),
    );
    asm.mov_cbuf(Pred::PT, 12, 0, 0x144, MaxwellSchedCtrl::alu(6));

    // 5. Wait on both loads (barriers 0 & 1), compute FFMA, store back, and EXIT
    asm.ffma_reg(
        Pred::PT,
        11,
        12,
        10,
        11,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_0011).with_yield(true),
    );
    asm.stg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        8,
        0,
        11,
        MaxwellSchedCtrl::alu(5).with_rd_bar(0),
    );
    asm.exit(Pred::PT, MaxwellSchedCtrl::alu(15).with_wait(0b00_0001));
}

/// Emits Maxwell `sm_53` SASS for `vec_add(a: *const u32, b: *const u32, out: *mut u32, len: u32)`.
fn emit_vec_add_u32(asm: &mut MaxwellAssembler) {
    // 1. Global tid = ctaid.x * blockDim.x + tid.x
    asm.s2r(Pred::PT, 0, SpecialReg::CtaIdX, MaxwellSchedCtrl::alu(1).with_wr_bar(0));
    asm.s2r(Pred::PT, 1, SpecialReg::TidX, MaxwellSchedCtrl::alu(1).with_wr_bar(1));
    asm.mov_cbuf(Pred::PT, 2, 0, 0x08, MaxwellSchedCtrl::alu(6));
    asm.xmad_reg(
        Pred::PT,
        0,
        0,
        2,
        1,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_0011),
    );

    // 2. Bounds check: if tid >= len { EXIT }
    asm.mov_cbuf(Pred::PT, 3, 0, 0x158, MaxwellSchedCtrl::alu(6));
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::And,
        0,
        PT,
        0,
        3,
        PT,
        MaxwellSchedCtrl::alu(13).with_yield(true),
    );
    asm.exit(Pred::pos(0), MaxwellSchedCtrl::alu(5));

    // 3. Pointer arithmetic using ISCADD (base + (tid << 2))
    asm.mov_cbuf(Pred::PT, 4, 0, 0x140, MaxwellSchedCtrl::alu(1)); // a_lo
    asm.mov_cbuf(Pred::PT, 5, 0, 0x144, MaxwellSchedCtrl::alu(6)); // a_hi
    asm.iscadd_reg(Pred::PT, 4, 0, 4, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 5, 5, RZ, false, true, MaxwellSchedCtrl::alu(1));

    asm.mov_cbuf(Pred::PT, 6, 0, 0x148, MaxwellSchedCtrl::alu(1)); // b_lo
    asm.mov_cbuf(Pred::PT, 7, 0, 0x14C, MaxwellSchedCtrl::alu(6)); // b_hi
    asm.iscadd_reg(Pred::PT, 6, 0, 6, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 7, 7, RZ, false, true, MaxwellSchedCtrl::alu(1));

    asm.mov_cbuf(Pred::PT, 8, 0, 0x150, MaxwellSchedCtrl::alu(1)); // out_lo
    asm.mov_cbuf(Pred::PT, 9, 0, 0x154, MaxwellSchedCtrl::alu(6)); // out_hi
    asm.iscadd_reg(Pred::PT, 8, 0, 8, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 9, 9, RZ, false, true, MaxwellSchedCtrl::alu(6));

    // 4. Load a[tid] and b[tid], wait, add, store out[tid], EXIT
    asm.ldg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        10,
        4,
        0,
        MaxwellSchedCtrl::alu(1).with_wr_bar(0),
    );
    asm.ldg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        11,
        6,
        0,
        MaxwellSchedCtrl::alu(1).with_wr_bar(1),
    );
    asm.iadd_reg(
        Pred::PT,
        10,
        10,
        11,
        false,
        false,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_0011).with_yield(true),
    );
    asm.stg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        8,
        0,
        10,
        MaxwellSchedCtrl::alu(5).with_rd_bar(0),
    );
    asm.exit(Pred::PT, MaxwellSchedCtrl::alu(15).with_wait(0b00_0001));
}
