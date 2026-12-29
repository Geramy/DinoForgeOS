//! Maxwell `sm_53` SASS emitters for 2D compositor, WebRender, and generic compute kernels.

use super::asm::MaxwellAssembler;
use super::sched::MaxwellSchedCtrl;
use super::types::{BoolOp, CacheOp, IcmpOp, MemWidth, PT, Pred, RZ, SpecialReg, XmadMode};

/// Emits Maxwell `sm_53` SASS for `compositor_fill(fb: *mut u32, stride_px: u32, width: u32, height: u32, rgba: u32)`.
pub(super) fn emit_compositor_fill(asm: &mut MaxwellAssembler) {
    // 1. 2D global coordinates (x, y) via S2R + XMAD
    asm.s2r(Pred::PT, 0, SpecialReg::CtaIdX, MaxwellSchedCtrl::alu(1).with_wr_bar(0));
    asm.s2r(Pred::PT, 1, SpecialReg::TidX, MaxwellSchedCtrl::alu(1).with_wr_bar(1));
    asm.s2r(Pred::PT, 2, SpecialReg::CtaIdY, MaxwellSchedCtrl::alu(1).with_wr_bar(2));
    asm.s2r(Pred::PT, 3, SpecialReg::TidY, MaxwellSchedCtrl::alu(1).with_wr_bar(3));
    asm.mov_cbuf(Pred::PT, 4, 0, 0x08, MaxwellSchedCtrl::alu(1)); // blockDim.x
    asm.mov_cbuf(Pred::PT, 5, 0, 0x0C, MaxwellSchedCtrl::alu(6)); // blockDim.y
    asm.xmad_reg(
        Pred::PT,
        0,
        0,
        4,
        1,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(1).with_wait(0b00_0011),
    ); // R0 = x
    asm.xmad_reg(
        Pred::PT,
        2,
        2,
        5,
        3,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_1100),
    ); // R2 = y

    // 2. 2D bounds check: if x >= width || y >= height { EXIT }
    asm.mov_cbuf(Pred::PT, 6, 0, 0x14C, MaxwellSchedCtrl::alu(1)); // width
    asm.mov_cbuf(Pred::PT, 7, 0, 0x150, MaxwellSchedCtrl::alu(6)); // height
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::And,
        0,
        PT,
        0,
        6,
        PT,
        MaxwellSchedCtrl::alu(6),
    );
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::Or,
        0,
        PT,
        2,
        7,
        0,
        MaxwellSchedCtrl::alu(13).with_yield(true),
    );
    asm.exit(Pred::pos(0), MaxwellSchedCtrl::alu(5));

    // 3. Linear pixel offset: idx = y * stride_px + x; fb_ptr = fb + (idx << 2)
    asm.mov_cbuf(Pred::PT, 8, 0, 0x148, MaxwellSchedCtrl::alu(6)); // stride_px
    asm.xmad_reg(
        Pred::PT,
        9,
        2,
        8,
        0,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6),
    );
    asm.mov_cbuf(Pred::PT, 10, 0, 0x140, MaxwellSchedCtrl::alu(1)); // fb_lo
    asm.mov_cbuf(Pred::PT, 11, 0, 0x144, MaxwellSchedCtrl::alu(6)); // fb_hi
    asm.iscadd_reg(Pred::PT, 10, 9, 10, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 11, 11, RZ, false, true, MaxwellSchedCtrl::alu(6));

    // 4. Store RGBA color and EXIT
    asm.mov_cbuf(Pred::PT, 12, 0, 0x154, MaxwellSchedCtrl::alu(6)); // rgba
    asm.stg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Cg,
        10,
        0,
        12,
        MaxwellSchedCtrl::alu(5).with_rd_bar(0),
    );
    asm.exit(Pred::PT, MaxwellSchedCtrl::alu(15).with_wait(0b00_0001));
}

/// Emits 2D Maxwell `sm_53` SASS for WebRender shader pipelines (`wr_*`):
/// 2D `(lx, ly)` dispatch, bounds guard, optional source/backdrop `LDG.E.32` loads,
/// blending/filter ALU ops, and `STG.E.32` into the target surface or clip mask.
pub(super) fn emit_webrender_2d_sass(
    asm: &mut MaxwellAssembler,
    reads_src: bool,
    blends_dst: bool,
    multi_tap: bool,
    use_fp: bool,
) {
    // 1. 2D coordinates: R0 = global_id_x, R2 = global_id_y
    asm.s2r(Pred::PT, 0, SpecialReg::CtaIdX, MaxwellSchedCtrl::alu(1).with_wr_bar(0));
    asm.s2r(Pred::PT, 1, SpecialReg::TidX, MaxwellSchedCtrl::alu(1).with_wr_bar(1));
    asm.s2r(Pred::PT, 2, SpecialReg::CtaIdY, MaxwellSchedCtrl::alu(1).with_wr_bar(2));
    asm.s2r(Pred::PT, 3, SpecialReg::TidY, MaxwellSchedCtrl::alu(1).with_wr_bar(3));
    asm.mov_cbuf(Pred::PT, 4, 0, 0x08, MaxwellSchedCtrl::alu(1)); // blockDim.x
    asm.mov_cbuf(Pred::PT, 5, 0, 0x0C, MaxwellSchedCtrl::alu(6)); // blockDim.y
    asm.xmad_reg(
        Pred::PT,
        0,
        0,
        4,
        1,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(1).with_wait(0b00_0011),
    );
    asm.xmad_reg(
        Pred::PT,
        2,
        2,
        5,
        3,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6).with_wait(0b00_1100),
    );

    // 2. Bounds check against rect_w / rect_h in c[0x0][0x154..0x158]
    asm.mov_cbuf(Pred::PT, 6, 0, 0x154, MaxwellSchedCtrl::alu(1));
    asm.mov_cbuf(Pred::PT, 7, 0, 0x158, MaxwellSchedCtrl::alu(6));
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::And,
        0,
        PT,
        0,
        6,
        PT,
        MaxwellSchedCtrl::alu(6),
    );
    asm.isetp_reg(
        Pred::PT,
        IcmpOp::Ge,
        false,
        BoolOp::Or,
        0,
        PT,
        2,
        7,
        0,
        MaxwellSchedCtrl::alu(13).with_yield(true),
    );
    asm.exit(Pred::pos(0), MaxwellSchedCtrl::alu(5));

    // 3. Destination pixel pointer R11:R10 = fb + ((y * stride + x) << 2)
    asm.mov_cbuf(Pred::PT, 8, 0, 0x148, MaxwellSchedCtrl::alu(6));
    asm.xmad_reg(
        Pred::PT,
        9,
        2,
        8,
        0,
        XmadMode::Clo,
        false,
        false,
        false,
        MaxwellSchedCtrl::alu(6),
    );
    asm.mov_cbuf(Pred::PT, 10, 0, 0x140, MaxwellSchedCtrl::alu(1));
    asm.mov_cbuf(Pred::PT, 11, 0, 0x144, MaxwellSchedCtrl::alu(6));
    asm.iscadd_reg(Pred::PT, 10, 9, 10, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 11, 11, RZ, false, true, MaxwellSchedCtrl::alu(6));

    // 4. Optional source texture / blur-tap / backdrop reads
    asm.mov_cbuf(Pred::PT, 12, 0, 0x15C, MaxwellSchedCtrl::alu(6));
    if reads_src {
        asm.mov_cbuf(Pred::PT, 14, 0, 0x14C, MaxwellSchedCtrl::alu(1));
        asm.mov_cbuf(Pred::PT, 15, 0, 0x150, MaxwellSchedCtrl::alu(6));
        asm.iscadd_reg(Pred::PT, 14, 9, 14, 2, true, MaxwellSchedCtrl::alu(6));
        asm.iadd_reg(Pred::PT, 15, 15, RZ, false, true, MaxwellSchedCtrl::alu(6));
        asm.ldg_e(
            Pred::PT,
            MemWidth::B32,
            CacheOp::Ca,
            12,
            14,
            0,
            MaxwellSchedCtrl::alu(1).with_wr_bar(0),
        );
        if multi_tap {
            asm.ldg_e(
                Pred::PT,
                MemWidth::B32,
                CacheOp::Ca,
                16,
                14,
                4,
                MaxwellSchedCtrl::alu(1).with_wr_bar(1),
            );
            asm.iadd_reg(
                Pred::PT,
                12,
                12,
                16,
                false,
                false,
                MaxwellSchedCtrl::alu(6).with_wait(0b00_0011),
            );
        } else if use_fp {
            asm.mov32i(Pred::PT, 16, 0x3F80_0000, MaxwellSchedCtrl::alu(6));
            asm.ffma_reg(
                Pred::PT,
                12,
                12,
                16,
                12,
                MaxwellSchedCtrl::alu(6).with_wait(0b00_0001),
            );
        } else {
            asm.iadd_reg(
                Pred::PT,
                12,
                12,
                RZ,
                false,
                false,
                MaxwellSchedCtrl::alu(6).with_wait(0b00_0001),
            );
        }
    }
    if blends_dst {
        asm.ldg_e(
            Pred::PT,
            MemWidth::B32,
            CacheOp::Ca,
            13,
            10,
            0,
            MaxwellSchedCtrl::alu(1).with_wr_bar(2),
        );
        asm.iadd_reg(
            Pred::PT,
            12,
            12,
            13,
            false,
            false,
            MaxwellSchedCtrl::alu(6).with_wait(0b00_0100),
        );
    }

    // 5. Store final BGRA8 / mask pixel and exit
    asm.stg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Cg,
        10,
        0,
        12,
        MaxwellSchedCtrl::alu(5).with_rd_bar(0),
    );
    asm.exit(Pred::PT, MaxwellSchedCtrl::alu(15).with_wait(0b00_0001));
}

/// Emits Maxwell `sm_53` SASS for generic Loom compute kernels.
pub(super) fn emit_generic_compute(asm: &mut MaxwellAssembler, use_fp: bool, use_bar: bool) {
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

    asm.mov_cbuf(Pred::PT, 4, 0, 0x148, MaxwellSchedCtrl::alu(1));
    asm.mov_cbuf(Pred::PT, 5, 0, 0x14C, MaxwellSchedCtrl::alu(6));
    asm.iscadd_reg(Pred::PT, 4, 0, 4, 2, true, MaxwellSchedCtrl::alu(6));
    asm.iadd_reg(Pred::PT, 5, 5, RZ, false, true, MaxwellSchedCtrl::alu(6));
    asm.ldg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        6,
        4,
        0,
        MaxwellSchedCtrl::alu(1).with_wr_bar(0),
    );
    if use_fp {
        asm.mov32i(Pred::PT, 7, 1.0f32.to_bits(), MaxwellSchedCtrl::alu(6));
        asm.fadd_reg(
            Pred::PT,
            6,
            6,
            7,
            MaxwellSchedCtrl::alu(6).with_wait(0b00_0001),
        );
    } else {
        asm.iadd32i(
            Pred::PT,
            6,
            6,
            1,
            false,
            false,
            MaxwellSchedCtrl::alu(6).with_wait(0b00_0001),
        );
    }
    if use_bar {
        asm.bar_sync(Pred::PT, 0, MaxwellSchedCtrl::alu(6).with_yield(true));
    }
    asm.stg_e(
        Pred::PT,
        MemWidth::B32,
        CacheOp::Ca,
        4,
        0,
        6,
        MaxwellSchedCtrl::alu(5).with_rd_bar(0),
    );
    asm.exit(Pred::PT, MaxwellSchedCtrl::alu(15).with_wait(0b00_0001));
}
