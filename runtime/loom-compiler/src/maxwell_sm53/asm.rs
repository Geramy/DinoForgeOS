//! Stateful Maxwell `sm_53` SASS assembler packing instruction streams into 32-byte bundles.

use super::alu::{
    encode_fadd_reg, encode_ffma_reg, encode_fmul_reg, encode_iadd_cbuf, encode_iadd_reg,
    encode_iadd32i, encode_iscadd_reg, encode_shl_imm, encode_xmad_reg,
};
use super::encode::{
    encode_bar_sync, encode_bra, encode_exit, encode_isetp_reg, encode_ldg_e, encode_mov_cbuf,
    encode_mov_reg, encode_mov32i, encode_nop, encode_s2r, encode_stg_e,
};
use super::sched::{MaxwellBundle, MaxwellSchedCtrl};
use super::types::{BoolOp, CacheOp, IcmpOp, MemWidth, Pred, RZ, SpecialReg, XmadMode};
use alloc::vec::Vec;

/// Stateful Maxwell `sm_53` SASS assembler that tracks register usage and packs
/// instructions automatically into 32-byte bundles padded with valid `NOP` slots.
#[derive(Debug, Default, Clone)]
pub struct MaxwellAssembler {
    insts: Vec<(u64, MaxwellSchedCtrl)>,
    max_gpr_used: u8,
    barriers_used: u8,
}

impl MaxwellAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn track_reg(&mut self, r: u8) {
        if r != RZ && r + 1 > self.max_gpr_used {
            self.max_gpr_used = r + 1;
        }
    }

    #[inline]
    fn track_reg_pair(&mut self, r: u8) {
        self.track_reg(r);
        if r != RZ && r < 254 {
            self.track_reg(r + 1);
        }
    }

    /// Returns the minimum register count per thread required by emitted instructions (at least 4).
    pub fn register_count(&self) -> u16 {
        (self.max_gpr_used as u16).max(4)
    }

    /// Returns the number of CTA synchronization barriers referenced (`BAR.SYNC`).
    pub fn barrier_count(&self) -> u8 {
        self.barriers_used
    }

    /// Returns the number of emitted (unpadded) SASS instructions.
    pub fn inst_count(&self) -> usize {
        self.insts.len()
    }

    /// Emits a raw 64-bit Maxwell SASS instruction paired with its 21-bit scheduling code.
    pub fn emit_raw(&mut self, inst: u64, sched: MaxwellSchedCtrl) {
        self.insts.push((inst, sched));
    }

    pub fn nop(&mut self, sched: MaxwellSchedCtrl) {
        self.emit_raw(encode_nop(Pred::PT), sched);
    }

    pub fn exit(&mut self, pred: Pred, sched: MaxwellSchedCtrl) {
        self.emit_raw(encode_exit(pred), sched);
    }

    pub fn bra(&mut self, pred: Pred, rel_bytes: i32, sched: MaxwellSchedCtrl) {
        self.emit_raw(encode_bra(pred, rel_bytes), sched);
    }

    pub fn bar_sync(&mut self, pred: Pred, barrier_id: u8, sched: MaxwellSchedCtrl) {
        let needed = (barrier_id & 0x0F) + 1;
        if needed > self.barriers_used {
            self.barriers_used = needed;
        }
        self.emit_raw(encode_bar_sync(pred, barrier_id), sched);
    }

    pub fn s2r(&mut self, pred: Pred, rd: u8, sr: SpecialReg, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.emit_raw(encode_s2r(pred, rd, sr), sched);
    }

    pub fn mov_cbuf(
        &mut self,
        pred: Pred,
        rd: u8,
        bank: u8,
        byte_offset: u16,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.emit_raw(encode_mov_cbuf(pred, rd, bank, byte_offset), sched);
    }

    pub fn mov_reg(&mut self, pred: Pred, rd: u8, rb: u8, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.track_reg(rb);
        self.emit_raw(encode_mov_reg(pred, rd, rb), sched);
    }

    pub fn mov32i(&mut self, pred: Pred, rd: u8, imm32: u32, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.emit_raw(encode_mov32i(pred, rd, imm32), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn iadd_reg(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        rb: u8,
        cc: bool,
        x: bool,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.emit_raw(encode_iadd_reg(pred, rd, ra, rb, cc, x), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn iadd_cbuf(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        bank: u8,
        byte_offset: u16,
        cc: bool,
        x: bool,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.emit_raw(
            encode_iadd_cbuf(pred, rd, ra, bank, byte_offset, cc, x),
            sched,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn iadd32i(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        imm32: u32,
        cc: bool,
        x: bool,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.emit_raw(encode_iadd32i(pred, rd, ra, imm32, cc, x), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn iscadd_reg(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        rb: u8,
        shift: u8,
        cc: bool,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.emit_raw(encode_iscadd_reg(pred, rd, ra, rb, shift, cc), sched);
    }

    pub fn shl_imm(&mut self, pred: Pred, rd: u8, ra: u8, shift: u8, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.emit_raw(encode_shl_imm(pred, rd, ra, shift), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn xmad_reg(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        rb: u8,
        rc: u8,
        mode: XmadMode,
        psl: bool,
        h1_a: bool,
        h1_b: bool,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.track_reg(rc);
        self.emit_raw(
            encode_xmad_reg(pred, rd, ra, rb, rc, mode, psl, h1_a, h1_b),
            sched,
        );
    }

    pub fn fadd_reg(&mut self, pred: Pred, rd: u8, ra: u8, rb: u8, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.emit_raw(encode_fadd_reg(pred, rd, ra, rb), sched);
    }

    pub fn fmul_reg(&mut self, pred: Pred, rd: u8, ra: u8, rb: u8, sched: MaxwellSchedCtrl) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.emit_raw(encode_fmul_reg(pred, rd, ra, rb), sched);
    }

    pub fn ffma_reg(
        &mut self,
        pred: Pred,
        rd: u8,
        ra: u8,
        rb: u8,
        rc: u8,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        self.track_reg(ra);
        self.track_reg(rb);
        self.track_reg(rc);
        self.emit_raw(encode_ffma_reg(pred, rd, ra, rb, rc), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ldg_e(
        &mut self,
        pred: Pred,
        width: MemWidth,
        cache: CacheOp,
        rd: u8,
        ra: u8,
        imm24: i32,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(rd);
        if matches!(width, MemWidth::B64 | MemWidth::B128) {
            self.track_reg_pair(rd);
        }
        self.track_reg_pair(ra);
        self.emit_raw(encode_ldg_e(pred, width, cache, rd, ra, imm24), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stg_e(
        &mut self,
        pred: Pred,
        width: MemWidth,
        cache: CacheOp,
        ra: u8,
        imm24: i32,
        rb: u8,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg_pair(ra);
        self.track_reg(rb);
        if matches!(width, MemWidth::B64 | MemWidth::B128) {
            self.track_reg_pair(rb);
        }
        self.emit_raw(encode_stg_e(pred, width, cache, ra, imm24, rb), sched);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn isetp_reg(
        &mut self,
        pred: Pred,
        cmp: IcmpOp,
        signed: bool,
        bool_op: BoolOp,
        pd0: u8,
        pd1: u8,
        ra: u8,
        rb: u8,
        pp: u8,
        sched: MaxwellSchedCtrl,
    ) {
        self.track_reg(ra);
        self.track_reg(rb);
        self.emit_raw(
            encode_isetp_reg(pred, cmp, signed, bool_op, pd0, pd1, ra, rb, pp),
            sched,
        );
    }

    /// Packs all emitted instructions into 32-byte Maxwell bundles, padding any
    /// trailing partial bundle with `NOP` + valid stall/barrier control codes.
    pub fn finish(&self) -> Vec<MaxwellBundle> {
        let mut padded = self.insts.clone();
        if padded.is_empty() {
            padded.push((encode_exit(Pred::PT), MaxwellSchedCtrl::alu(15)));
        }
        let pad_nop = (encode_nop(Pred::PT), MaxwellSchedCtrl::alu(1));
        while !padded.len().is_multiple_of(3) {
            padded.push(pad_nop);
        }

        let mut bundles = Vec::with_capacity(padded.len() / 3);
        let (chunks, _) = padded.as_chunks::<3>();
        for chunk in chunks {
            bundles.push(MaxwellBundle::new(chunk[0], chunk[1], chunk[2]));
        }
        bundles
    }
}
