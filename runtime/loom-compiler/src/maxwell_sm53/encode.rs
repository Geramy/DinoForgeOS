//! Bit-accurate 64-bit Maxwell GM107/GM20B SASS opcode templates, field encoders,
//! control-flow, move, global memory, and predicate instructions.

use super::types::{BoolOp, CacheOp, IcmpOp, MemWidth, Pred, SpecialReg};

// Primary opcode templates (bits [63:32] shifted left by 32) matching `nv50_ir_emit_gm107.cpp`.
pub const OPC_NOP: u64 = 0x50B0_0000_0000_0000;
pub const OPC_EXIT: u64 = 0xE300_0000_0000_0000;
pub const OPC_BRA: u64 = 0xE240_0000_0000_0000;
pub const OPC_BAR: u64 = 0xF0A8_0000_0000_0000;
pub const OPC_S2R: u64 = 0xF0C8_0000_0000_0000;
pub const OPC_MOV_CBUF: u64 = 0x4C98_0000_0000_0000;
pub const OPC_MOV_REG: u64 = 0x5C98_0000_0000_0000;
pub const OPC_MOV32I: u64 = 0x0100_0000_0000_0000;
pub const OPC_IADD_REG: u64 = 0x5C10_0000_0000_0000;
pub const OPC_IADD_CBUF: u64 = 0x4C10_0000_0000_0000;
pub const OPC_IADD32I: u64 = 0x1C00_0000_0000_0000;
pub const OPC_ISCADD_REG: u64 = 0x5C18_0000_0000_0000;
pub const OPC_ISCADD_CBUF: u64 = 0x4C18_0000_0000_0000;
pub const OPC_SHL_IMM: u64 = 0x3848_0000_0000_0000;
pub const OPC_XMAD_REG: u64 = 0x5B00_0000_0000_0000;
pub const OPC_XMAD_CBUF: u64 = 0x4E00_0000_0000_0000;
pub const OPC_XMAD_IMM: u64 = 0x3600_0000_0000_0000;
pub const OPC_FADD_REG: u64 = 0x5C58_0000_0000_0000;
pub const OPC_FMUL_REG: u64 = 0x5C68_0000_0000_0000;
pub const OPC_FFMA_REG: u64 = 0x5980_0000_0000_0000;
pub const OPC_FFMA_CBUF: u64 = 0x4980_0000_0000_0000;
pub const OPC_LDG_BASE: u64 = 0xEED0_0000_0000_0000;
pub const OPC_STG_BASE: u64 = 0xEED8_0000_0000_0000;
pub const OPC_ISETP_REG: u64 = 0x5B60_0000_0000_0000;
pub const OPC_ISETP_CBUF: u64 = 0x4B60_0000_0000_0000;

#[inline]
pub(super) const fn field_pred(pred: Pred) -> u64 {
    pred.encode() << 16
}

#[inline]
pub(super) const fn field_rd(rd: u8) -> u64 {
    rd as u64
}

#[inline]
pub(super) const fn field_ra(ra: u8) -> u64 {
    (ra as u64) << 8
}

#[inline]
pub(super) const fn field_rb(rb: u8) -> u64 {
    (rb as u64) << 20
}

#[inline]
pub(super) const fn field_rc(rc: u8) -> u64 {
    (rc as u64) << 39
}

#[inline]
pub(super) const fn field_cbuf(bank: u8, byte_offset: u16) -> u64 {
    let word_off = ((byte_offset >> 2) as u64) & 0x3FFF;
    let bank5 = (bank as u64) & 0x1F;
    (word_off << 20) | (bank5 << 34)
}

/// Encodes Maxwell `NOP` (`0x50B0_0000_0007_0F00` for unconditional `@PT`).
#[inline]
pub const fn encode_nop(pred: Pred) -> u64 {
    OPC_NOP | field_pred(pred) | (0x0Fu64 << 8)
}

/// Encodes Maxwell `EXIT` (`0xE300_0000_0007_000F` for `@PT`, `0xE300_0000_0000_000F` for `@P0`).
#[inline]
pub const fn encode_exit(pred: Pred) -> u64 {
    OPC_EXIT | field_pred(pred) | 0x0Fu64
}

/// Encodes Maxwell `BRA <rel_bytes>` (24-bit signed PC-relative byte offset in `[43:20]`).
#[inline]
pub const fn encode_bra(pred: Pred, rel_bytes: i32) -> u64 {
    let off24 = ((rel_bytes as u32) & 0x00FF_FFFF) as u64;
    OPC_BRA | field_pred(pred) | (off24 << 20) | 0x0Fu64
}

/// Encodes Maxwell `BAR.SYNC <barrier_id>` (`0xF0A8_...`).
#[inline]
pub const fn encode_bar_sync(pred: Pred, barrier_id: u8) -> u64 {
    OPC_BAR | field_pred(pred) | (((barrier_id & 0x0F) as u64) << 8)
}

/// Encodes Maxwell `S2R Rd, SR` (`0xF0C8_...`).
#[inline]
pub const fn encode_s2r(pred: Pred, rd: u8, sr: SpecialReg) -> u64 {
    OPC_S2R | field_pred(pred) | field_rd(rd) | ((sr as u64) << 20)
}

/// Encodes Maxwell `MOV Rd, c[bank][byte_offset]` (`0x4C98_...`, quad lane mask `0xF` at `[42:39]`).
#[inline]
pub const fn encode_mov_cbuf(pred: Pred, rd: u8, bank: u8, byte_offset: u16) -> u64 {
    OPC_MOV_CBUF | (0x0Fu64 << 39) | field_cbuf(bank, byte_offset) | field_pred(pred) | field_rd(rd)
}

/// Encodes Maxwell `MOV Rd, Rb` (`0x5C98_...`, quad lane mask `0xF` at `[42:39]`).
#[inline]
pub const fn encode_mov_reg(pred: Pred, rd: u8, rb: u8) -> u64 {
    OPC_MOV_REG | (0x0Fu64 << 39) | field_rb(rb) | field_pred(pred) | field_rd(rd)
}

/// Encodes Maxwell `MOV32I Rd, imm32` (`0x0100_...`, 32-bit immediate in `[51:20]`).
#[inline]
pub const fn encode_mov32i(pred: Pred, rd: u8, imm32: u32) -> u64 {
    OPC_MOV32I | ((imm32 as u64) << 20) | field_pred(pred) | field_rd(rd)
}

/// Encodes Maxwell `LDG.E.<width> Rd, [Ra + imm24]` (`0xEED4_...` for `.32`, `0xEED5_...` for `.64`).
///
/// Uses 64-bit extended global address pair `R[Ra+1:Ra]` (`.E` bit `[45] = 1`).
#[inline]
pub const fn encode_ldg_e(
    pred: Pred,
    width: MemWidth,
    cache: CacheOp,
    rd: u8,
    ra: u8,
    imm24: i32,
) -> u64 {
    let off24 = ((imm24 as u32) & 0x00FF_FFFF) as u64;
    OPC_LDG_BASE
        | ((width as u64) << 48)
        | ((cache as u64) << 46)
        | (1u64 << 45) // .E (64-bit extended address)
        | (off24 << 20)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `STG.E.<width> [Ra + imm24], Rb` (`0xEEDC_...` for `.32`, `0xEEDD_...` for `.64`).
///
/// Uses 64-bit extended global address pair `R[Ra+1:Ra]` (`.E` bit `[45] = 1`).
#[inline]
pub const fn encode_stg_e(
    pred: Pred,
    width: MemWidth,
    cache: CacheOp,
    ra: u8,
    imm24: i32,
    rb: u8,
) -> u64 {
    let off24 = ((imm24 as u32) & 0x00FF_FFFF) as u64;
    OPC_STG_BASE
        | ((width as u64) << 48)
        | ((cache as u64) << 46)
        | (1u64 << 45) // .E (64-bit extended address)
        | (off24 << 20)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rb) // data source register sits in [7:0]
}

/// Encodes Maxwell `ISETP.<cmp>.{U32,S32}.<bool> Pd0, Pd1, Ra, Rb, Pp` (`0x5B6C_...` for `.GE`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub const fn encode_isetp_reg(
    pred: Pred,
    cmp: IcmpOp,
    signed: bool,
    bool_op: BoolOp,
    pd0: u8,
    pd1: u8,
    ra: u8,
    rb: u8,
    pp: u8,
) -> u64 {
    OPC_ISETP_REG
        | (((cmp as u64) & 0x7) << 49)
        | ((signed as u64) << 48)
        | (((bool_op as u64) & 0x3) << 45)
        | (((pp & 0x7) as u64) << 39)
        | field_rb(rb)
        | field_pred(pred)
        | field_ra(ra)
        | (((pd0 & 0x7) as u64) << 3)
        | ((pd1 & 0x7) as u64)
}

/// Encodes Maxwell `ISETP.<cmp>.{U32,S32}.<bool> Pd0, Pd1, Ra, c[bank][off], Pp` (`0x4B6C_...` for `.GE`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub const fn encode_isetp_cbuf(
    pred: Pred,
    cmp: IcmpOp,
    signed: bool,
    bool_op: BoolOp,
    pd0: u8,
    pd1: u8,
    ra: u8,
    bank: u8,
    byte_offset: u16,
    pp: u8,
) -> u64 {
    OPC_ISETP_CBUF
        | (((cmp as u64) & 0x7) << 49)
        | ((signed as u64) << 48)
        | (((bool_op as u64) & 0x3) << 45)
        | (((pp & 0x7) as u64) << 39)
        | field_cbuf(bank, byte_offset)
        | field_pred(pred)
        | field_ra(ra)
        | (((pd0 & 0x7) as u64) << 3)
        | ((pd1 & 0x7) as u64)
}
