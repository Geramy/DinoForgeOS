//! Maxwell GM107/GM20B integer and floating-point ALU instruction encoders.

use super::encode::{
    OPC_FADD_REG, OPC_FFMA_CBUF, OPC_FFMA_REG, OPC_FMUL_REG, OPC_IADD_CBUF, OPC_IADD_REG,
    OPC_IADD32I, OPC_ISCADD_CBUF, OPC_ISCADD_REG, OPC_SHL_IMM, OPC_XMAD_CBUF, OPC_XMAD_IMM,
    OPC_XMAD_REG, field_cbuf, field_pred, field_ra, field_rb, field_rc, field_rd,
};
use super::types::{Pred, XmadMode};

/// Encodes Maxwell `IADD{.CC}{.X} Rd, Ra, Rb` (`0x5C10_...`).
#[inline]
pub const fn encode_iadd_reg(pred: Pred, rd: u8, ra: u8, rb: u8, cc: bool, x: bool) -> u64 {
    OPC_IADD_REG
        | ((cc as u64) << 47)
        | ((x as u64) << 43)
        | field_rb(rb)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `IADD{.CC}{.X} Rd, Ra, c[bank][off]` (`0x4C10_...`).
#[inline]
pub const fn encode_iadd_cbuf(
    pred: Pred,
    rd: u8,
    ra: u8,
    bank: u8,
    byte_offset: u16,
    cc: bool,
    x: bool,
) -> u64 {
    OPC_IADD_CBUF
        | ((cc as u64) << 47)
        | ((x as u64) << 43)
        | field_cbuf(bank, byte_offset)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `IADD32I{.CC}{.X} Rd, Ra, imm32` (`0x1C00_...`).
#[inline]
pub const fn encode_iadd32i(pred: Pred, rd: u8, ra: u8, imm32: u32, cc: bool, x: bool) -> u64 {
    OPC_IADD32I
        | ((x as u64) << 53)
        | ((cc as u64) << 52)
        | ((imm32 as u64) << 20)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `ISCADD{.CC} Rd, Ra, Rb, shift` (`Rd = (Ra << shift) + Rb`, `0x5C18_...`).
#[inline]
pub const fn encode_iscadd_reg(pred: Pred, rd: u8, ra: u8, rb: u8, shift: u8, cc: bool) -> u64 {
    OPC_ISCADD_REG
        | ((cc as u64) << 47)
        | (((shift & 0x1F) as u64) << 39)
        | field_rb(rb)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `ISCADD{.CC} Rd, Ra, c[bank][off], shift` (`0x4C18_...`).
#[inline]
pub const fn encode_iscadd_cbuf(
    pred: Pred,
    rd: u8,
    ra: u8,
    bank: u8,
    byte_offset: u16,
    shift: u8,
    cc: bool,
) -> u64 {
    OPC_ISCADD_CBUF
        | ((cc as u64) << 47)
        | (((shift & 0x1F) as u64) << 39)
        | field_cbuf(bank, byte_offset)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `SHL Rd, Ra, imm6` (`0x3848_...`).
#[inline]
pub const fn encode_shl_imm(pred: Pred, rd: u8, ra: u8, shift: u8) -> u64 {
    OPC_SHL_IMM | (((shift & 0x3F) as u64) << 20) | field_pred(pred) | field_ra(ra) | field_rd(rd)
}

/// Encodes Maxwell native 16×16->32 `XMAD Rd, Ra, Rb, Rc` (`0x5B00_...`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub const fn encode_xmad_reg(
    pred: Pred,
    rd: u8,
    ra: u8,
    rb: u8,
    rc: u8,
    mode: XmadMode,
    psl: bool,
    h1_a: bool,
    h1_b: bool,
) -> u64 {
    OPC_XMAD_REG
        | ((h1_a as u64) << 53)
        | (((mode as u64) & 0x7) << 50)
        | field_rc(rc)
        | ((psl as u64) << 36)
        | ((h1_b as u64) << 35)
        | field_rb(rb)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `XMAD Rd, Ra, c[bank][off], Rc` (`0x4E00_...`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub const fn encode_xmad_cbuf(
    pred: Pred,
    rd: u8,
    ra: u8,
    bank: u8,
    byte_offset: u16,
    rc: u8,
    mode: XmadMode,
    h1_a: bool,
) -> u64 {
    OPC_XMAD_CBUF
        | ((h1_a as u64) << 53)
        | (((mode as u64) & 0x7) << 50)
        | field_rc(rc)
        | field_cbuf(bank, byte_offset)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `XMAD Rd, Ra, imm16, Rc` (`0x3600_...`).
#[inline]
pub const fn encode_xmad_imm(
    pred: Pred,
    rd: u8,
    ra: u8,
    imm16: u16,
    rc: u8,
    mode: XmadMode,
) -> u64 {
    OPC_XMAD_IMM
        | (((mode as u64) & 0x7) << 50)
        | field_rc(rc)
        | ((imm16 as u64) << 20)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}

/// Encodes Maxwell `FADD Rd, Ra, Rb` (`0x5C58_...`).
#[inline]
pub const fn encode_fadd_reg(pred: Pred, rd: u8, ra: u8, rb: u8) -> u64 {
    OPC_FADD_REG | field_rb(rb) | field_pred(pred) | field_ra(ra) | field_rd(rd)
}

/// Encodes Maxwell `FMUL Rd, Ra, Rb` (`0x5C68_...`).
#[inline]
pub const fn encode_fmul_reg(pred: Pred, rd: u8, ra: u8, rb: u8) -> u64 {
    OPC_FMUL_REG | field_rb(rb) | field_pred(pred) | field_ra(ra) | field_rd(rd)
}

/// Encodes Maxwell `FFMA Rd, Ra, Rb, Rc` (`Rd = Ra * Rb + Rc`, `0x5980_...`).
#[inline]
pub const fn encode_ffma_reg(pred: Pred, rd: u8, ra: u8, rb: u8, rc: u8) -> u64 {
    OPC_FFMA_REG | field_rc(rc) | field_rb(rb) | field_pred(pred) | field_ra(ra) | field_rd(rd)
}

/// Encodes Maxwell `FFMA Rd, Ra, c[bank][off], Rc` (`0x4980_...`).
#[inline]
pub const fn encode_ffma_cbuf(
    pred: Pred,
    rd: u8,
    ra: u8,
    bank: u8,
    byte_offset: u16,
    rc: u8,
) -> u64 {
    OPC_FFMA_CBUF
        | field_rc(rc)
        | field_cbuf(bank, byte_offset)
        | field_pred(pred)
        | field_ra(ra)
        | field_rd(rd)
}
