//! Lightweight Maxwell `sm_53` SASS instruction and 32-byte bundle disassembler.

use super::sched::MaxwellBundle;
use super::types::{BoolOp, IcmpOp, MemWidth, PT, Pred, RZ, SpecialReg};
use alloc::format;
use alloc::string::{String, ToString};
use core::fmt::Write as _;

fn fmt_reg(r: u8) -> String {
    if r == RZ {
        "RZ".to_string()
    } else {
        format!("R{r}")
    }
}

fn fmt_pred_prefix(p: Pred) -> String {
    if p.reg == PT && !p.neg {
        String::new()
    } else if p.neg {
        format!("@!P{} ", p.reg)
    } else {
        format!("@P{} ", p.reg)
    }
}

fn fmt_pred_name(p: u8) -> String {
    if p == PT {
        "PT".to_string()
    } else {
        format!("P{p}")
    }
}

fn fmt_signed_hex(v: i32) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("+{:#x}", v as u32)
    }
}

/// Disassembles a single 64-bit Maxwell `sm_53` SASS instruction into a human-readable mnemonic.
pub fn disassemble_inst(inst: u64) -> String {
    let pred = Pred::decode((inst >> 16) & 0xF);
    let prefix = fmt_pred_prefix(pred);
    let rd = (inst & 0xFF) as u8;
    let ra = ((inst >> 8) & 0xFF) as u8;
    let rb = ((inst >> 20) & 0xFF) as u8;
    let rc = ((inst >> 39) & 0xFF) as u8;
    let top16 = (inst >> 48) as u16;
    let top12 = (inst >> 52) as u16;

    // 1. Fixed high-16 opcodes
    if top16 == 0x50B0 {
        return format!("{prefix}NOP");
    }
    if top16 == 0xE300 {
        return format!("{prefix}EXIT");
    }
    if top16 == 0xE240 {
        let raw24 = ((inst >> 20) & 0x00FF_FFFF) as i32;
        let signed = (raw24 << 8) >> 8;
        return format!("{prefix}BRA {}", fmt_signed_hex(signed));
    }
    if top16 == 0xF0A8 {
        let bar = ((inst >> 8) & 0x0F) as u8;
        return format!("{prefix}BAR.SYNC {bar}");
    }
    if top16 == 0xF0C8 {
        let sr_num = ((inst >> 20) & 0xFF) as u8;
        let sr_name = SpecialReg::from_u8(sr_num)
            .map(SpecialReg::mnemonic)
            .unwrap_or("SR_UNK");
        return format!("{prefix}S2R {}, {sr_name}", fmt_reg(rd));
    }
    if top16 == 0x4C98 {
        let bank = ((inst >> 34) & 0x1F) as u8;
        let off = (((inst >> 20) & 0x3FFF) << 2) as u16;
        return format!("{prefix}MOV {}, c[{bank:#x}][{off:#x}]", fmt_reg(rd));
    }
    if top16 == 0x5C98 {
        return format!("{prefix}MOV {}, {}", fmt_reg(rd), fmt_reg(rb));
    }
    if top12 == 0x010 {
        let imm32 = ((inst >> 20) & 0xFFFF_FFFF) as u32;
        return format!("{prefix}MOV32I {}, {imm32:#010x}", fmt_reg(rd));
    }
    if top16 == 0x5C10 {
        let cc = if ((inst >> 47) & 1) != 0 { ".CC" } else { "" };
        let x = if ((inst >> 43) & 1) != 0 { ".X" } else { "" };
        return format!(
            "{prefix}IADD{cc}{x} {}, {}, {}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb)
        );
    }
    if top16 == 0x4C10 {
        let bank = ((inst >> 34) & 0x1F) as u8;
        let off = (((inst >> 20) & 0x3FFF) << 2) as u16;
        return format!(
            "{prefix}IADD {}, {}, c[{bank:#x}][{off:#x}]",
            fmt_reg(rd),
            fmt_reg(ra)
        );
    }
    if top12 == 0x1C0 {
        let imm32 = ((inst >> 20) & 0xFFFF_FFFF) as u32;
        return format!(
            "{prefix}IADD32I {}, {}, {imm32:#x}",
            fmt_reg(rd),
            fmt_reg(ra)
        );
    }
    if top16 == 0x5C18 {
        let shift = ((inst >> 39) & 0x1F) as u8;
        let cc = if ((inst >> 47) & 1) != 0 { ".CC" } else { "" };
        return format!(
            "{prefix}ISCADD{cc} {}, {}, {}, {shift}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb)
        );
    }
    if top16 == 0x3848 {
        let shift = ((inst >> 20) & 0x3F) as u8;
        return format!("{prefix}SHL {}, {}, {shift}", fmt_reg(rd), fmt_reg(ra));
    }
    if top16 == 0x5C58 {
        return format!(
            "{prefix}FADD {}, {}, {}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb)
        );
    }
    if top16 == 0x5C68 {
        return format!(
            "{prefix}FMUL {}, {}, {}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb)
        );
    }
    if top16 == 0x5980 {
        return format!(
            "{prefix}FFMA {}, {}, {}, {}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb),
            fmt_reg(rc)
        );
    }
    if (top16 & 0xFFF8) == 0xEED0 {
        let w = MemWidth::from_u8((top16 & 0x7) as u8)
            .map(MemWidth::suffix)
            .unwrap_or(".UNK");
        let ext = if ((inst >> 45) & 1) != 0 { ".E" } else { "" };
        let off24 = ((((inst >> 20) & 0x00FF_FFFF) as i32) << 8) >> 8;
        return format!(
            "{prefix}LDG{ext}{w} {}, [{} + {off24:#x}]",
            fmt_reg(rd),
            fmt_reg(ra)
        );
    }
    if (top16 & 0xFFF8) == 0xEED8 {
        let w = MemWidth::from_u8((top16 & 0x7) as u8)
            .map(MemWidth::suffix)
            .unwrap_or(".UNK");
        let ext = if ((inst >> 45) & 1) != 0 { ".E" } else { "" };
        let off24 = ((((inst >> 20) & 0x00FF_FFFF) as i32) << 8) >> 8;
        return format!(
            "{prefix}STG{ext}{w} [{} + {off24:#x}], {}",
            fmt_reg(ra),
            fmt_reg(rd)
        );
    }
    if (top16 & 0xFFF0) == 0x5B60 {
        let cmp = IcmpOp::from_u8(((inst >> 49) & 0x7) as u8)
            .map(IcmpOp::suffix)
            .unwrap_or("UNK");
        let ty = if ((inst >> 48) & 1) != 0 { "S32" } else { "U32" };
        let bop = BoolOp::from_u8(((inst >> 45) & 0x3) as u8)
            .map(BoolOp::suffix)
            .unwrap_or("UNK");
        let pd0 = ((inst >> 3) & 0x7) as u8;
        let pd1 = (inst & 0x7) as u8;
        let pp = ((inst >> 39) & 0x7) as u8;
        return format!(
            "{prefix}ISETP.{cmp}.{ty}.{bop} {}, {}, {}, {}, {}",
            fmt_pred_name(pd0),
            fmt_pred_name(pd1),
            fmt_reg(ra),
            fmt_reg(rb),
            fmt_pred_name(pp)
        );
    }
    if (top16 & 0xFFC0) == 0x5B00 {
        return format!(
            "{prefix}XMAD {}, {}, {}, {}",
            fmt_reg(rd),
            fmt_reg(ra),
            fmt_reg(rb),
            fmt_reg(rc)
        );
    }

    format!("RAW {inst:#018x}")
}

/// Disassembles a 32-byte Maxwell `sm_53` bundle (scheduling control codes + 3 instructions).
pub fn disassemble_bundle(bundle: &MaxwellBundle) -> [String; 3] {
    let ctrls = bundle.sched_ctrl();
    let insts = bundle.insts();
    let mut out = [String::new(), String::new(), String::new()];
    for i in 0..3 {
        let c = ctrls[i];
        let mut s = String::new();
        let _ = write!(
            s,
            "[STALL={} Y={} WR={} RD={} WAIT={:#04x}] {}",
            c.stall,
            c.yield_flag as u8,
            c.wr_bar,
            c.rd_bar,
            c.wait_mask,
            disassemble_inst(insts[i])
        );
        out[i] = s;
    }
    out
}
