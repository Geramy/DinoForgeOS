//! Bit-accurate **NVIDIA Maxwell `sm_53` (`GM20B`, Tegra X1 / Nintendo Switch 1)**
//! SASS Assembler, Warp Scheduler, 256-byte `NVB1C0` QMD (v00.06) Builder,
//! `GM20` Code Object Emitter, Built-in Disassembler, and Loom Kernel Compiler Backend.
//!
//! References:
//! - Mesa Nouveau GM107/GM20B code emitter (`nv50_ir_emit_gm107.cpp`)
//! - `maxas` Maxwell 21-bit scheduling control word & 32-byte bundle specification
//! - NVIDIA `NVA0C0_QMDV00_06` / `NVB1C0` 256-byte Compute Queue Meta Data layout
//! - DinoForgeOS `drivers/accel/tegra-gm20b/src/regs.rs` (`GM20` header format)

mod alu;
mod asm;
mod code_object;
mod compiler;
mod disasm;
mod encode;
mod kernels_gfx;
mod qmd;
mod sched;
mod types;

pub use alu::{
    encode_fadd_reg, encode_ffma_cbuf, encode_ffma_reg, encode_fmul_reg, encode_iadd_cbuf,
    encode_iadd_reg, encode_iadd32i, encode_iscadd_cbuf, encode_iscadd_reg, encode_shl_imm,
    encode_xmad_cbuf, encode_xmad_imm, encode_xmad_reg,
};
pub use asm::MaxwellAssembler;
pub use code_object::Gm20bCodeObject;
pub use compiler::compile_loom_kernel_to_gm20b;
pub use disasm::{disassemble_bundle, disassemble_inst};
pub use encode::{
    OPC_BAR, OPC_BRA, OPC_EXIT, OPC_FADD_REG, OPC_FFMA_CBUF, OPC_FFMA_REG, OPC_FMUL_REG,
    OPC_IADD_CBUF, OPC_IADD_REG, OPC_IADD32I, OPC_ISCADD_CBUF, OPC_ISCADD_REG, OPC_ISETP_CBUF,
    OPC_ISETP_REG, OPC_LDG_BASE, OPC_MOV_CBUF, OPC_MOV_REG, OPC_MOV32I, OPC_NOP, OPC_S2R,
    OPC_SHL_IMM, OPC_STG_BASE, OPC_XMAD_CBUF, OPC_XMAD_IMM, OPC_XMAD_REG, encode_bar_sync,
    encode_bra, encode_exit, encode_isetp_cbuf, encode_isetp_reg, encode_ldg_e, encode_mov_cbuf,
    encode_mov_reg, encode_mov32i, encode_nop, encode_s2r, encode_stg_e,
};
pub use qmd::MaxwellQmd;
pub use sched::{MaxwellBundle, MaxwellSchedCtrl};
pub use types::{
    BARRIER_NONE, BoolOp, CacheOp, GM20_ARCH_ID, GM20_CODE_OFFSET, GM20_HEADER_BYTES, GM20_MAGIC,
    GM20_QMD_OFFSET, GM20_SM_VERSION, IcmpOp, MAXWELL_BUNDLE_BYTES, MAXWELL_MAX_REGS_PER_THREAD,
    MAXWELL_MAX_SHARED_MEM_BYTES, MAXWELL_QMD_BYTES, MAXWELL_WARP_SIZE, MemWidth, PT, Pred, RZ,
    SpecialReg, XmadMode,
};
