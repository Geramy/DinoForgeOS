//! OpenCL C lowering and canonical kernel opcode/workgroup layout resolution.

use super::{LoomKernelFn, LoomStmt};
use crate::code_object::{
    LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LOOM_OP_WR_BRUSH_BLEND,
    LOOM_OP_WR_BRUSH_IMAGE, LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, LOOM_OP_WR_BRUSH_MIX_BLEND,
    LOOM_OP_WR_BRUSH_OPACITY, LOOM_OP_WR_BRUSH_SOLID, LOOM_OP_WR_COMPOSITE,
    LOOM_OP_WR_COMPOSITE_TILE, LOOM_OP_WR_CS_BLUR, LOOM_OP_WR_CS_CLIP_BOX_SHADOW,
    LOOM_OP_WR_CS_CLIP_RECTANGLE, LOOM_OP_WR_CS_SCALE, LOOM_OP_WR_PS_QUAD,
    LOOM_OP_WR_PS_TEXT_RUN, crc32c_sw,
};
use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

fn loom_scalar_to_opencl(ty: &str) -> &'static str {
    match ty {
        "u32" => "unsigned int",
        "i32" => "int",
        "u64" => "unsigned long",
        "i64" => "long",
        "u16" => "unsigned short",
        "u8" => "unsigned char",
        "f32" => "float",
        "f64" => "double",
        _ => "unsigned int",
    }
}

fn lower_loom_expr_to_opencl(expr: &str, wg: (u16, u16, u16)) -> String {
    expr.replace(
        "@loom.global_id_x()",
        &format!(
            "(__builtin_amdgcn_workgroup_id_x() * {}u + __builtin_amdgcn_workitem_id_x())",
            wg.0
        ),
    )
    .replace(
        "@loom.global_id_y()",
        &format!(
            "(__builtin_amdgcn_workgroup_id_y() * {}u + __builtin_amdgcn_workitem_id_y())",
            wg.1
        ),
    )
    .replace(
        "@loom.global_id_z()",
        &format!(
            "(__builtin_amdgcn_workgroup_id_z() * {}u + __builtin_amdgcn_workitem_id_z())",
            wg.2
        ),
    )
    .replace("@loom.min(", "min(")
    .replace("@loom.max(", "max(")
    .replace("@loom.clamp(", "clamp(")
    .replace("@loom.sqrt(", "sqrt(")
}

fn emit_opencl_stmts(out: &mut String, stmts: &[LoomStmt], wg: (u16, u16, u16), indent: usize) {
    let pad = " ".repeat(indent);
    for st in stmts {
        match st {
            LoomStmt::Let { name, expr } => {
                let lowered = lower_loom_expr_to_opencl(expr, wg);
                let _ = writeln!(out, "{pad}unsigned int {name} = {lowered};");
            }
            LoomStmt::LetTyped { name, ty, expr } => {
                let lowered = lower_loom_expr_to_opencl(expr, wg);
                let c_ty = loom_scalar_to_opencl(ty);
                let _ = writeln!(out, "{pad}{c_ty} {name} = {lowered};");
            }
            LoomStmt::Assign { name, expr } => {
                let lowered = lower_loom_expr_to_opencl(expr, wg);
                let _ = writeln!(out, "{pad}{name} = {lowered};");
            }
            LoomStmt::If { cond, body } => {
                let lowered_cond = lower_loom_expr_to_opencl(cond, wg);
                let _ = writeln!(out, "{pad}if ({lowered_cond}) {{");
                emit_opencl_stmts(out, body, wg, indent + 4);
                let _ = writeln!(out, "{pad}}}");
            }
            LoomStmt::IfElse {
                cond,
                then_body,
                else_body,
            } => {
                let lowered_cond = lower_loom_expr_to_opencl(cond, wg);
                let _ = writeln!(out, "{pad}if ({lowered_cond}) {{");
                emit_opencl_stmts(out, then_body, wg, indent + 4);
                let _ = writeln!(out, "{pad}}} else {{");
                emit_opencl_stmts(out, else_body, wg, indent + 4);
                let _ = writeln!(out, "{pad}}}");
            }
            LoomStmt::IndexAssign {
                target,
                index,
                value,
            } => {
                let idx = lower_loom_expr_to_opencl(index, wg);
                let val = lower_loom_expr_to_opencl(value, wg);
                let _ = writeln!(out, "{pad}{target}[{idx}] = {val};");
            }
        }
    }
}

/// Lowers a parsed `.loom` `@kernel` function into valid OpenCL C ready for
/// `clang --target=amdgcn-amd-amdhsa -x cl`.
pub fn lower_kernel_to_opencl(kernel: &LoomKernelFn, workgroup: (u16, u16, u16)) -> String {
    let mut cl = String::new();
    let _ = writeln!(cl, "__kernel void loom_{}(", kernel.name);
    for (i, p) in kernel.params.iter().enumerate() {
        let comma = if i + 1 == kernel.params.len() { "" } else { "," };
        let c_base = loom_scalar_to_opencl(&p.base_type);
        if p.is_ptr {
            let aspace = match p.addr_space.as_deref() {
                Some("local") => "__local ",
                _ => "__global ",
            };
            let qual = if p.is_mut { "" } else { "const " };
            let _ = writeln!(cl, "    {aspace}{qual}{c_base}* {}{comma}", p.name);
        } else {
            let _ = writeln!(cl, "    {c_base} {}{comma}", p.name);
        }
    }
    let _ = writeln!(cl, ") {{");
    emit_opencl_stmts(&mut cl, &kernel.body, workgroup, 4);
    let _ = writeln!(cl, "}}");
    cl
}

/// Resolves the canonical `(op_id, workgroup_dims, vgpr_count, sgpr_count)` for a kernel name.
pub fn kernel_op_and_layout(name: &str) -> (u32, (u16, u16, u16), u16, u16) {
    match name {
        "vec_add" | "vec_add_u32" | "loom_vec_add_u32" => (LOOM_OP_VEC_ADD_U32, (64, 1, 1), 8, 16),
        "compositor_fill" | "fill_rgba" | "loom_fill_rgba" => {
            (LOOM_OP_FILL_RGBA, (8, 8, 1), 12, 16)
        }
        "saxpy" | "saxpy_f32" => (LOOM_OP_SAXPY_F32, (64, 1, 1), 10, 16),
        "wr_brush_solid" => (LOOM_OP_WR_BRUSH_SOLID, (8, 8, 1), 12, 16),
        "wr_brush_image" => (LOOM_OP_WR_BRUSH_IMAGE, (8, 8, 1), 16, 16),
        "wr_brush_linear_gradient" => (LOOM_OP_WR_BRUSH_LINEAR_GRADIENT, (8, 8, 1), 20, 16),
        "wr_brush_blend" => (LOOM_OP_WR_BRUSH_BLEND, (8, 8, 1), 24, 16),
        "wr_brush_mix_blend" => (LOOM_OP_WR_BRUSH_MIX_BLEND, (8, 8, 1), 28, 16),
        "wr_brush_opacity" => (LOOM_OP_WR_BRUSH_OPACITY, (8, 8, 1), 20, 16),
        "wr_cs_blur" => (LOOM_OP_WR_CS_BLUR, (16, 4, 1), 24, 16),
        "wr_cs_clip_rectangle" => (LOOM_OP_WR_CS_CLIP_RECTANGLE, (8, 8, 1), 24, 16),
        "wr_cs_clip_box_shadow" => (LOOM_OP_WR_CS_CLIP_BOX_SHADOW, (8, 8, 1), 24, 16),
        "wr_cs_scale" => (LOOM_OP_WR_CS_SCALE, (8, 8, 1), 24, 16),
        "wr_ps_text_run" => (LOOM_OP_WR_PS_TEXT_RUN, (8, 8, 1), 20, 16),
        "wr_ps_quad" => (LOOM_OP_WR_PS_QUAD, (8, 8, 1), 20, 16),
        "wr_composite" => (LOOM_OP_WR_COMPOSITE, (8, 8, 1), 22, 16),
        "wr_composite_tile" => (LOOM_OP_WR_COMPOSITE_TILE, (8, 8, 1), 22, 16),
        other => {
            let op = 16 + (crc32c_sw(other.as_bytes()) & 0xFFFF);
            (op, (64, 1, 1), 12, 16)
        }
    }
}
