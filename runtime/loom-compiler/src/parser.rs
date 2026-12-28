//! Pure `#![no_std]` `.loom` DSL parser, typed AST, and OpenCL C lowering frontend.

use crate::code_object::{
    LOOM_OP_FILL_RGBA, LOOM_OP_SAXPY_F32, LOOM_OP_VEC_ADD_U32, LoomCompileError, crc32c_sw,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomModule {
    pub name: String,
    pub extern_fns: Vec<LoomExternFn>,
    pub kernels: Vec<LoomKernelFn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomExternFn {
    pub name: String,
    pub params: Vec<LoomParam>,
    pub ret_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomParam {
    pub name: String,
    pub addr_space: Option<String>, // e.g. Some("global")
    pub is_ptr: bool,
    pub is_mut: bool,
    pub base_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomKernelFn {
    pub name: String,
    pub targets: Vec<String>,
    pub params: Vec<LoomParam>,
    pub body: Vec<LoomStmt>,
}

/// Convenience alias for `LoomKernelFn`.
pub type LoomKernel = LoomKernelFn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoomStmt {
    Let {
        name: String,
        expr: String,
    },
    If {
        cond: String,
        body: Vec<LoomStmt>,
    },
    IndexAssign {
        target: String,
        index: String,
        value: String,
    },
}

/// Parses a `.loom` source module (such as `runtime/sdk/loom/dinoforge.loom`) into a typed AST.
pub fn parse_loom_source(src: &str) -> Result<LoomModule, LoomCompileError> {
    // Strip `//` line comments cleanly
    let mut cleaned = String::with_capacity(src.len());
    for line in src.lines() {
        let code = match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        };
        cleaned.push_str(code);
        cleaned.push('\n');
    }

    let mut module_name = String::from("anonymous");
    let mut extern_fns = Vec::new();
    let mut kernels = Vec::new();

    let mut cursor = cleaned.as_str();
    while !cursor.trim().is_empty() {
        cursor = cursor.trim_start();
        if let Some(rest) = cursor.strip_prefix("module")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let semi = rest
                .find(';')
                .ok_or_else(|| LoomCompileError::new("expected ';' after module declaration"))?;
            module_name = rest[..semi].trim().to_string();
            cursor = &rest[semi + 1..];
        } else if let Some(rest) = cursor.strip_prefix("extern")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let open = rest
                .find('{')
                .ok_or_else(|| LoomCompileError::new("expected '{' in extern block"))?;
            let (block_body, after) = extract_brace_block(&rest[open..])?;
            for stmt in block_body.split(';') {
                let s = stmt.trim();
                if s.is_empty() {
                    continue;
                }
                if let Some(ext_fn) = parse_extern_fn_decl(s)? {
                    extern_fns.push(ext_fn);
                }
            }
            cursor = after;
        } else if let Some(rest) = cursor.strip_prefix("@kernel") {
            let rest = rest.trim_start();
            let (targets, after_attr) = if let Some(after_lparen) = rest.strip_prefix('(') {
                let close = after_lparen
                    .find(')')
                    .ok_or_else(|| LoomCompileError::new("unclosed @kernel(...) attribute"))?;
                let attr_inner = &after_lparen[..close];
                let targets = parse_kernel_targets(attr_inner);
                (targets, &after_lparen[close + 1..])
            } else {
                (Vec::new(), rest)
            };

            let after_attr = after_attr.trim_start();
            let after_fn = after_attr
                .strip_prefix("fn")
                .filter(|r| r.chars().next().is_some_and(|c| c.is_whitespace()))
                .ok_or_else(|| LoomCompileError::new("expected 'fn' after @kernel attribute"))?;
            let open_brace = after_fn
                .find('{')
                .ok_or_else(|| LoomCompileError::new("expected '{' starting @kernel function body"))?;
            let sig = after_fn[..open_brace].trim();
            let (body_str, after_body) = extract_brace_block(&after_fn[open_brace..])?;
            let (fn_name, params, _) = parse_fn_signature(sig)?;
            let body = parse_loom_stmts(body_str)?;

            kernels.push(LoomKernelFn {
                name: fn_name,
                targets,
                params,
                body,
            });
            cursor = after_body;
        } else {
            // Skip unknown top-level line/statement gracefully
            if let Some(nl) = cursor.find('\n') {
                cursor = &cursor[nl + 1..];
            } else {
                break;
            }
        }
    }

    Ok(LoomModule {
        name: module_name,
        extern_fns,
        kernels,
    })
}

fn extract_brace_block(s: &str) -> Result<(&str, &str), LoomCompileError> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Err(LoomCompileError::new("expected '{'"));
    }
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((&s[1..i], &s[i + 1..]));
                }
            }
            _ => {}
        }
    }
    Err(LoomCompileError::new("unclosed '{' block in .loom source"))
}

fn parse_kernel_targets(attr_inner: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let Some(lbracket) = attr_inner.find('[') else {
        return targets;
    };
    let Some(rbracket) = attr_inner[lbracket + 1..].find(']') else {
        return targets;
    };
    let list = &attr_inner[lbracket + 1..lbracket + 1 + rbracket];
    for item in list.split(',') {
        let t = item.trim().trim_matches('"').trim_matches('\'');
        if !t.is_empty() {
            targets.push(t.to_string());
        }
    }
    targets
}

fn parse_extern_fn_decl(decl: &str) -> Result<Option<LoomExternFn>, LoomCompileError> {
    let trimmed = decl.trim();
    let Some(rest) = trimmed.strip_prefix("fn") else {
        return Ok(None);
    };
    if !rest.chars().next().is_some_and(|c| c.is_whitespace()) {
        return Ok(None);
    }
    let (name, params, ret_type) = parse_fn_signature(rest.trim())?;
    Ok(Some(LoomExternFn {
        name,
        params,
        ret_type,
    }))
}

#[allow(clippy::type_complexity)]
fn parse_fn_signature(sig: &str) -> Result<(String, Vec<LoomParam>, Option<String>), LoomCompileError> {
    let lparen = sig
        .find('(')
        .ok_or_else(|| LoomCompileError::new(format!("missing '(' in function signature: {sig}")))?;
    let rparen = sig
        .rfind(')')
        .ok_or_else(|| LoomCompileError::new(format!("missing ')' in function signature: {sig}")))?;
    if rparen < lparen {
        return Err(LoomCompileError::new(format!(
            "malformed parameter list in signature: {sig}"
        )));
    }
    let name = sig[..lparen].trim().to_string();
    let param_str = sig[lparen + 1..rparen].trim();
    let mut params = Vec::new();
    if !param_str.is_empty() {
        for raw_param in param_str.split(',') {
            let p = raw_param.trim();
            if p.is_empty() {
                continue;
            }
            let (pname, pty) = p.split_once(':').ok_or_else(|| {
                LoomCompileError::new(format!("expected 'name: type' in param '{p}'"))
            })?;
            params.push(parse_loom_param(pname.trim(), pty.trim()));
        }
    }
    let ret_part = sig[rparen + 1..].trim();
    let ret_type = ret_part
        .strip_prefix("->")
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty());

    Ok((name, params, ret_type))
}

fn parse_loom_param(name: &str, raw_ty: &str) -> LoomParam {
    let mut ty = raw_ty.trim();
    let addr_space = if let Some(rest) = ty.strip_prefix("global")
        && rest.chars().next().is_some_and(|c| c.is_whitespace())
    {
        ty = rest.trim();
        Some("global".to_string())
    } else if let Some(rest) = ty.strip_prefix("local")
        && rest.chars().next().is_some_and(|c| c.is_whitespace())
    {
        ty = rest.trim();
        Some("local".to_string())
    } else {
        None
    };

    let (is_ptr, is_mut, base_type) = if let Some(rest) = ty.strip_prefix("*mut") {
        (true, true, rest.trim().to_string())
    } else if let Some(rest) = ty.strip_prefix("*const") {
        (true, false, rest.trim().to_string())
    } else if let Some(rest) = ty.strip_prefix('*') {
        (true, true, rest.trim().to_string())
    } else {
        (false, false, ty.to_string())
    };

    LoomParam {
        name: name.to_string(),
        addr_space,
        is_ptr,
        is_mut,
        base_type,
    }
}

fn parse_loom_stmts(mut s: &str) -> Result<Vec<LoomStmt>, LoomCompileError> {
    let mut stmts = Vec::new();
    while !s.trim().is_empty() {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("let")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let semi = rest
                .find(';')
                .ok_or_else(|| LoomCompileError::new("missing ';' in let statement"))?;
            let decl = rest[..semi].trim();
            let (lhs, rhs) = decl.split_once('=').ok_or_else(|| {
                LoomCompileError::new(format!("missing '=' in let statement: {decl}"))
            })?;
            let var_name = lhs.trim().trim_start_matches("mut ").trim().to_string();
            stmts.push(LoomStmt::Let {
                name: var_name,
                expr: rhs.trim().to_string(),
            });
            s = &rest[semi + 1..];
        } else if let Some(rest) = s.strip_prefix("if")
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace() || c == '(')
        {
            let open = rest
                .find('{')
                .ok_or_else(|| LoomCompileError::new("missing '{' in if statement"))?;
            let cond = rest[..open].trim().to_string();
            let (inner, after) = extract_brace_block(&rest[open..])?;
            let body = parse_loom_stmts(inner)?;
            stmts.push(LoomStmt::If { cond, body });
            s = after;
        } else {
            let semi = s
                .find(';')
                .ok_or_else(|| LoomCompileError::new(format!("missing ';' in statement: {s}")))?;
            let line = s[..semi].trim();
            if let Some((lhs, rhs)) = line.split_once('=')
                && let Some(lb) = lhs.find('[')
                && let Some(rb) = lhs.rfind(']')
            {
                let target = lhs[..lb].trim().to_string();
                let index = lhs[lb + 1..rb].trim().to_string();
                let value = rhs.trim().to_string();
                stmts.push(LoomStmt::IndexAssign {
                    target,
                    index,
                    value,
                });
            }
            s = &s[semi + 1..];
        }
    }
    Ok(stmts)
}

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
}

fn emit_opencl_stmts(out: &mut String, stmts: &[LoomStmt], wg: (u16, u16, u16), indent: usize) {
    let pad = " ".repeat(indent);
    for st in stmts {
        match st {
            LoomStmt::Let { name, expr } => {
                let lowered = lower_loom_expr_to_opencl(expr, wg);
                let _ = writeln!(out, "{pad}unsigned int {name} = {lowered};");
            }
            LoomStmt::If { cond, body } => {
                let lowered_cond = lower_loom_expr_to_opencl(cond, wg);
                let _ = writeln!(out, "{pad}if ({lowered_cond}) {{");
                emit_opencl_stmts(out, body, wg, indent + 4);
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
        other => {
            let op = 16 + (crc32c_sw(other.as_bytes()) & 0xFFFF);
            (op, (64, 1, 1), 12, 16)
        }
    }
}
