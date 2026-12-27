//! GPU Firmware staging (`/firmware/amdgpu/*.bin`) + Install-Time ROCm/HRX Loom DSL Compiler
//! & Code Object pipeline (`/sys/loom/<gpu>/*.loom`).
//!
//! Runs during `forge/builder` profile assembly and stages directly into `BINFS.PACK`
//! so the kernel unpacks verified AMD firmware blobs and target-specialized GPU compute
//! code objects onto DinoFS at boot.

use anyhow::{Context, Result, bail};
use forge_manifest::MachineManifest;
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// DinoFS maximum path length (`kernel/fs/dino-fs/src/lib.rs`: `MAX_NAME_LEN = 48`).
const DINOFS_MAX_NAME_LEN: usize = 48;
/// Cap system-wide `/lib/firmware/amdgpu` discovery so `BINFS.PACK` never overflows DinoFS inodes.
const MAX_SYSTEM_FW_BLOBS: usize = 16;

/// Magic bytes for DinoForgeOS Loom v1 GPU Code Object binaries.
pub const LOOM_MAGIC: [u8; 4] = *b"LOOM";
pub const LOOM_VERSION: u32 = 1;

/// Well-known Loom GPU compute operation IDs (aligned with `runtime/loom-rt`).
pub const LOOM_OP_VEC_ADD_U32: u32 = 1;
pub const LOOM_OP_FILL_RGBA: u32 = 2;
pub const LOOM_OP_SAXPY_F32: u32 = 3;

/// Payload encoding flags stored in `LoomCodeObjectHeader::flags`.
pub const LOOM_FLAG_PAYLOAD_ISA: u16 = 0x0001;
pub const LOOM_FLAG_PAYLOAD_HSACO: u16 = 0x0002;
pub const LOOM_FLAG_PAYLOAD_CDNA_ISA: u16 = 0x0004;
pub const LOOM_FLAG_PAYLOAD_AGX_CDM: u16 = 0x0008;
pub const LOOM_FLAG_PAYLOAD_ADRENO_A8XX: u16 = 0x0010;
pub const LOOM_FLAG_PAYLOAD_XDNA_AIE2P: u16 = 0x0020;
pub const LOOM_FLAG_PAYLOAD_APPLE_ANE: u16 = 0x0040;
pub const LOOM_FLAG_PAYLOAD_QCOM_HEXAGON: u16 = 0x0080;
pub const LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL: u16 = 0x0100;

/// Adreno 810/830 code object magic tags matching `drivers/accel/adreno810/src/code_object.rs`.
pub const ADRENO_A810_MAGIC: [u8; 4] = *b"A810";
pub const ADRENO_A830_MAGIC: [u8; 4] = *b"A830";
/// NPU binary envelope magic tags matching `drivers/accel/npu-universal/src/engine.rs`.
pub const NPU_MAGIC_AMD_XDNA: [u8; 4] = *b"XDNA";
pub const NPU_MAGIC_APPLE_ANE5: [u8; 4] = *b"ANE5";
pub const NPU_MAGIC_QCOM_MBN0: [u8; 4] = *b"MBN0";

/// Synthetic AMD MEC firmware payload marker (allows explicit `synthetic=true` detection).
pub const SYNTHETIC_FW_MARKER: &[u8; 16] = b"DF-GC1151-MEC-V1";
/// Synthetic marker flag stored in extended `gfx_firmware_header_v1_0` bytes 44..48 (`"SYNT"`).
pub const SYNTHETIC_FW_MAGIC_TAG: u32 = u32::from_le_bytes(*b"SYNT");

/// Apple AGX CDM / USC shader magic matching `drivers/accel/apple-m5-gpu/src/isa.rs`.
pub const M5_SHADER_MAGIC: [u8; 4] = *b"AM5G";
pub const CDM_OP_COMPUTE_LAUNCH: u32 = 0x0000_0001;
pub const CDM_OP_STREAM_TERMINATE: u32 = 0x0000_0005;
pub const CDM_OP_BARRIER: u32 = 0x0000_0006;
pub const CDM_MODE_SIMD32_COHERENT: u32 = (1 << 0) | (1 << 4);
pub const M5_SIMDGROUP_WIDTH: u16 = 32;

/// Target GPU/NPU ISA architecture family used to select architecture-matched codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoomIsaFamily {
    AmdRdna,
    AmdCdna,
    AppleAgx,
    QualcommAdreno,
    NvidiaMaxwell,
    AmdXdna,
    AppleAne,
    QcomHexagon,
    Generic,
}

impl LoomIsaFamily {
    pub fn from_isa(target_isa: &str) -> Self {
        let low = target_isa.to_ascii_lowercase();
        if low.contains("ane") {
            Self::AppleAne
        } else if low.contains("xdna") || low.contains("aie2") {
            Self::AmdXdna
        } else if low.contains("hexagon") {
            Self::QcomHexagon
        } else if low == "gm20b"
            || low == "sm_53"
            || low == "sm53"
            || low == "tegra-gm20b"
            || low.contains("maxwell")
        {
            Self::NvidiaMaxwell
        } else if low.starts_with("adreno") {
            Self::QualcommAdreno
        } else if low.starts_with("apple-") || low.contains("agx") {
            Self::AppleAgx
        } else if low.starts_with("gfx9") {
            Self::AmdCdna
        } else if low.starts_with("gfx10") || low.starts_with("gfx11") || low.starts_with("gfx12") {
            Self::AmdRdna
        } else {
            Self::Generic
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal `.loom` DSL Parser, AST & OpenCL C / Machine Code Frontend
// ---------------------------------------------------------------------------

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

/// Output of `compile_loom_source()` for a single parsed `@kernel` function.
#[derive(Debug, Clone)]
pub struct CompiledLoomKernel {
    pub name: String,
    pub op_id: u32,
    pub target_isa: String,
    pub isa_family: LoomIsaFamily,
    pub opencl_source: String,
    pub flags: u16,
    pub used_clang: bool,
    pub code_object: Vec<u8>,
}

/// Parses a `.loom` source module (such as `runtime/sdk/loom/dinoforge.loom`) into a typed AST.
pub fn parse_loom_source(src: &str) -> Result<LoomModule> {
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
                .ok_or_else(|| anyhow::anyhow!("expected ';' after module declaration"))?;
            module_name = rest[..semi].trim().to_string();
            cursor = &rest[semi + 1..];
        } else if let Some(rest) = cursor.strip_prefix("extern")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let open = rest
                .find('{')
                .ok_or_else(|| anyhow::anyhow!("expected '{{' in extern block"))?;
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
                    .ok_or_else(|| anyhow::anyhow!("unclosed @kernel(...) attribute"))?;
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
                .ok_or_else(|| anyhow::anyhow!("expected 'fn' after @kernel attribute"))?;
            let open_brace = after_fn
                .find('{')
                .ok_or_else(|| anyhow::anyhow!("expected '{{' starting @kernel function body"))?;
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

fn extract_brace_block(s: &str) -> Result<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        bail!("expected '{{'");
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
    bail!("unclosed '{{' block in .loom source")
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

fn parse_extern_fn_decl(decl: &str) -> Result<Option<LoomExternFn>> {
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

fn parse_fn_signature(sig: &str) -> Result<(String, Vec<LoomParam>, Option<String>)> {
    let lparen = sig
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("missing '(' in function signature: {sig}"))?;
    let rparen = sig
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("missing ')' in function signature: {sig}"))?;
    if rparen < lparen {
        bail!("malformed parameter list in signature: {sig}");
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
            let (pname, pty) = p
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("expected 'name: type' in param '{p}'"))?;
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

fn parse_loom_stmts(mut s: &str) -> Result<Vec<LoomStmt>> {
    let mut stmts = Vec::new();
    while !s.trim().is_empty() {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("let")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let semi = rest
                .find(';')
                .ok_or_else(|| anyhow::anyhow!("missing ';' in let statement"))?;
            let decl = rest[..semi].trim();
            let (lhs, rhs) = decl
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("missing '=' in let statement: {decl}"))?;
            let var_name = lhs.trim().trim_start_matches("mut ").trim().to_string();
            stmts.push(LoomStmt::Let {
                name: var_name,
                expr: rhs.trim().to_string(),
            });
            s = &rest[semi + 1..];
        } else if let Some(rest) = s.strip_prefix("if")
            && rest.chars().next().is_some_and(|c| c.is_whitespace() || c == '(')
        {
            let open = rest
                .find('{')
                .ok_or_else(|| anyhow::anyhow!("missing '{{' in if statement"))?;
            let cond = rest[..open].trim().to_string();
            let (inner, after) = extract_brace_block(&rest[open..])?;
            let body = parse_loom_stmts(inner)?;
            stmts.push(LoomStmt::If { cond, body });
            s = after;
        } else {
            let semi = s
                .find(';')
                .ok_or_else(|| anyhow::anyhow!("missing ';' in statement: {s}"))?;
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
        &format!("(__builtin_amdgcn_workgroup_id_x() * {}u + __builtin_amdgcn_workitem_id_x())", wg.0),
    )
    .replace(
        "@loom.global_id_y()",
        &format!("(__builtin_amdgcn_workgroup_id_y() * {}u + __builtin_amdgcn_workitem_id_y())", wg.1),
    )
    .replace(
        "@loom.global_id_z()",
        &format!("(__builtin_amdgcn_workgroup_id_z() * {}u + __builtin_amdgcn_workitem_id_z())", wg.2),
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

fn kernel_op_and_layout(name: &str) -> (u32, (u16, u16, u16), u16, u16) {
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

/// Parses `.loom` DSL source, lowers each `@kernel` function to OpenCL C, compiles via
/// `clang --target=amdgcn-amd-amdhsa` when targeting AMD `gfx*` (if present on host),
/// and emits architecture-matched LOOM v1 code objects (RDNA, CDNA `gfx9*`, or Apple M5 AGX).
pub fn compile_loom_source(src: &str, target_isa: &str) -> Result<Vec<CompiledLoomKernel>> {
    let host_clang = if target_isa.starts_with("gfx") {
        find_amdgcn_clang()
    } else {
        None
    };
    let host_lld = if host_clang.is_some() {
        find_lld()
    } else {
        None
    };
    let work_dir = env::temp_dir().join("dinoforge-loom-compile");
    let _ = fs::create_dir_all(&work_dir);

    compile_loom_source_with_tools(
        src,
        target_isa,
        &work_dir,
        host_clang.as_deref(),
        host_lld.as_deref(),
    )
}

fn compile_loom_source_with_tools(
    src: &str,
    target_isa: &str,
    work_dir: &Path,
    host_clang: Option<&Path>,
    host_lld: Option<&Path>,
) -> Result<Vec<CompiledLoomKernel>> {
    let module = parse_loom_source(src)?;
    if module.kernels.is_empty() {
        bail!("no @kernel functions found in .loom module '{}'", module.name);
    }

    let isa_family = LoomIsaFamily::from_isa(target_isa);
    let mut compiled = Vec::with_capacity(module.kernels.len());

    for kernel in &module.kernels {
        let (op_id, wg, vgpr, sgpr) = kernel_op_and_layout(&kernel.name);
        let opencl_source = lower_kernel_to_opencl(kernel, wg);
        let artifact_name = format!("{}.loom", kernel.name);

        let (payload, flags, used_clang) = if matches!(isa_family, LoomIsaFamily::NvidiaMaxwell) {
            let gm20 = crate::maxwell_sm53::compile_loom_kernel_to_gm20b(&kernel.name, src);
            (gm20.to_bytes(), LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL, false)
        } else if matches!(isa_family, LoomIsaFamily::AmdRdna | LoomIsaFamily::AmdCdna) {
            if let Some(clang_bin) = host_clang {
                match compile_amdgcn_hsaco(
                    clang_bin,
                    host_lld,
                    work_dir,
                    target_isa,
                    &artifact_name,
                    &opencl_source,
                ) {
                    Ok(hsaco) => (hsaco, LOOM_FLAG_PAYLOAD_HSACO, true),
                    Err(_) => {
                        let (p, f) = emit_arch_matched_payload(target_isa, op_id, wg, vgpr);
                        (p, f, false)
                    }
                }
            } else {
                let (p, f) = emit_arch_matched_payload(target_isa, op_id, wg, vgpr);
                (p, f, false)
            }
        } else {
            let (p, f) = emit_arch_matched_payload(target_isa, op_id, wg, vgpr);
            (p, f, false)
        };

        let code_object = build_loom_code_object(
            target_isa, op_id, wg, vgpr, sgpr, flags, &payload,
        );
        LoomCodeObjectHeader::parse(&code_object).with_context(|| {
            format!("internal LOOM v1 verification failed for kernel '{}'", kernel.name)
        })?;

        compiled.push(CompiledLoomKernel {
            name: kernel.name.clone(),
            op_id,
            target_isa: target_isa.to_string(),
            isa_family,
            opencl_source,
            flags,
            used_clang,
            code_object,
        });
    }

    Ok(compiled)
}

/// Built-in `.loom` DSL source for core DinoForgeOS GPU compute kernels (`vec_add`, `compositor_fill`).
pub const BUILTIN_CORE_LOOM_SRC: &str = r#"
module dinoforge.core_kernels;

@kernel(targets = ["gfx908", "gfx90a", "gfx942", "gfx950", "gfx1010", "gfx1030", "gfx1100", "gfx1151", "gfx1201", "apple-m5-max-gpu", "adreno_810", "adreno_830", "gm20b", "amd-xdna2", "apple-ane", "qcom-hexagon-v79"])
fn vec_add(a: global *const u32, b: global *const u32, out: global *mut u32, len: u32) {
    let tid = @loom.global_id_x();
    if tid < len {
        out[tid] = a[tid] + b[tid];
    }
}

@kernel(targets = ["gfx908", "gfx90a", "gfx942", "gfx950", "gfx1010", "gfx1030", "gfx1100", "gfx1151", "gfx1201", "apple-m5-max-gpu", "adreno_810", "adreno_830", "gm20b", "amd-xdna2", "apple-ane", "qcom-hexagon-v79"])
fn compositor_fill(fb: global *mut u32, stride_px: u32, width: u32, height: u32, rgba: u32) {
    let x = @loom.global_id_x();
    let y = @loom.global_id_y();
    if x < width && y < height {
        fb[y * stride_px + x] = rgba;
    }
}
"#;

/// Exact 32-byte Linux `struct common_firmware_header` (`drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonFirmwareHeader {
    pub size_bytes: u32,
    pub header_size_bytes: u32,
    pub header_version_major: u16,
    pub header_version_minor: u16,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode_size_bytes: u32,
    pub ucode_array_offset_bytes: u32,
    pub crc32: u32,
}

const _: () = assert!(std::mem::size_of::<CommonFirmwareHeader>() == 32);

impl CommonFirmwareHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 {
            bail!(
                "amdgpu firmware blob too small ({} bytes < 32-byte common_firmware_header)",
                bytes.len()
            );
        }
        let hdr = Self {
            size_bytes: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            header_size_bytes: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            header_version_major: u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
            header_version_minor: u16::from_le_bytes(bytes[10..12].try_into().unwrap()),
            ip_version_major: u16::from_le_bytes(bytes[12..14].try_into().unwrap()),
            ip_version_minor: u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
            ucode_version: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            ucode_size_bytes: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            ucode_array_offset_bytes: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            crc32: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        };

        if hdr.size_bytes < 32 || (hdr.size_bytes as usize) > bytes.len() {
            bail!(
                "invalid common_firmware_header.size_bytes={} (blob len={})",
                hdr.size_bytes,
                bytes.len()
            );
        }
        if hdr.header_size_bytes < 32 || hdr.header_size_bytes > hdr.size_bytes {
            bail!(
                "invalid common_firmware_header.header_size_bytes={} (size_bytes={})",
                hdr.header_size_bytes,
                hdr.size_bytes
            );
        }
        if hdr.ucode_array_offset_bytes < 32 || (hdr.ucode_array_offset_bytes as usize) > bytes.len()
        {
            bail!(
                "invalid common_firmware_header.ucode_array_offset_bytes={} (blob len={})",
                hdr.ucode_array_offset_bytes,
                bytes.len()
            );
        }
        let ucode_end = (hdr.ucode_array_offset_bytes as u64) + (hdr.ucode_size_bytes as u64);
        if ucode_end > bytes.len() as u64 {
            bail!(
                "common_firmware_header ucode range ({}..{}) exceeds blob len {}",
                hdr.ucode_array_offset_bytes,
                ucode_end,
                bytes.len()
            );
        }
        if hdr.header_version_major == 0 {
            bail!("invalid common_firmware_header.header_version_major=0");
        }
        Ok(hdr)
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[4..8].copy_from_slice(&self.header_size_bytes.to_le_bytes());
        out[8..10].copy_from_slice(&self.header_version_major.to_le_bytes());
        out[10..12].copy_from_slice(&self.header_version_minor.to_le_bytes());
        out[12..14].copy_from_slice(&self.ip_version_major.to_le_bytes());
        out[14..16].copy_from_slice(&self.ip_version_minor.to_le_bytes());
        out[16..20].copy_from_slice(&self.ucode_version.to_le_bytes());
        out[20..24].copy_from_slice(&self.ucode_size_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.ucode_array_offset_bytes.to_le_bytes());
        out[28..32].copy_from_slice(&self.crc32.to_le_bytes());
        out
    }
}

/// Exact 64-byte `#[repr(C)]` header for DinoForgeOS Loom v1 GPU Code Object (`.loom`) binaries.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoomCodeObjectHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub target_isa: [u8; 16],
    pub op_id: u32,
    pub workgroup_x: u16,
    pub workgroup_y: u16,
    pub workgroup_z: u16,
    pub vgpr_count: u16,
    pub sgpr_count: u16,
    pub flags: u16,
    pub code_size: u32,
    pub crc32c: u32,
    pub reserved: [u8; 16],
}

const _: () = assert!(std::mem::size_of::<LoomCodeObjectHeader>() == 64);

impl LoomCodeObjectHeader {
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.magic);
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..24].copy_from_slice(&self.target_isa);
        out[24..28].copy_from_slice(&self.op_id.to_le_bytes());
        out[28..30].copy_from_slice(&self.workgroup_x.to_le_bytes());
        out[30..32].copy_from_slice(&self.workgroup_y.to_le_bytes());
        out[32..34].copy_from_slice(&self.workgroup_z.to_le_bytes());
        out[34..36].copy_from_slice(&self.vgpr_count.to_le_bytes());
        out[36..38].copy_from_slice(&self.sgpr_count.to_le_bytes());
        out[38..40].copy_from_slice(&self.flags.to_le_bytes());
        out[40..44].copy_from_slice(&self.code_size.to_le_bytes());
        out[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        out[48..64].copy_from_slice(&self.reserved);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 64 {
            bail!("LOOM code object too small ({} < 64 bytes)", bytes.len());
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != LOOM_MAGIC {
            bail!("invalid LOOM magic {:?}", magic);
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != LOOM_VERSION {
            bail!("unsupported LOOM version {version}");
        }
        let target_isa: [u8; 16] = bytes[8..24].try_into().unwrap();
        let op_id = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let workgroup_x = u16::from_le_bytes(bytes[28..30].try_into().unwrap());
        let workgroup_y = u16::from_le_bytes(bytes[30..32].try_into().unwrap());
        let workgroup_z = u16::from_le_bytes(bytes[32..34].try_into().unwrap());
        let vgpr_count = u16::from_le_bytes(bytes[34..36].try_into().unwrap());
        let sgpr_count = u16::from_le_bytes(bytes[36..38].try_into().unwrap());
        let flags = u16::from_le_bytes(bytes[38..40].try_into().unwrap());
        let code_size = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
        let crc32c = u32::from_le_bytes(bytes[44..48].try_into().unwrap());
        let reserved: [u8; 16] = bytes[48..64].try_into().unwrap();

        let payload = bytes
            .get(64..64 + code_size as usize)
            .ok_or_else(|| anyhow::anyhow!("LOOM code_size={code_size} exceeds buffer"))?;
        let computed = crc32c_sw(payload);
        if computed != crc32c {
            bail!(
                "LOOM payload CRC32C mismatch (header={crc32c:#010x}, computed={computed:#010x})"
            );
        }

        Ok(Self {
            magic,
            version,
            target_isa,
            op_id,
            workgroup_x,
            workgroup_y,
            workgroup_z,
            vgpr_count,
            sgpr_count,
            flags,
            code_size,
            crc32c,
            reserved,
        })
    }
}

/// Summary of firmware blobs and compiled Loom GPU code objects staged into `BINFS.PACK`.
#[derive(Debug, Clone)]
pub struct LoomStageReport {
    pub gpu_artifacts_compiled: usize,
    pub amdgpu_firmware_staged: usize,
    pub used_synthetic_firmware: bool,
    pub used_host_amdgcn_clang: bool,
    pub target_isas: Vec<String>,
}

/// Discovers/validates AMD GPU firmware blobs and compiles install-time Loom GPU compute
/// code objects from `.loom` DSL sources, appending all staged files directly into `pack_entries`.
pub fn stage_gpu_firmware_and_loom_artifacts(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
    pack_entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<LoomStageReport> {
    let has_amd_gpu_driver = manifest.drivers.fixed.iter().any(|d| {
        d.driver.starts_with("amdgpu") || d.driver == "rocjitsu-sim"
    });
    let has_amd_loom_target = manifest
        .loom
        .targets
        .iter()
        .any(|t| t.kind == "gpu" && t.isa.starts_with("gfx"));

    let mut report = LoomStageReport {
        gpu_artifacts_compiled: 0,
        amdgpu_firmware_staged: 0,
        used_synthetic_firmware: false,
        used_host_amdgcn_clang: false,
        target_isas: Vec::new(),
    };

    // 1. Discover & stage real Linux `amdgpu` firmware blobs (`/firmware/amdgpu/*.bin`)
    if manifest.loom.enabled && (has_amd_gpu_driver || has_amd_loom_target)
        || has_amd_gpu_driver
    {
        let (fw_entries, synthetic) = discover_or_synthesize_amdgpu_firmware(repo_root)?;
        report.amdgpu_firmware_staged = fw_entries.len();
        report.used_synthetic_firmware = synthetic;
        pack_entries.extend(fw_entries);
    }

    // 2. Compile & stage install-time Loom GPU + NPU code objects (`/sys/loom/<accel>/*.loom`)
    if manifest.loom.enabled {
        let mut accel_targets: Vec<(String, String)> = manifest
            .loom
            .targets
            .iter()
            .filter(|t| t.kind == "gpu" || t.kind == "npu")
            .map(|t| (t.name.clone(), t.isa.clone()))
            .collect();

        if accel_targets.is_empty() {
            accel_targets.push(("gpu0".to_string(), "gfx1151".to_string()));
        }

        let loom_out_dir = out_dir.join("loom-gpu");
        fs::create_dir_all(&loom_out_dir)?;

        let host_clang = find_amdgcn_clang();
        let host_lld = find_lld();

        for (target_name, target_isa) in &accel_targets {
            report.target_isas.push(target_isa.clone());

            let compiled = compile_loom_source_with_tools(
                BUILTIN_CORE_LOOM_SRC,
                target_isa,
                &loom_out_dir,
                host_clang.as_deref(),
                host_lld.as_deref(),
            )?;

            for art in compiled {
                if art.used_clang {
                    report.used_host_amdgcn_clang = true;
                }
                let filename = match art.name.as_str() {
                    "vec_add" => "vec_add.loom",
                    "compositor_fill" => "compositor.loom",
                    other => {
                        let dino_path = format!("sys/loom/{target_name}/{other}.loom");
                        if dino_path.len() <= DINOFS_MAX_NAME_LEN {
                            pack_entries.push((dino_path, art.code_object));
                            report.gpu_artifacts_compiled += 1;
                        }
                        continue;
                    }
                };
                let dino_path = format!("sys/loom/{target_name}/{filename}");
                if dino_path.len() <= DINOFS_MAX_NAME_LEN {
                    pack_entries.push((dino_path, art.code_object));
                    report.gpu_artifacts_compiled += 1;
                }
            }
        }
    }

    if report.gpu_artifacts_compiled > 0 || report.amdgpu_firmware_staged > 0 {
        let isa_summary = if report.target_isas.is_empty() {
            "none".to_string()
        } else {
            report.target_isas.join(",")
        };
        let backend_note = if report.used_host_amdgcn_clang {
            "amdgcn-hsaco"
        } else {
            "loom-isa"
        };
        let fw_note = if report.used_synthetic_firmware {
            "synthetic=true"
        } else {
            "synthetic=false"
        };
        println!(
            "[forge/loom] Compiled {} GPU artifact(s) ({backend_note}) for target={isa_summary} + staged {} amdgpu firmware blob(s) ({fw_note})",
            report.gpu_artifacts_compiled, report.amdgpu_firmware_staged
        );
    }

    Ok(report)
}

/// Searches `<repo_root>/firmware/amdgpu/`, `$DINOFORGE_AMD_FW_DIR`, and `/lib/firmware/amdgpu/`
/// for valid Linux `amdgpu` firmware `.bin` files. Falls back to generating a valid 256-byte
/// `common_firmware_header`-compliant synthetic test blob `firmware/amdgpu/gc_11_5_1_mec.bin`
/// tagged with `synthetic=true` when no real host blobs are present.
pub fn discover_or_synthesize_amdgpu_firmware(
    repo_root: &Path,
) -> Result<(Vec<(String, Vec<u8>)>, bool)> {
    let mut search_dirs: Vec<(PathBuf, bool)> = vec![(repo_root.join("firmware/amdgpu"), false)];
    if let Ok(env_dir) = env::var("DINOFORGE_AMD_FW_DIR")
        && !env_dir.trim().is_empty()
    {
        search_dirs.push((PathBuf::from(env_dir), false));
    }
    search_dirs.push((PathBuf::from("/lib/firmware/amdgpu"), true));

    let entries = discover_amdgpu_firmware_in_dirs(&search_dirs)?;
    if !entries.is_empty() {
        return Ok((entries, false));
    }

    let synthetic_blob = synthesize_gc_11_5_1_mec_firmware();
    CommonFirmwareHeader::parse(&synthetic_blob)
        .context("synthetic gc_11_5_1_mec.bin failed common_firmware_header verification")?;
    Ok((
        vec![("firmware/amdgpu/gc_11_5_1_mec.bin".to_string(), synthetic_blob)],
        true,
    ))
}

/// Scans `(dir, filter_system_prefixes)` pairs in priority order, deduplicating by filename.
fn discover_amdgpu_firmware_in_dirs(
    search_dirs: &[(PathBuf, bool)],
) -> Result<Vec<(String, Vec<u8>)>> {
    const SYSTEM_AMD_PREFIXES: &[&str] = &[
        // RDNA 1 / 2 / 3 / 3.5 / 4
        "navi10_",
        "sienna_cichlid_",
        "gc_11_0_",
        "gc_11_5_",
        "gc_12_0_",
        "sdma_6_",
        "sdma_7_",
        "dcn_3_5_",
        "dcn_4_0_",
        // CDNA 1 / 2 / 3 / 4 (MI100 / MI210 / MI250X / MI300A / MI300X / MI350X)
        "arcturus_",
        "aldebaran_",
        "gc_9_4_",
        "gc_9_5_",
        "sdma_4_4_",
        "psp_13_0_",
        "psp_14_0_",
    ];

    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (dir, is_system_dir) in search_dirs {
        let Ok(read_dir) = fs::read_dir(dir) else {
            continue;
        };

        let mut candidates: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "bin"))
            .collect();
        candidates.sort();

        for path in candidates {
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if *is_system_dir {
                if staged.len() >= MAX_SYSTEM_FW_BLOBS {
                    break;
                }
                if !SYSTEM_AMD_PREFIXES
                    .iter()
                    .any(|prefix| file_name.starts_with(prefix))
                {
                    continue;
                }
            }

            let dino_path = format!("firmware/amdgpu/{file_name}");
            if dino_path.len() > DINOFS_MAX_NAME_LEN || staged.contains_key(&dino_path) {
                continue;
            }

            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if CommonFirmwareHeader::parse(&bytes).is_ok() {
                staged.insert(dino_path, bytes);
            }
        }
    }

    Ok(staged.into_iter().collect())
}

/// Synthesizes a valid 256-byte Linux `common_firmware_header`-compliant AMD GC 11.5.1 MEC
/// microcode test blob (header version 1.0, IP 11.5, valid IEEE 802.3 CRC32 over ucode payload
/// matching `drv-amdgpu::firmware::ParsedAmdFw::verify_crc32()`, and explicitly tagged synthetic)
/// when real `firmware/amdgpu/` blobs aren't present on disk.
pub fn synthesize_gc_11_5_1_mec_firmware() -> Vec<u8> {
    const TOTAL_SIZE: usize = 256;
    const HEADER_SIZE: usize = 64; // 32B common_firmware_header + 32B gfx_firmware_header_v1_0 ext
    const UCODE_OFFSET: usize = 64;
    const UCODE_SIZE: usize = TOTAL_SIZE - UCODE_OFFSET; // 192 bytes

    let mut blob = vec![0u8; TOTAL_SIZE];

    // Fill extended gfx_firmware_header_v1_0 (bytes 32..64): feature_version + jt_offset/jt_size + synthetic tag
    blob[32..36].copy_from_slice(&0x0000_0028u32.to_le_bytes()); // ucode_feature_version
    blob[36..40].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // jt_offset
    blob[40..44].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // jt_size
    blob[44..48].copy_from_slice(&SYNTHETIC_FW_MAGIC_TAG.to_le_bytes()); // explicit synthetic=true tag

    // Deterministic synthetic MEC ucode payload (bytes 64..256): tagged header + NOP/ENDPGM dwords
    let payload = &mut blob[UCODE_OFFSET..TOTAL_SIZE];
    payload[0..16].copy_from_slice(SYNTHETIC_FW_MARKER);
    for (i, chunk) in payload[16..].chunks_exact_mut(4).enumerate() {
        let word: u32 = if i + 1 == (UCODE_SIZE - 16) / 4 {
            0xBFB0_0000 // GFX11 s_endpgm
        } else {
            0xBF80_0000 | ((i as u32) & 0xFFFF) // GFX11 s_nop
        };
        chunk.copy_from_slice(&word.to_le_bytes());
    }

    let crc = crc32_ieee(&blob[UCODE_OFFSET..UCODE_OFFSET + UCODE_SIZE]);
    let hdr = CommonFirmwareHeader {
        size_bytes: TOTAL_SIZE as u32,
        header_size_bytes: HEADER_SIZE as u32,
        header_version_major: 1,
        header_version_minor: 0,
        ip_version_major: 11,
        ip_version_minor: 5,
        ucode_version: 0x0001_0501,
        ucode_size_bytes: UCODE_SIZE as u32,
        ucode_array_offset_bytes: UCODE_OFFSET as u32,
        crc32: crc,
    };
    blob[0..32].copy_from_slice(&hdr.to_le_bytes());
    blob
}

/// Returns `true` if `blob` is a synthetic test firmware generated by `forge/builder`.
pub fn is_synthetic_amdgpu_firmware(blob: &[u8]) -> bool {
    if blob.len() < 80 {
        return false;
    }
    let tag = u32::from_le_bytes(blob[44..48].try_into().unwrap());
    tag == SYNTHETIC_FW_MAGIC_TAG && &blob[64..80] == SYNTHETIC_FW_MARKER
}

/// Packs a `LoomCodeObjectHeader` + shader payload into a complete `.loom` binary.
pub fn build_loom_code_object(
    target_isa: &str,
    op_id: u32,
    workgroup: (u16, u16, u16),
    vgpr_count: u16,
    sgpr_count: u16,
    flags: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut isa_buf = [0u8; 16];
    let isa_bytes = target_isa.as_bytes();
    let copy_len = isa_bytes.len().min(isa_buf.len() - 1);
    isa_buf[..copy_len].copy_from_slice(&isa_bytes[..copy_len]);

    let hdr = LoomCodeObjectHeader {
        magic: LOOM_MAGIC,
        version: LOOM_VERSION,
        target_isa: isa_buf,
        op_id,
        workgroup_x: workgroup.0,
        workgroup_y: workgroup.1,
        workgroup_z: workgroup.2,
        vgpr_count,
        sgpr_count,
        flags,
        code_size: payload.len() as u32,
        crc32c: crc32c_sw(payload),
        reserved: [0u8; 16],
    };

    let mut out = Vec::with_capacity(64 + payload.len());
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Emits architecture-matched native machine code / command stream / NPU binary envelope + flags.
fn emit_arch_matched_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> (Vec<u8>, u16) {
    match LoomIsaFamily::from_isa(target_isa) {
        LoomIsaFamily::AppleAgx => (
            emit_apple_agx_cdm_usc_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_AGX_CDM,
        ),
        LoomIsaFamily::QualcommAdreno => (
            emit_adreno_a8xx_code_object_payload(target_isa, op_id, wg, vgpr_count),
            LOOM_FLAG_PAYLOAD_ADRENO_A8XX,
        ),
        LoomIsaFamily::NvidiaMaxwell => {
            let kname = match op_id {
                LOOM_OP_VEC_ADD_U32 => "vec_add",
                LOOM_OP_FILL_RGBA => "compositor_fill",
                LOOM_OP_SAXPY_F32 => "saxpy",
                _ => "generic",
            };
            (
                crate::maxwell_sm53::compile_loom_kernel_to_gm20b(kname, "").to_bytes(),
                LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL,
            )
        }
        LoomIsaFamily::AmdXdna => (
            emit_npu_envelope_payload(NPU_MAGIC_AMD_XDNA, 2, 0, 32, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_XDNA_AIE2P,
        ),
        LoomIsaFamily::AppleAne => (
            emit_npu_envelope_payload(NPU_MAGIC_APPLE_ANE5, 5, 0, 16, target_isa, op_id, wg),
            LOOM_FLAG_PAYLOAD_APPLE_ANE,
        ),
        LoomIsaFamily::QcomHexagon => {
            let hvx_threads = if target_isa.to_ascii_lowercase().contains("v79") {
                6
            } else {
                4
            };
            (
                emit_npu_envelope_payload(
                    NPU_MAGIC_QCOM_MBN0,
                    79,
                    0,
                    hvx_threads,
                    target_isa,
                    op_id,
                    wg,
                ),
                LOOM_FLAG_PAYLOAD_QCOM_HEXAGON,
            )
        }
        LoomIsaFamily::AmdCdna => (
            emit_cdna_gfx9_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_CDNA_ISA,
        ),
        LoomIsaFamily::AmdRdna | LoomIsaFamily::Generic => (
            emit_rdna_gfx11_isa_payload(target_isa, op_id),
            LOOM_FLAG_PAYLOAD_ISA,
        ),
    }
}

/// Emits a validated Qualcomm Adreno 810 (`A810`) or Adreno 830 (`A830`) compute shader code
/// object matching `drivers/accel/adreno810/src/code_object.rs` (64B header + 64B kernel
/// descriptor + 64-byte aligned IR3/Gen8 64-bit instructions + IEEE 802.3 CRC32).
fn emit_adreno_a8xx_code_object_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    vgpr_count: u16,
) -> Vec<u8> {
    let is_a830 = target_isa.to_ascii_lowercase().contains("830");
    let magic = if is_a830 {
        ADRENO_A830_MAGIC
    } else {
        ADRENO_A810_MAGIC
    };
    let arch_id: u32 = if is_a830 { 0x0830 } else { 0x0810 };
    let alu_count: u16 = if is_a830 { 1536 } else { 256 };
    let wave_size: u16 = if is_a830 { 128 } else { 64 };
    let kernel_name: &[u8] = match op_id {
        LOOM_OP_VEC_ADD_U32 => b"vec_add",
        LOOM_OP_FILL_RGBA => b"compositor_fill",
        LOOM_OP_SAXPY_F32 => b"saxpy",
        _ => b"loom_kernel",
    };

    // 64-bit Adreno Gen8/IR3 shader instruction stream ending in IR3 `end`
    let insts: &[u64] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xC020_0000_0000_0001, // ldg.u32 r0.x, g[c0.x + r1.x]
            0xC020_0000_0000_0002, // ldg.u32 r0.y, g[c2.x + r1.x]
            0x4004_0000_0000_0003, // add.u r0.z, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.u32 g[c4.x + r1.x], r0.z
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_FILL_RGBA => &[
            0x4008_0000_0000_0001, // mad.u32 r0.x, r1.y, c2.x, r1.x
            0xC060_0000_0000_0002, // stg.u32 g[c0.x + r0.x], c4.x
            0x0300_0000_0000_0000, // end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xC020_0000_0000_0001, // ldg.f32 r0.x, g[c2.x + r1.x]
            0xC020_0000_0000_0002, // ldg.f32 r0.y, g[c4.x + r1.x]
            0x6004_0000_0000_0003, // mad.f32 r0.y, c1.x, r0.x, r0.y
            0xC060_0000_0000_0004, // stg.f32 g[c4.x + r1.x], r0.y
            0x0300_0000_0000_0000, // end
        ],
        _ => &[
            0x0000_0000_0000_0000, // nop
            0x0300_0000_0000_0000, // end
        ],
    };

    const HEADER_SIZE: usize = 64;
    const DESC_SIZE: usize = 64;
    const TEXT_OFFSET: usize = HEADER_SIZE + DESC_SIZE; // 128 (64-byte aligned)
    let text_size = insts.len() * 8;
    let total_size = TEXT_OFFSET + text_size;

    let mut buf = vec![0u8; total_size];

    // 1. 64-byte A810/A830 Code Object Header
    buf[0x00..0x04].copy_from_slice(&magic);
    buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes()); // version_major
    buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // version_minor
    buf[0x08..0x0C].copy_from_slice(&arch_id.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes()); // flags
    buf[0x10..0x14].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // kernel_desc_count
    buf[0x18..0x1C].copy_from_slice(&(TEXT_OFFSET as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(total_size as u32).to_le_bytes());
    // 0x24..0x28 checksum_crc32 filled after full image assembly
    buf[0x28..0x2A].copy_from_slice(&alu_count.to_le_bytes());
    buf[0x2A..0x2C].copy_from_slice(&48u16.to_le_bytes()); // max_full_regs
    buf[0x2C..0x30].copy_from_slice(&32768u32.to_le_bytes()); // slm_capacity_bytes

    // 2. 64-byte A810KernelDescriptor at offset 64
    let d = &mut buf[HEADER_SIZE..HEADER_SIZE + DESC_SIZE];
    let nlen = kernel_name.len().min(23);
    d[0..nlen].copy_from_slice(&kernel_name[..nlen]);
    d[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // entry_offset
    d[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes()); // code_size
    d[0x20..0x22].copy_from_slice(&wg.0.to_le_bytes());
    d[0x22..0x24].copy_from_slice(&wg.1.to_le_bytes());
    d[0x24..0x26].copy_from_slice(&wg.2.to_le_bytes());
    d[0x26..0x28].copy_from_slice(&wave_size.to_le_bytes());
    let full_regs = vgpr_count.clamp(4, 48) as u8;
    d[0x28] = full_regs; // full_reg_count
    d[0x29] = 4; // half_reg_count
    d[0x2A..0x2C].copy_from_slice(&8u16.to_le_bytes()); // const_reg_count
    d[0x2C..0x30].copy_from_slice(&0u32.to_le_bytes()); // local_mem_bytes
    d[0x30..0x32].copy_from_slice(&2u16.to_le_bytes()); // branch_stack
    d[0x32..0x34].copy_from_slice(&4u16.to_le_bytes()); // kernarg_count
    d[0x34..0x38].copy_from_slice(&((full_regs as u32) | (1 << 20)).to_le_bytes()); // sp_cs_ctrl_reg0
    d[0x38..0x3C].copy_from_slice(&(insts.len() as u32).to_le_bytes()); // sp_cs_instrlen
    d[0x3C..0x40].copy_from_slice(&1u32.to_le_bytes()); // flags

    // 3. Shader text section at offset 128
    for (i, &inst) in insts.iter().enumerate() {
        let off = TEXT_OFFSET + i * 8;
        buf[off..off + 8].copy_from_slice(&inst.to_le_bytes());
    }

    // 4. IEEE 802.3 CRC32 over entire code object (with 0x24..0x28 zeroed)
    let crc = crc32_ieee(&buf);
    buf[0x24..0x28].copy_from_slice(&crc.to_le_bytes());
    buf
}

/// Emits a 32-byte-header-compliant NPU binary envelope matching
/// `drivers/accel/npu-universal/src/engine.rs::validate_firmware_header`:
/// - `XDNA` for AMD XDNA 2 AIE2P (`amd-xdna2`, 32 tiles)
/// - `ANE5` for Apple M5 Max 16-Core Neural Engine (`apple-ane`)
/// - `MBN0` for Qualcomm Hexagon v79/v73 NSP (`qcom-hexagon-v79`, `qcom-hexagon-v73`)
fn emit_npu_envelope_payload(
    magic: [u8; 4],
    version_major: u16,
    version_minor: u16,
    tile_or_core_count: u32,
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
) -> Vec<u8> {
    let micro_ops: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0xA1E0_0001, // dma.load_tile A
            0xA1E0_0002, // dma.load_tile B
            0xA1E1_0003, // vec.add.u32 OUT, A, B
            0xA1E2_0004, // dma.store_tile OUT
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_FILL_RGBA => &[
            0xA1E0_0010, // vec.splat.u32 TILE, RGBA
            0xA1E2_0011, // dma.store_2d FB, TILE
            0xA1EF_0000, // npu.fence_end
        ],
        LOOM_OP_SAXPY_F32 => &[
            0xA1E0_0020, // dma.load_tile X
            0xA1E0_0021, // dma.load_tile Y
            0xA1E1_0022, // mac.f32 Y, ALPHA, X, Y
            0xA1E2_0023, // dma.store_tile Y
            0xA1EF_0000, // npu.fence_end
        ],
        _ => &[0xA1EF_0000],
    };

    const HDR_LEN: usize = 32;
    let mut body = Vec::with_capacity(micro_ops.len() * 4 + 28);
    for &w in micro_ops {
        body.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut body, target_isa, op_id);

    let total_size = (HDR_LEN + body.len()) as u32;
    let body_crc = crc32_ieee(&body);
    let wg_packed = ((wg.0 as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&magic); // 0x00..0x04
    out.extend_from_slice(&version_major.to_le_bytes()); // 0x04..0x06
    out.extend_from_slice(&version_minor.to_le_bytes()); // 0x06..0x08
    out.extend_from_slice(&total_size.to_le_bytes()); // 0x08..0x0C image_size_bytes
    out.extend_from_slice(&(HDR_LEN as u32).to_le_bytes()); // 0x0C..0x10 entry_offset
    out.extend_from_slice(&op_id.to_le_bytes()); // 0x10..0x14
    out.extend_from_slice(&tile_or_core_count.to_le_bytes()); // 0x14..0x18
    out.extend_from_slice(&wg_packed.to_le_bytes()); // 0x18..0x1C
    out.extend_from_slice(&body_crc.to_le_bytes()); // 0x1C..0x20
    out.extend_from_slice(&body);
    out
}

/// Emits architecture-matched shader payload bytes for ANY supported Loom target ISA:
/// - RDNA (`gfx10*`/`gfx11*`/`gfx12*`): RDNA machine words (`s_endpgm = 0xBFB0_0000`)
/// - CDNA (`gfx908`/`gfx90a`/`gfx942`/`gfx950`): authentic CDNA GFX9 words (`s_endpgm = 0xBF81_0000`)
/// - Apple Silicon (`apple-m5-max-gpu`/`apple-agx-*`): `AM5G` header + 128B `AgxCdmCommandStream` + AGX USC bytecode
pub fn emit_loom_isa_shader_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
    emit_arch_matched_payload(target_isa, op_id, (64, 1, 1), 12).0
}

fn emit_rdna_gfx11_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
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
fn emit_cdna_gfx9_isa_payload(target_isa: &str, op_id: u32) -> Vec<u8> {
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

/// Emits an Apple Silicon AGX (`apple-m5-max-gpu`) native payload consisting of:
/// 1. 24-byte `M5ShaderHeader` (`AM5G` magic, ISA v5, 32-wide SIMDgroup)
/// 2. 128-byte `AgxCdmCommandStream` (`CDM_OP_COMPUTE_LAUNCH`, `AgxUscShaderDescriptor`,
///    `CDM_OP_BARRIER`, `CDM_OP_STREAM_TERMINATE`) matching `drivers/accel/apple-m5-gpu/src/isa.rs`
/// 3. Native Apple AGX Unified Shader Core (USC) bytecode stream ending in AGX `stop` (`0x0000_0088`)
/// 4. Compact `LOOMIR01` trailer.
fn emit_apple_agx_cdm_usc_payload(
    target_isa: &str,
    op_id: u32,
    wg: (u16, u16, u16),
    register_count: u16,
) -> Vec<u8> {
    // AGX USC bytecode words (distinct from AMDGPU RDNA/CDNA encodings!)
    let usc_words: &[u32] = match op_id {
        LOOM_OP_VEC_ADD_U32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (thread_position_in_grid.x)
            0x0501_0040, // agx.device_load.i32 r1, u0_u1, r0, lsl #2 (a[tid])
            0x0502_0042, // agx.device_load.i32 r2, u2_u3, r0, lsl #2 (b[tid])
            0x3800_0000, // agx.wait 0
            0x0E03_0201, // agx.iadd r3, r1, r2
            0x4503_0044, // agx.device_store.i32 r3, u4_u5, r0, lsl #2 (out[tid])
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_FILL_RGBA => &[
            0x7200_0002, // agx.get_sr r0, sr80 (grid.x)
            0x7201_0003, // agx.get_sr r1, sr81 (grid.y)
            0x0E02_0100, // agx.imad r2, r1, u2, r0 (y * stride + x)
            0x4504_0040, // agx.device_store.i32 u4, u0_u1, r2, lsl #2 (fb[idx] = rgba)
            0x0000_0088, // agx.stop
        ],
        LOOM_OP_SAXPY_F32 => &[
            0x7200_0002, // agx.get_sr r0, sr80 (tid)
            0x0501_0042, // agx.device_load.f32 r1, u2_u3, r0, lsl #2 (x[tid])
            0x0502_0044, // agx.device_load.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x3800_0000, // agx.wait 0
            0x3602_0101, // agx.ffma.f32 r2, u1, r1, r2 (alpha * x + y)
            0x4502_0044, // agx.device_store.f32 r2, u4_u5, r0, lsl #2 (y[tid])
            0x0000_0088, // agx.stop
        ],
        _ => &[
            0x0000_0088, // agx.stop
        ],
    };

    let usc_code_bytes = (usc_words.len() * 4) as u32;
    let entry_offset = 24u32 + 128u32; // M5ShaderHeader (24B) + AgxCdmCommandStream (128B)

    let mut payload = Vec::with_capacity(entry_offset as usize + usc_code_bytes as usize + 28);

    // 1. 24-byte M5ShaderHeader
    payload.extend_from_slice(&M5_SHADER_MAGIC);
    payload.extend_from_slice(&5u16.to_le_bytes()); // isa_version = G17 / M5
    payload.extend_from_slice(&register_count.max(16).to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // threadgroup_mem_bytes
    payload.extend_from_slice(&usc_code_bytes.to_le_bytes());
    payload.extend_from_slice(&entry_offset.to_le_bytes());
    payload.extend_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());

    // 2. 128-byte AgxCdmCommandStream (matches drivers/accel/apple-m5-gpu/src/isa.rs layout)
    let mut cdm = [0u8; 128];
    let wg_x = (wg.0.min(M5_SIMDGROUP_WIDTH * 2)).max(1);
    let packed_wg = ((wg_x as u32) & 0x3FF)
        | (((wg.1 as u32) & 0x3FF) << 10)
        | (((wg.2 as u32) & 0x3FF) << 20);
    // AgxCdmHeader (0..16)
    cdm[0..4].copy_from_slice(&CDM_OP_COMPUTE_LAUNCH.to_le_bytes());
    cdm[4..8].copy_from_slice(&CDM_MODE_SIMD32_COHERENT.to_le_bytes());
    cdm[8..12].copy_from_slice(&packed_wg.to_le_bytes());
    cdm[12..16].copy_from_slice(&0u32.to_le_bytes());
    // AgxUscShaderDescriptor (16..48)
    cdm[32..36].copy_from_slice(&entry_offset.to_le_bytes());
    cdm[40..42].copy_from_slice(&register_count.max(16).to_le_bytes());
    cdm[42..44].copy_from_slice(&M5_SIMDGROUP_WIDTH.to_le_bytes());
    cdm[44..48].copy_from_slice(&1u32.to_le_bytes());
    // grid_dim (48..60) = [wg_x, wg_y, wg_z]
    cdm[48..52].copy_from_slice(&(wg_x as u32).to_le_bytes());
    cdm[52..56].copy_from_slice(&(wg.1 as u32).to_le_bytes());
    cdm[56..60].copy_from_slice(&(wg.2 as u32).to_le_bytes());
    // threadgroup_dim (64..70)
    cdm[64..66].copy_from_slice(&wg_x.to_le_bytes());
    cdm[66..68].copy_from_slice(&wg.1.to_le_bytes());
    cdm[68..70].copy_from_slice(&wg.2.to_le_bytes());
    // barrier_op (88..92) + terminator_op (92..96)
    cdm[88..92].copy_from_slice(&CDM_OP_BARRIER.to_le_bytes());
    cdm[92..96].copy_from_slice(&CDM_OP_STREAM_TERMINATE.to_le_bytes());
    payload.extend_from_slice(&cdm);

    // 3. Apple AGX USC bytecode
    for &w in usc_words {
        payload.extend_from_slice(&w.to_le_bytes());
    }

    // 4. Compact Loom IR metadata trailer
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}

fn pack_words_with_trailer(words: &[u32], target_isa: &str, op_id: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(words.len() * 4 + 28);
    for &w in words {
        payload.extend_from_slice(&w.to_le_bytes());
    }
    append_loom_trailer(&mut payload, target_isa, op_id);
    payload
}

fn append_loom_trailer(payload: &mut Vec<u8>, target_isa: &str, op_id: u32) {
    payload.extend_from_slice(b"LOOMIR01");
    payload.extend_from_slice(&op_id.to_le_bytes());
    let mut isa_tag = [0u8; 16];
    let b = target_isa.as_bytes();
    isa_tag[..b.len().min(15)].copy_from_slice(&b[..b.len().min(15)]);
    payload.extend_from_slice(&isa_tag);
}

/// Locates a host `clang` binary that supports `--target=amdgcn-amd-amdhsa`.
fn find_amdgcn_clang() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/opt/homebrew/opt/llvm/bin/clang"),
        PathBuf::from("/usr/local/opt/llvm/bin/clang"),
        PathBuf::from("/opt/rocm/llvm/bin/clang"),
        PathBuf::from("clang"),
    ];

    for cand in candidates {
        if cand.is_absolute() && !cand.exists() {
            continue;
        }
        let Ok(mut child) = Command::new(&cand)
            .args([
                "--target=amdgcn-amd-amdhsa",
                "-mcpu=gfx1151",
                "-nogpulib",
                "-x",
                "cl",
                "-fsyntax-only",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"__kernel void _probe(void) {}\n");
        }
        if let Ok(status) = child.wait()
            && status.success()
        {
            return Some(cand);
        }
    }
    None
}

fn find_lld() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/opt/homebrew/opt/llvm/bin/ld.lld"),
        PathBuf::from("/opt/homebrew/bin/ld.lld"),
        PathBuf::from("/usr/local/opt/llvm/bin/ld.lld"),
        PathBuf::from("/opt/rocm/llvm/bin/ld.lld"),
        PathBuf::from("ld.lld"),
    ];
    for cand in candidates {
        if cand.is_absolute() {
            if cand.exists() {
                return Some(cand);
            }
        } else if Command::new(&cand)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(cand);
        }
    }
    None
}

/// Compiles an OpenCL C GPU kernel with `clang --target=amdgcn-amd-amdhsa -mcpu=<isa>`
/// and links into a shared `.hsaco` AMDGPU ELF code object when `ld.lld` is present.
fn compile_amdgcn_hsaco(
    clang_bin: &Path,
    lld_bin: Option<&Path>,
    work_dir: &Path,
    target_isa: &str,
    artifact_name: &str,
    cl_source: &str,
) -> Result<Vec<u8>> {
    let stem = artifact_name.trim_end_matches(".loom");
    let cl_path = work_dir.join(format!("{target_isa}_{stem}.cl"));
    let obj_path = work_dir.join(format!("{target_isa}_{stem}.o"));
    let hsaco_path = work_dir.join(format!("{target_isa}_{stem}.hsaco"));

    fs::write(&cl_path, cl_source)?;

    let status = Command::new(clang_bin)
        .args([
            "--target=amdgcn-amd-amdhsa",
            &format!("-mcpu={target_isa}"),
            "-nogpulib",
            "-O2",
            "-x",
            "cl",
            "-c",
        ])
        .arg(&cl_path)
        .arg("-o")
        .arg(&obj_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("failed to invoke {}", clang_bin.display()))?;

    if !status.success() {
        bail!("clang amdgcn compilation failed for {target_isa}/{stem}");
    }

    if let Some(lld) = lld_bin {
        let link_status = Command::new(lld)
            .arg("-shared")
            .arg(&obj_path)
            .arg("-o")
            .arg(&hsaco_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Ok(st) = link_status
            && st.success()
            && let Ok(bytes) = fs::read(&hsaco_path)
            && bytes.starts_with(b"\x7fELF")
        {
            return Ok(bytes);
        }
    }

    let obj_bytes = fs::read(&obj_path)?;
    if !obj_bytes.starts_with(b"\x7fELF") {
        bail!("clang amdgcn output is not a valid ELF object");
    }
    Ok(obj_bytes)
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB88320`) matching Linux `amdgpu` firmware headers.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

/// Castagnoli CRC32C (polynomial `0x82F63B78`) matching `kernel_hal::crc32c_sw`.
pub fn crc32c_sw(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("dinoforge_loom_test_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn synthetic_gc_11_5_1_mec_firmware_is_valid_linux_header() {
        let blob = synthesize_gc_11_5_1_mec_firmware();
        assert_eq!(blob.len(), 256);
        assert!(is_synthetic_amdgpu_firmware(&blob));

        let hdr = CommonFirmwareHeader::parse(&blob).expect("valid common_firmware_header");
        assert_eq!(hdr.size_bytes, 256);
        assert_eq!(hdr.header_size_bytes, 64);
        assert_eq!(hdr.header_version_major, 1);
        assert_eq!(hdr.header_version_minor, 0);
        assert_eq!(hdr.ip_version_major, 11);
        assert_eq!(hdr.ip_version_minor, 5);
        assert_eq!(hdr.ucode_array_offset_bytes, 64);
        assert_eq!(hdr.ucode_size_bytes, 192);

        let payload = &blob[hdr.ucode_array_offset_bytes as usize
            ..(hdr.ucode_array_offset_bytes + hdr.ucode_size_bytes) as usize];
        assert_eq!(crc32_ieee(payload), hdr.crc32);
    }

    #[test]
    fn firmware_discovery_validates_headers_and_rejects_corrupt_blobs() {
        let tmp = unique_tmp_dir("fw_disc");
        let valid_blob = synthesize_gc_11_5_1_mec_firmware();
        fs::write(tmp.join("gc_11_5_1_mec.bin"), &valid_blob).unwrap();
        fs::write(tmp.join("corrupt.bin"), b"not a firmware blob").unwrap();
        fs::write(tmp.join("README.txt"), b"ignored").unwrap();

        let found = discover_amdgpu_firmware_in_dirs(&[(tmp.clone(), false)]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "firmware/amdgpu/gc_11_5_1_mec.bin");
        assert_eq!(found[0].1, valid_blob);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_dinoforge_loom_dsl_and_compiles_per_isa_artifacts() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let loom_src = fs::read_to_string(repo_root.join("runtime/sdk/loom/dinoforge.loom"))
            .expect("must read runtime/sdk/loom/dinoforge.loom");

        let module = parse_loom_source(&loom_src).expect("must parse dinoforge.loom");
        assert_eq!(module.name, "dinoforge.std");
        assert_eq!(module.extern_fns.len(), 9);
        assert_eq!(module.kernels.len(), 1);
        assert_eq!(module.kernels[0].name, "saxpy");
        assert_eq!(
            module.kernels[0].targets,
            vec!["gfx1151", "gfx1201", "apple-m5-max-gpu"]
        );
        assert_eq!(module.kernels[0].params.len(), 4);

        let cl = lower_kernel_to_opencl(&module.kernels[0], (64, 1, 1));
        assert!(cl.contains("__kernel void loom_saxpy("));
        assert!(cl.contains("__global const float* x"));
        assert!(cl.contains("__global float* y"));
        assert!(cl.contains("y[tid] = alpha * x[tid] + y[tid];"));

        // 1. RDNA 3.5 (`gfx1151`)
        let rdna = compile_loom_source(&loom_src, "gfx1151").expect("compile saxpy for gfx1151");
        assert_eq!(rdna.len(), 1);
        assert_eq!(rdna[0].op_id, LOOM_OP_SAXPY_F32);
        assert_eq!(rdna[0].isa_family, LoomIsaFamily::AmdRdna);
        let rdna_hdr = LoomCodeObjectHeader::parse(&rdna[0].code_object).unwrap();
        assert_eq!(&rdna_hdr.target_isa[..7], b"gfx1151");

        // 2. CDNA 4 (`gfx950`) — verify fallback never stamps GFX11 s_endpgm (0xBFB0_0000)!
        let cdna_payload = emit_loom_isa_shader_payload("gfx950", LOOM_OP_SAXPY_F32);
        let gfx11_endpgm = 0xBFB0_0000u32.to_le_bytes();
        let gfx9_endpgm = 0xBF81_0000u32.to_le_bytes();
        assert!(
            !cdna_payload.windows(4).any(|w| w == gfx11_endpgm),
            "CDNA gfx950 MUST NOT contain GFX11 s_endpgm!"
        );
        assert!(
            cdna_payload.windows(4).any(|w| w == gfx9_endpgm),
            "CDNA gfx950 MUST emit authentic GFX9 s_endpgm (0xBF81_0000)"
        );
        let cdna = compile_loom_source(&loom_src, "gfx950").expect("compile saxpy for gfx950");
        assert_eq!(cdna[0].isa_family, LoomIsaFamily::AmdCdna);
        let cdna_hdr = LoomCodeObjectHeader::parse(&cdna[0].code_object).unwrap();
        assert_eq!(&cdna_hdr.target_isa[..6], b"gfx950");

        // 3. Apple M5 Max (`apple-m5-max-gpu`) — must emit AM5G + AgxCdmCommandStream + AGX USC!
        let m5 = compile_loom_source(&loom_src, "apple-m5-max-gpu")
            .expect("compile saxpy for apple-m5-max-gpu");
        assert_eq!(m5[0].isa_family, LoomIsaFamily::AppleAgx);
        assert_eq!(m5[0].flags, LOOM_FLAG_PAYLOAD_AGX_CDM);
        let m5_hdr = LoomCodeObjectHeader::parse(&m5[0].code_object).unwrap();
        assert_eq!(&m5_hdr.target_isa[..15], b"apple-m5-max-gp");
        let m5_payload = &m5[0].code_object[64..];
        assert_eq!(&m5_payload[0..4], &M5_SHADER_MAGIC);
        // Verify AgxCdmCommandStream block_type == CDM_OP_COMPUTE_LAUNCH and terminator == CDM_OP_STREAM_TERMINATE
        assert_eq!(
            u32::from_le_bytes(m5_payload[24..28].try_into().unwrap()),
            CDM_OP_COMPUTE_LAUNCH
        );
        assert_eq!(
            u32::from_le_bytes(m5_payload[24 + 92..24 + 96].try_into().unwrap()),
            CDM_OP_STREAM_TERMINATE
        );
        assert!(
            !m5_payload.windows(4).any(|w| w == gfx11_endpgm),
            "Apple M5 AGX MUST NOT contain GFX11 words!"
        );
    }

    #[test]
    fn loom_code_object_roundtrip_and_crc32c() {
        let payload = emit_loom_isa_shader_payload("gfx1151", LOOM_OP_VEC_ADD_U32);
        let obj = build_loom_code_object(
            "gfx1151",
            LOOM_OP_VEC_ADD_U32,
            (64, 1, 1),
            8,
            16,
            LOOM_FLAG_PAYLOAD_ISA,
            &payload,
        );
        assert_eq!(obj.len(), 64 + payload.len());

        let hdr = LoomCodeObjectHeader::parse(&obj).expect("valid LOOM v1 code object");
        assert_eq!(hdr.magic, *b"LOOM");
        assert_eq!(hdr.version, 1);
        assert_eq!(&hdr.target_isa[..7], b"gfx1151");
        assert_eq!(hdr.target_isa[7], 0);
        assert_eq!(hdr.op_id, LOOM_OP_VEC_ADD_U32);
        assert_eq!(hdr.workgroup_x, 64);
        assert_eq!(hdr.workgroup_y, 1);
        assert_eq!(hdr.workgroup_z, 1);
        assert_eq!(hdr.vgpr_count, 8);
        assert_eq!(hdr.sgpr_count, 16);
        assert_eq!(hdr.code_size as usize, payload.len());
        assert_eq!(hdr.crc32c, crc32c_sw(&payload));

        // Flip a payload bit and confirm CRC32C rejection
        let mut corrupted = obj.clone();
        corrupted[64] ^= 0xFF;
        assert!(LoomCodeObjectHeader::parse(&corrupted).is_err());
    }

    #[test]
    fn stage_pipeline_populates_firmware_and_loom_gpu_artifacts_for_qemu_profiles() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let kernel_root = crate::resolve_kernel_root(&repo_root);
        let tmp_out = unique_tmp_dir("stage_qemu");

        for profile in ["qemu-x86_64.toml", "qemu-aarch64.toml"] {
            let manifest =
                MachineManifest::load(&kernel_root.join("forge/profiles").join(profile)).unwrap();
            assert!(manifest.loom.enabled, "{profile} should enable [loom]");

            let mut pack_entries = Vec::new();
            let report = stage_gpu_firmware_and_loom_artifacts(
                &repo_root,
                &manifest,
                &tmp_out,
                &mut pack_entries,
            )
            .unwrap();

            assert!(report.gpu_artifacts_compiled >= 2);
            assert!(report.amdgpu_firmware_staged >= 1);

            let paths: Vec<&str> = pack_entries.iter().map(|(p, _)| p.as_str()).collect();
            assert!(
                paths.contains(&"sys/loom/gpu0/vec_add.loom"),
                "missing vec_add.loom in {paths:?}"
            );
            assert!(
                paths.contains(&"sys/loom/gpu0/compositor.loom"),
                "missing compositor.loom in {paths:?}"
            );
            assert!(
                paths.iter().any(|p| p.starts_with("firmware/amdgpu/") && p.ends_with(".bin")),
                "missing firmware/amdgpu/*.bin in {paths:?}"
            );

            for (path, bytes) in &pack_entries {
                if path.ends_with(".loom") {
                    let hdr = LoomCodeObjectHeader::parse(bytes).unwrap();
                    assert_eq!(&hdr.target_isa[..7], b"gfx1151");
                } else if path.starts_with("firmware/amdgpu/") {
                    CommonFirmwareHeader::parse(bytes).unwrap();
                }
            }
        }

        let _ = fs::remove_dir_all(&tmp_out);
    }

    #[test]
    fn compiles_loom_artifacts_for_all_cdna_and_rdna_isas() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let kernel_root = crate::resolve_kernel_root(&repo_root);
        let tmp_out = unique_tmp_dir("cdna_rdna_isas");
        let base =
            MachineManifest::load(&kernel_root.join("forge/profiles/qemu-x86_64.toml")).unwrap();

        for isa in [
            "gfx908",
            "gfx90a",
            "gfx942",
            "gfx950",
            "gfx1010",
            "gfx1030",
            "gfx1100",
            "gfx1151",
            "gfx1201",
            "apple-m5-max-gpu",
        ] {
            let mut m = base.clone();
            m.loom.enabled = true;
            m.loom.targets = vec![forge_manifest::LoomTarget {
                name: "gpu0".to_string(),
                kind: "gpu".to_string(),
                isa: isa.to_string(),
            }];
            let mut pack = Vec::new();
            let rep = stage_gpu_firmware_and_loom_artifacts(&repo_root, &m, &tmp_out, &mut pack).unwrap();
            assert_eq!(rep.gpu_artifacts_compiled, 2, "expected 2 loom artifacts for {isa}");
            let (_, bytes) = pack.iter().find(|(p, _)| p == "sys/loom/gpu0/vec_add.loom").unwrap();
            let hdr = LoomCodeObjectHeader::parse(bytes).unwrap();
            let cmp_len = isa.len().min(15);
            assert_eq!(&hdr.target_isa[..cmp_len], &isa.as_bytes()[..cmp_len]);
        }
        let _ = fs::remove_dir_all(&tmp_out);
    }

    #[test]
    fn compiles_loom_targets_for_adreno_830_xdna2_apple_ane_and_hexagon_v79() {
        // 1. Qualcomm Adreno 830 (`adreno_830`) -> `A830` header + IEEE CRC32
        let a830 = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "adreno_830")
            .expect("compile for adreno_830");
        assert_eq!(a830.len(), 2);
        assert_eq!(a830[0].isa_family, LoomIsaFamily::QualcommAdreno);
        assert_eq!(a830[0].flags, LOOM_FLAG_PAYLOAD_ADRENO_A8XX);
        let a830_hdr = LoomCodeObjectHeader::parse(&a830[0].code_object).unwrap();
        assert_eq!(&a830_hdr.target_isa[..10], b"adreno_830");
        let a830_payload = &a830[0].code_object[64..];
        assert_eq!(&a830_payload[0..4], &ADRENO_A830_MAGIC);
        assert_eq!(
            u32::from_le_bytes(a830_payload[0x08..0x0C].try_into().unwrap()),
            0x0830
        );
        assert_eq!(
            u32::from_le_bytes(a830_payload[0x20..0x24].try_into().unwrap()) as usize,
            a830_payload.len()
        );
        assert_eq!(
            u16::from_le_bytes(a830_payload[0x28..0x2A].try_into().unwrap()),
            1536
        );

        // 2. AMD XDNA 2 (`amd-xdna2`) -> `XDNA` NPU envelope
        let xdna = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "amd-xdna2")
            .expect("compile for amd-xdna2");
        assert_eq!(xdna[0].isa_family, LoomIsaFamily::AmdXdna);
        assert_eq!(xdna[0].flags, LOOM_FLAG_PAYLOAD_XDNA_AIE2P);
        let xdna_payload = &xdna[0].code_object[64..];
        assert_eq!(&xdna_payload[0..4], &NPU_MAGIC_AMD_XDNA);
        assert_eq!(
            u32::from_le_bytes(xdna_payload[0x08..0x0C].try_into().unwrap()) as usize,
            xdna_payload.len()
        );
        assert_eq!(
            u32::from_le_bytes(xdna_payload[0x0C..0x10].try_into().unwrap()),
            32
        );

        // 3. Apple M5 Max ANE (`apple-ane`) -> `ANE5` NPU envelope (distinct from AppleAgx!)
        let ane = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "apple-ane")
            .expect("compile for apple-ane");
        assert_eq!(ane[0].isa_family, LoomIsaFamily::AppleAne);
        assert_eq!(ane[0].flags, LOOM_FLAG_PAYLOAD_APPLE_ANE);
        let ane_payload = &ane[0].code_object[64..];
        assert_eq!(&ane_payload[0..4], &NPU_MAGIC_APPLE_ANE5);

        // 4. Qualcomm Hexagon v79 (`qcom-hexagon-v79`) -> `MBN0` NPU envelope
        let hex = compile_loom_source(BUILTIN_CORE_LOOM_SRC, "qcom-hexagon-v79")
            .expect("compile for qcom-hexagon-v79");
        assert_eq!(hex[0].isa_family, LoomIsaFamily::QcomHexagon);
        assert_eq!(hex[0].flags, LOOM_FLAG_PAYLOAD_QCOM_HEXAGON);
        let hex_payload = &hex[0].code_object[64..];
        assert_eq!(&hex_payload[0..4], &NPU_MAGIC_QCOM_MBN0);

        // 5. Stage pipeline over samsung-s25-ultra-sm-s938w.toml compiles BOTH gpu0 (adreno_830) and npu0 (qcom-hexagon-v79)
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let kernel_root = crate::resolve_kernel_root(&repo_root);
        let tmp_out = unique_tmp_dir("stage_s25u");
        let s25u = MachineManifest::load(
            &kernel_root.join("forge/profiles/samsung-s25-ultra-sm-s938w.toml"),
        )
        .unwrap();
        let mut pack = Vec::new();
        let rep = stage_gpu_firmware_and_loom_artifacts(&repo_root, &s25u, &tmp_out, &mut pack)
            .unwrap();
        assert_eq!(rep.gpu_artifacts_compiled, 4);
        assert!(pack.iter().any(|(p, _)| p == "sys/loom/gpu0/vec_add.loom"));
        assert!(pack.iter().any(|(p, _)| p == "sys/loom/npu0/vec_add.loom"));
        let _ = fs::remove_dir_all(&tmp_out);
    }

    #[test]
    fn compiles_real_gm20_maxwell_sm53_code_objects_via_loom_pipeline() {
        use crate::maxwell_sm53::{
            GM20_CODE_OFFSET, GM20_MAGIC, Gm20bCodeObject, disassemble_bundle,
        };

        // Verify ISA family aliases map cleanly to NvidiaMaxwell
        for alias in ["gm20b", "sm_53", "tegra-gm20b", "maxwell", "nvidia-maxwell"] {
            assert_eq!(
                LoomIsaFamily::from_isa(alias),
                LoomIsaFamily::NvidiaMaxwell,
                "alias '{alias}' must map to LoomIsaFamily::NvidiaMaxwell"
            );
        }

        // 1. Compile built-in core kernels (`vec_add` + `compositor_fill`) for `gm20b`
        let core_kernels =
            compile_loom_source(BUILTIN_CORE_LOOM_SRC, "gm20b").expect("compile core for gm20b");
        assert_eq!(core_kernels.len(), 2);

        for k in &core_kernels {
            assert_eq!(k.isa_family, LoomIsaFamily::NvidiaMaxwell);
            assert_eq!(k.flags, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL);
            let hdr = LoomCodeObjectHeader::parse(&k.code_object).unwrap();
            assert_eq!(&hdr.target_isa[..5], b"gm20b");
            let payload = &k.code_object[64..];
            assert_eq!(&payload[0..4], &GM20_MAGIC);
            let gm20 = Gm20bCodeObject::parse_and_verify(payload)
                .expect("embedded GM20 code object must verify CRC32, QMD, and bundle alignment");
            assert_eq!(gm20.qmd.qmd_version(), 6);
            assert_eq!(gm20.qmd.qmd_major_version(), 0);
            assert_eq!(gm20.qmd.program_offset(), GM20_CODE_OFFSET);
            assert!(!gm20.bundles.is_empty());
        }

        // 2. Compile `runtime/sdk/loom/dinoforge.loom` (`saxpy`) for `gm20b` and inspect SASS opcodes
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let saxpy_src = fs::read_to_string(repo_root.join("runtime/sdk/loom/dinoforge.loom"))
            .expect("must read dinoforge.loom");
        let saxpy_compiled =
            compile_loom_source(&saxpy_src, "gm20b").expect("compile saxpy for gm20b");
        assert_eq!(saxpy_compiled.len(), 1);
        assert_eq!(saxpy_compiled[0].op_id, LOOM_OP_SAXPY_F32);
        assert_eq!(saxpy_compiled[0].flags, LOOM_FLAG_PAYLOAD_NVIDIA_MAXWELL);

        let saxpy_gm20 = Gm20bCodeObject::parse_and_verify(&saxpy_compiled[0].code_object[64..])
            .expect("valid saxpy GM20 payload");
        let disasm: Vec<String> = saxpy_gm20
            .bundles
            .iter()
            .flat_map(disassemble_bundle)
            .collect();
        for required_op in ["S2R ", "XMAD ", "ISETP.", "LDG.E.32 ", "FFMA ", "STG.E.32 ", "EXIT"] {
            assert!(
                disasm.iter().any(|l| l.contains(required_op)),
                "saxpy gm20b SASS missing '{required_op}' in:\n{}",
                disasm.join("\n")
            );
        }
    }
}
