//! Install-time Loom DSL compilation & optional host `amdgcn-amd-amdhsa` HSACO invocation.

use anyhow::{Context, Result, bail};
use runtime_loom_compiler::{
    CompiledLoomKernel, LOOM_FLAG_PAYLOAD_HSACO, LoomCodeObjectHeader, LoomIsaFamily,
    build_loom_code_object, lower_kernel_to_opencl, parse_loom_source,
};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parses `.loom` DSL source and compiles each `@kernel` for `target_isa`.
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

pub(super) fn compile_loom_source_with_tools(
    src: &str,
    target_isa: &str,
    work_dir: &Path,
    host_clang: Option<&Path>,
    host_lld: Option<&Path>,
) -> Result<Vec<CompiledLoomKernel>> {
    let isa_family = LoomIsaFamily::from_isa(target_isa);

    let Some(clang_bin) = host_clang.filter(|_| {
        matches!(isa_family, LoomIsaFamily::AmdRdna | LoomIsaFamily::AmdCdna)
    }) else {
        return runtime_loom_compiler::compile_loom_source(src, target_isa)
            .map_err(|e| anyhow::anyhow!("{e}"));
    };

    let module = parse_loom_source(src).map_err(|e| anyhow::anyhow!("{e}"))?;
    if module.kernels.is_empty() {
        bail!("no @kernel functions found in .loom module '{}'", module.name);
    }

    let mut compiled = Vec::with_capacity(module.kernels.len());
    for kernel in &module.kernels {
        let (op_id, wg, vgpr, sgpr) = runtime_loom_compiler::kernel_op_and_layout(&kernel.name);
        let opencl_source = lower_kernel_to_opencl(kernel, wg);
        let artifact_name = format!("{}.loom", kernel.name);

        let (payload, flags, used_clang) = match compile_amdgcn_hsaco(
            clang_bin,
            host_lld,
            work_dir,
            target_isa,
            &artifact_name,
            &opencl_source,
        ) {
            Ok(hsaco) => (hsaco, LOOM_FLAG_PAYLOAD_HSACO, true),
            Err(_) => {
                let (p, f) =
                    runtime_loom_compiler::emit_arch_matched_payload(target_isa, op_id, wg, vgpr);
                (p, f, false)
            }
        };

        let code_object =
            build_loom_code_object(target_isa, op_id, wg, vgpr, sgpr, flags, &payload);
        LoomCodeObjectHeader::parse(&code_object).with_context(|| {
            format!(
                "internal LOOM v1 verification failed for kernel '{}'",
                kernel.name
            )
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

pub(super) fn find_amdgcn_clang() -> Option<PathBuf> {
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

pub(super) fn find_lld() -> Option<PathBuf> {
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
