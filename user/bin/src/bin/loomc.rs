#![no_std]
#![no_main]

//! Native Ring-3 / EL0 `/bin/loomc` — DinoForgeOS Self-Hosted Loom GPU/NPU Compiler.
//!
//! Compiles `.loom` kernel/shader sources directly inside DinoForgeOS using the shared
//! `#![no_std]` `runtime-loom-compiler` crate and Ring-3 VMO-backed `VmoAllocator`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_loom_compiler::{
    BUILTIN_CORE_LOOM_SRC, LoomCodeObjectHeader, SUPPORTED_TARGETS, compile_loom_source,
};
use runtime_syslib::{Console, File, VmoAllocator, exit, proc};

#[global_allocator]
static ALLOC: VmoAllocator = VmoAllocator::new();

const DINOFS_MAX_NAME_LEN: usize = 255;
const DEFAULT_INPUT_PATH: &str = "sdk/loom/dinoforge.loom";
const DEFAULT_OUT_PREFIX: &str = "tmp/loom";

fn print_usage(out: &mut Console) {
    let _ = writeln!(out, "DinoForgeOS Native Loom Compiler (/bin/loomc)");
    let _ = writeln!(out, "usage:");
    let _ = writeln!(out, "  loomc --list-targets");
    let _ = writeln!(out, "  loomc <target_isa> [input_path] [out_prefix]");
    let _ = writeln!(
        out,
        "defaults: input=/sdk/loom/dinoforge.loom (or built-in core), out_prefix=tmp/loom"
    );
}

fn read_dinofs_text(path: &str) -> Result<String, isize> {
    let path = path.trim_matches('\0');
    let trimmed = path.trim_start_matches('/');
    let file = File::open(path).or_else(|_| File::open(trimmed))?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 512];
    let mut off = 0u64;
    loop {
        match file.read(&mut chunk, off) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                off += n as u64;
            }
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(data).map_err(|_| -22)
}

fn build_output_path(out_prefix: &str, kernel_name: &str, single_kernel: bool) -> String {
    let norm = out_prefix.trim_matches('\0').trim_end_matches('/');
    if single_kernel && norm.ends_with(".loom") && !norm.is_empty() && norm.len() <= DINOFS_MAX_NAME_LEN {
        return String::from(norm);
    }
    if !norm.is_empty() {
        let candidate = format!("{norm}/{kernel_name}.loom");
        if candidate.len() <= DINOFS_MAX_NAME_LEN {
            return candidate;
        }
    }
    let fallback = format!("{kernel_name}.loom");
    if fallback.len() <= DINOFS_MAX_NAME_LEN {
        fallback
    } else {
        String::from("out.loom")
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 2048];
    let alen = proc::get_args(&mut arg_buf);
    let raw_args = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");

    let mut args = Vec::new();
    if raw_args.contains('\0') {
        for tok in raw_args.split('\0').filter(|s| !s.is_empty()) {
            args.push(tok);
        }
    } else {
        for tok in raw_args.trim().split_whitespace() {
            args.push(tok);
        }
    }
    if args.first().is_some_and(|a| *a == "loomc" || a.ends_with("/loomc")) {
        args.remove(0);
    }

    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage(&mut out);
        exit(0);
    }

    if args[0] == "--list-targets" {
        let _ = writeln!(out, "Supported Loom GPU & NPU Targets:");
        for (isa, desc) in SUPPORTED_TARGETS {
            let _ = writeln!(out, "  {isa:<18} {desc}");
        }
        exit(0);
    }

    let target_isa = args[0];
    let input_arg = args.get(1).copied();
    let out_prefix = args.get(2).copied().unwrap_or(DEFAULT_OUT_PREFIX);

    let (source, src_label): (String, &str) = match input_arg {
        Some("--builtin") => (String::from(BUILTIN_CORE_LOOM_SRC), "<builtin>"),
        Some(path) => match read_dinofs_text(path) {
            Ok(s) => (s, path),
            Err(e) => {
                let _ = writeln!(out, "[loomc] failed to read '{}': err {}", path, e);
                exit(1);
            }
        },
        None => match read_dinofs_text(DEFAULT_INPUT_PATH) {
            Ok(s) if !s.trim().is_empty() => (s, DEFAULT_INPUT_PATH),
            _ => (String::from(BUILTIN_CORE_LOOM_SRC), "<builtin>"),
        },
    };

    let artifacts = match compile_loom_source(&source, target_isa) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(out, "[loomc] compile error ({target_isa}): {e}");
            exit(1);
        }
    };

    let single = artifacts.len() == 1;
    let mut had_error = false;

    for art in &artifacts {
        let out_path = build_output_path(out_prefix, &art.name, single);
        let write_res = File::create(&out_path).and_then(|f| f.write(&art.code_object));

        match write_res {
            Ok(written) => {
                let _ = writeln!(
                    out,
                    "[loomc] {} ({}) -> {} ({}B written, target={}, backend={:?})",
                    art.name,
                    src_label,
                    out_path,
                    written,
                    target_isa,
                    art.isa_family
                );
            }
            Err(e) => {
                let _ = writeln!(
                    out,
                    "[loomc] failed writing '{}': err {}",
                    out_path, e
                );
                had_error = true;
            }
        }

        if let Ok(hdr) = LoomCodeObjectHeader::parse(&art.code_object) {
            let _ = writeln!(
                out,
                "        header: magic=LOOM v{} isa='{}' op={} wg={}x{}x{} flags={:#06x} payload={}B crc32c={:#010x}",
                hdr.version,
                hdr.target_isa_str(),
                hdr.op_id,
                hdr.workgroup_x,
                hdr.workgroup_y,
                hdr.workgroup_z,
                hdr.flags,
                hdr.code_size,
                hdr.crc32c
            );
        }
    }

    exit(if had_error { 1 } else { 0 })
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
