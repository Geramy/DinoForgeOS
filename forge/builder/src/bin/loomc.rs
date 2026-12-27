//! Standalone `loomc` CLI — DinoForgeOS Unified GPU & NPU Compute/Graphics Shader Compiler.
//!
//! Compiles `.loom` kernel/shader sources into verified `.loom` binary code objects across
//! AMD RDNA/CDNA (`gfx908`..`gfx1201`), Apple Silicon AGX (`apple-m5-max-gpu`),
//! Qualcomm Adreno 8xx (`adreno_810`, `adreno_830`), NVIDIA Maxwell (`gm20b` / `sm_53`),
//! AMD XDNA 2 (`amd-xdna2`), Apple ANE (`apple-ane`), and Qualcomm Hexagon (`qcom-hexagon-v79`).

use anyhow::{Context, Result, bail};
use forge_builder::loom_pipeline::{
    BUILTIN_CORE_LOOM_SRC, LoomCodeObjectHeader, compile_loom_source,
};
use std::env;
use std::fs;
use std::path::PathBuf;

const SUPPORTED_TARGETS: &[(&str, &str)] = &[
    ("gfx1151", "AMD Radeon 8060S RDNA 3.5 (Ryzen AI Max+ PRO 395 / Strix Halo)"),
    ("gfx1201", "AMD RDNA 4 discrete GPU"),
    ("gfx1100", "AMD RDNA 3 GPU"),
    ("gfx942", "AMD CDNA 3 Instinct MI300"),
    ("gfx950", "AMD CDNA 4 Instinct"),
    ("apple-m5-max-gpu", "Apple M5 Max AGX GPU (32/40-core + per-core Neural Accelerators)"),
    ("adreno_810", "Qualcomm Adreno 810 (Snapdragon 7s Gen 3 / Motorola Edge 70 Fusion)"),
    ("adreno_830", "Qualcomm Adreno 830 (Snapdragon 8 Elite / Samsung Galaxy S25 Ultra)"),
    ("gm20b", "NVIDIA Tegra X1 Maxwell sm_53 (Nintendo Switch 1, 256 CUDA cores)"),
    ("amd-xdna2", "AMD XDNA 2 AIE2P NPU (50 TOPS, Strix Halo)"),
    ("apple-ane", "Apple Silicon 16-core Neural Engine (M5 Max)"),
    ("qcom-hexagon-v79", "Qualcomm Hexagon v79 NPU (Snapdragon 8 Elite)"),
    ("qcom-hexagon-v73", "Qualcomm Hexagon v73 NPU (Snapdragon 7s Gen 3)"),
];

fn print_usage() {
    eprintln!("DinoForgeOS Loom Compiler (`loomc`)");
    eprintln!();
    eprintln!("USAGE:");
    eprintln!("  loomc --target <ISA> [--input <file.loom>] [--out <dir>] [--inspect]");
    eprintln!("  loomc --list-targets");
    eprintln!();
    eprintln!("OPTIONS:");
    eprintln!("  --target <ISA>       Target GPU/NPU ISA (e.g. gm20b, gfx1151, adreno_830, apple-m5-max-gpu)");
    eprintln!("  --input <FILE>       Path to .loom source (defaults to built-in core kernels)");
    eprintln!("  --out <DIR>          Output directory for compiled *.loom binaries (default: ./loom-out)");
    eprintln!("  --inspect            Print parsed LoomCodeObjectHeader summary for each output");
    eprintln!("  --list-targets       List all supported GPU and NPU target ISAs");
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }
    if args.iter().any(|a| a == "--list-targets") {
        println!("Supported Loom GPU & NPU Targets:");
        for (isa, desc) in SUPPORTED_TARGETS {
            println!("  {isa:<18} {desc}");
        }
        return Ok(());
    }

    let mut target: Option<String> = None;
    let mut input: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from("loom-out");
    let mut inspect = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" | "-t" => {
                i += 1;
                target = args.get(i).cloned();
            }
            "--input" | "-i" => {
                i += 1;
                input = args.get(i).map(PathBuf::from);
            }
            "--out" | "-o" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    out_dir = PathBuf::from(p);
                }
            }
            "--inspect" => inspect = true,
            other => bail!("unknown argument '{other}' (run with --help)"),
        }
        i += 1;
    }

    let target_isa = target.context("missing required --target <ISA> (run with --list-targets)")?;
    let source = match &input {
        Some(path) => fs::read_to_string(path)
            .with_context(|| format!("failed to read Loom source at {}", path.display()))?,
        None => BUILTIN_CORE_LOOM_SRC.to_string(),
    };

    let artifacts = compile_loom_source(&source, &target_isa)?;
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;

    for art in &artifacts {
        let out_path = out_dir.join(format!("{}.loom", art.name));
        fs::write(&out_path, &art.code_object)
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        println!(
            "[loomc] Compiled '{}' -> {} ({} bytes, target={}, backend={:?})",
            art.name,
            out_path.display(),
            art.code_object.len(),
            target_isa,
            art.isa_family
        );
        if inspect {
            let hdr = LoomCodeObjectHeader::parse(&art.code_object)?;
            let isa_str = core::str::from_utf8(&hdr.target_isa)
                .unwrap_or("")
                .trim_end_matches('\0');
            println!(
                "        header: magic=LOOM version={} flags=0x{:04x} isa='{}' payload={}B crc32c=0x{:08x}",
                hdr.version, hdr.flags, isa_str, hdr.code_size, hdr.crc32c
            );
        }
    }

    Ok(())
}
