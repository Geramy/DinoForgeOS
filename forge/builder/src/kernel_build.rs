use anyhow::{Context, Result, bail};
use forge_manifest::{ArchKind, MachineManifest};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Builds the Pure Rust UEFI bootloader stub for x86_64 and aarch64 targets.
/// Returns `None` on RISC-V 64 where OpenSBI direct ELF boot is used.
pub fn build_uefi_stub(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
) -> Result<Option<PathBuf>> {
    if matches!(manifest.machine.arch, ArchKind::X86_64 | ArchKind::Aarch64) {
        let uefi_target = manifest.machine.arch.rust_uefi_target();
        let boot_manifest = repo_root.join("boot/Cargo.toml");
        println!("[forge] Building Pure Rust UEFI stub ({uefi_target})...");
        run_cargo(
            repo_root,
            &[
                "build",
                "--manifest-path",
                boot_manifest.to_str().unwrap(),
                "--target",
                uefi_target,
                "--release",
                "--target-dir",
                out_dir.join("boot-target").to_str().unwrap(),
            ],
            &[],
        )?;

        Ok(Some(
            out_dir
                .join("boot-target")
                .join(uefi_target)
                .join("release")
                .join("dinoforge-boot.efi"),
        ))
    } else {
        println!("[forge] RISC-V 64 target: OpenSBI direct ELF mode (skipping PE/COFF UEFI stub)");
        Ok(None)
    }
}

/// Builds the specialized higher-half kernel with `-C target-cpu` and `-Z build-std=core,alloc`.
pub fn build_kernel(
    repo_root: &Path,
    manifest: &MachineManifest,
    kernel_image_dir: &Path,
    out_dir: &Path,
) -> Result<PathBuf> {
    let kernel_target = manifest.machine.arch.rust_kernel_target();
    let linker_script = repo_root
        .join("kernel/arch")
        .join(manifest.machine.arch.as_str())
        .join("linker.ld");

    let mut rustflags = format!(
        "-C target-cpu={} -C relocation-model=static -C link-arg=-T{} -C link-arg=-zmax-page-size={}",
        manifest.machine.target_cpu,
        linker_script.display(),
        manifest.cpu.page_size
    );
    if manifest.machine.arch == ArchKind::X86_64 {
        rustflags.push_str(" -C code-model=kernel");
    } else if manifest.machine.arch == ArchKind::Riscv64 {
        rustflags.push_str(" -C code-model=medium");
    }
    let kernel_features = kernel_safe_target_features(
        manifest.machine.arch,
        &manifest.machine.extra_target_features,
    );
    if !kernel_features.is_empty() {
        rustflags.push_str(" -C target-feature=");
        rustflags.push_str(&kernel_features);
    }

    println!(
        "[forge] Building specialized kernel ({kernel_target}, RUSTFLAGS=\"{rustflags}\")..."
    );
    run_cargo(
        kernel_image_dir,
        &[
            "build",
            "--manifest-path",
            kernel_image_dir.join("Cargo.toml").to_str().unwrap(),
            "--target",
            kernel_target,
            "--release",
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "--target-dir",
            out_dir.join("kernel-target").to_str().unwrap(),
        ],
        &[("RUSTFLAGS", rustflags.as_str())],
    )?;

    Ok(out_dir
        .join("kernel-target")
        .join(kernel_target)
        .join("release")
        .join("dinoforge-kernel"))
}

/// Filters `extra_target_features` for Ring-0 kernel compilation.
///
/// On `x86_64-unknown-none`, the Rust target spec enables `+soft-float` and disables XMM/YMM/ZMM
/// registers so Ring-0 kernel code cannot clobber userspace SIMD state (and LLVM's soft-float
/// `compiler_builtins` rejects explicit `+avx512*`/`+avx*`/`+sse*` overrides). Those features
/// remain declared in `machine.toml` for userspace/Loom codegen while Ring-0 keeps soft-float.
pub fn kernel_safe_target_features(arch: ArchKind, extra: &str) -> String {
    let trimmed = extra.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if arch != ArchKind::X86_64 {
        return trimmed.to_string();
    }
    let kept: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .filter(|f| {
            let Some(name) = f.strip_prefix('+') else {
                return true;
            };
            !(name.starts_with("avx")
                || name.starts_with("sse")
                || name.starts_with("mmx")
                || name == "vaes"
                || name == "aes"
                || name == "vpclmulqdq"
                || name == "pclmulqdq"
                || name == "fma"
                || name == "f16c")
        })
        .collect();
    kept.join(",")
}

pub(crate) fn run_cargo(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(cwd).args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .with_context(|| format!("failed to invoke cargo {:?}", args))?;
    if !status.success() {
        bail!("cargo command failed with status {status}: {:?}", args);
    }
    Ok(())
}
