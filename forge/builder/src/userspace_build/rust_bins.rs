//! Rust `user/init`, `/bin/*` utilities, `/services/*` daemons, and `BINFS.PACK` assembly.

use super::cpp_demos::{build_clang_cpp_demo, build_cpp20_window_client_test};
use super::staging::{
    serialize_binfs_pack, stage_default_service_units, stage_sdk_and_sources,
    stage_sysroot_runtime_libs,
};
use crate::kernel_build::run_cargo;
use crate::loom_pipeline;
use anyhow::{Context, Result};
use forge_manifest::MachineManifest;
use std::fs;
use std::path::{Path, PathBuf};

pub struct UserspaceArtifacts {
    pub init_elf: Option<PathBuf>,
    pub binfs_pack: Vec<u8>,
}

/// Builds Ring-3 / EL0 `user/init`, standalone `/bin/*` & `/services/*` ELF64 binaries,
/// demo/auto sandbox apps, optional Clang C++23 `/bin/hello-cpp`, `/config/*.toml`,
/// and GPU firmware + Loom code objects, returning `init` path and packed `BINFS.PACK` bytes.
pub fn build_userspace_and_binfs(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
    generated_include_dir: &Path,
    generated_config_dir: &Path,
) -> Result<UserspaceArtifacts> {
    let kernel_target = manifest.machine.arch.rust_kernel_target();
    let init_dir = repo_root.join("user/init");
    let init_linker = init_dir.join("linker.ld");
    let user_rustflags = format!(
        "-C target-cpu={} -C relocation-model=static -C link-arg=-T{} -C link-arg=-zmax-page-size={}",
        manifest.machine.target_cpu,
        init_linker.display(),
        manifest.cpu.page_size
    );

    println!("[forge] Building Ring-3/EL0 user/init ({kernel_target})...");
    run_cargo(
        &init_dir,
        &[
            "build",
            "--manifest-path",
            init_dir.join("Cargo.toml").to_str().unwrap(),
            "--target",
            kernel_target,
            "--release",
            "-Z",
            "build-std=core",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "--target-dir",
            out_dir.join("user-target").to_str().unwrap(),
        ],
        &[("RUSTFLAGS", user_rustflags.as_str())],
    )?;

    let init_elf = Some(
        out_dir
            .join("user-target")
            .join(kernel_target)
            .join("release")
            .join("dinoforge-init"),
    );

    let bin_names = [
        "ls", "cat", "netstat", "dhcp", "ping", "dma-gpu", "desktop", "curl", "gpu-test",
        "firefox", "loomc", "svctl",
    ];
    let service_names = ["userd", "sessiond", "serviced"];
    let bin_dir = repo_root.join("user/bin");
    println!("[forge] Building standalone /bin/* ELF64 binaries ({kernel_target})...");
    run_cargo(
        &bin_dir,
        &[
            "build",
            "--manifest-path",
            bin_dir.join("Cargo.toml").to_str().unwrap(),
            "--bins",
            "--target",
            kernel_target,
            "--release",
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "--target-dir",
            out_dir.join("user-bin-target").to_str().unwrap(),
        ],
        &[("RUSTFLAGS", user_rustflags.as_str())],
    )?;

    let mut pack_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let bin_release_dir = out_dir
        .join("user-bin-target")
        .join(kernel_target)
        .join("release");
    for name in bin_names {
        let elf_path = bin_release_dir.join(name);
        let elf_data = fs::read(&elf_path)
            .with_context(|| format!("failed to read built /bin/{name} at {}", elf_path.display()))?;
        pack_entries.push((format!("bin/{name}"), elf_data));
    }
    for name in service_names {
        let elf_path = bin_release_dir.join(name);
        let elf_data = fs::read(&elf_path).with_context(|| {
            format!(
                "failed to read built /services/{name} at {}",
                elf_path.display()
            )
        })?;
        pack_entries.push((format!("services/{name}"), elf_data));
    }

    let demo_elf_path = bin_release_dir.join("demo-app");
    if let Ok(demo_elf) = fs::read(&demo_elf_path) {
        pack_entries.push(("apps/demo/app".to_string(), demo_elf));
        let demo_manifest = concat!(
            "# Sandboxed DinoForgeOS Demo App Manifest\n",
            "allow_paths = [\"apps/demo/\"]\n",
            "allow_devices = []\n",
            "allow_net = false\n",
            "max_vmo_mib = 8\n"
        );
        pack_entries.push((
            "apps/demo/manifest.toml".to_string(),
            demo_manifest.as_bytes().to_vec(),
        ));
    }

    let auto_elf_path = bin_release_dir.join("auto-app");
    if let Ok(auto_elf) = fs::read(&auto_elf_path) {
        pack_entries.push(("apps/auto/app".to_string(), auto_elf));
    }

    if let Some(cpp_elf) =
        build_clang_cpp_demo(repo_root, manifest, out_dir, generated_include_dir)?
    {
        pack_entries.push(("bin/hello-cpp".to_string(), cpp_elf));
    }

    if let Some(wc_elf) = build_cpp20_window_client_test(repo_root, manifest, out_dir)? {
        pack_entries.push(("bin/window_client_test".to_string(), wc_elf));
    }

    for cfg_name in ["devices.toml", "users.toml", "security.toml"] {
        if let Ok(cfg_bytes) = fs::read(generated_config_dir.join(cfg_name)) {
            pack_entries.push((format!("config/{cfg_name}"), cfg_bytes));
        }
    }

    stage_default_service_units(&mut pack_entries);
    loom_pipeline::stage_gpu_firmware_and_loom_artifacts(
        repo_root,
        manifest,
        out_dir,
        &mut pack_entries,
    )?;
    stage_sdk_and_sources(repo_root, generated_include_dir, &mut pack_entries);
    stage_sysroot_runtime_libs(repo_root, manifest, &mut pack_entries);

    let binfs_pack = serialize_binfs_pack(&pack_entries);
    Ok(UserspaceArtifacts {
        init_elf,
        binfs_pack,
    })
}
