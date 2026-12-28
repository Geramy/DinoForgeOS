use crate::kernel_build::run_cargo;
use crate::loom_pipeline;
use anyhow::{Context, Result, bail};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

    // 2b. Build specialized Ring-3 / EL0 userspace `init` ELF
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

    // 2c. Build single `/bin/*` utilities + isolated `/services/*` daemons (zero dual-bin split!)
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

    // 2c-ii. Stage sandboxed demo app (`/apps/demo/app` + `/apps/demo/manifest.toml`)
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

    // 2c-iii. Stage zero-manifest app (`/apps/auto/app` — NO manifest.toml; kernel static-analyzes!)
    let auto_elf_path = bin_release_dir.join("auto-app");
    if let Ok(auto_elf) = fs::read(&auto_elf_path) {
        pack_entries.push(("apps/auto/app".to_string(), auto_elf));
    }

    // 2d. Compile Clang C++23 standalone binary (`/bin/hello-cpp`) against generated 1:1 devices.hpp
    if let Some(cpp_elf) =
        build_clang_cpp_demo(repo_root, manifest, out_dir, generated_include_dir)?
    {
        pack_entries.push(("bin/hello-cpp".to_string(), cpp_elf));
    }

    // 2e. Stage 1:1 `/config/{devices,users,security}.toml` onto DinoFS (Class D Device-Protected!)
    for cfg_name in ["devices.toml", "users.toml", "security.toml"] {
        if let Ok(cfg_bytes) = fs::read(generated_config_dir.join(cfg_name)) {
            pack_entries.push((format!("config/{cfg_name}"), cfg_bytes));
        }
    }

    // 2e-ii. Stage default declarative `/config/services/*.toml` units for `/services/serviced` & `/bin/svctl`
    stage_default_service_units(&mut pack_entries);

    // 2f. Stage AMD GPU firmware (`/firmware/amdgpu/*.bin`) + compile Loom GPU code objects (`/sys/loom/<gpu>/*.loom`)
    loom_pipeline::stage_gpu_firmware_and_loom_artifacts(
        repo_root,
        manifest,
        out_dir,
        &mut pack_entries,
    )?;

    // 2g. Stage OS API / C & C++23 SDK headers, Loom shader source & examples onto `/sdk/`
    stage_sdk_and_sources(repo_root, generated_include_dir, &mut pack_entries);

    let binfs_pack = serialize_binfs_pack(&pack_entries);
    Ok(UserspaceArtifacts {
        init_elf,
        binfs_pack,
    })
}

fn stage_default_service_units(pack_entries: &mut Vec<(String, Vec<u8>)>) {
    const SYSTEM_PUB: &str =
        "d10f0a9e00000000000000000000000000000000000000000000000000000001";

    let units: [(&str, String); 4] = [
        (
            "config/services/userd.toml",
            format!(
                concat!(
                    "# DinoForgeOS Core User & FBE Vault Service\n",
                    "[service]\n",
                    "name = \"userd\"\n",
                    "exec = \"/services/userd\"\n",
                    "after = []\n",
                    "power_class = \"critical\"\n",
                    "restart_policy = \"always\"\n",
                    "visibility = \"system_only\"\n",
                    "owner_uid = 0\n",
                    "publisher_key_sha256 = \"{}\"\n",
                    "required_caps = 0x01\n",
                    "cpu_quota_pct = 100\n",
                    "wake_interval_ms = 500\n",
                ),
                SYSTEM_PUB
            ),
        ),
        (
            "config/services/sessiond.toml",
            format!(
                concat!(
                    "# DinoForgeOS Desktop & Window Compositor Session Daemon\n",
                    "[service]\n",
                    "name = \"sessiond\"\n",
                    "exec = \"/services/sessiond\"\n",
                    "after = [\"userd\"]\n",
                    "power_class = \"critical\"\n",
                    "restart_policy = \"always\"\n",
                    "visibility = \"same_publisher\"\n",
                    "owner_uid = 0\n",
                    "publisher_key_sha256 = \"{}\"\n",
                    "required_caps = 0x03\n",
                    "cpu_quota_pct = 100\n",
                    "wake_interval_ms = 16\n",
                ),
                SYSTEM_PUB
            ),
        ),
        (
            "config/services/indexer.toml",
            format!(
                concat!(
                    "# DinoForgeOS Background Metadata & Semantic Search Indexer\n",
                    "[service]\n",
                    "name = \"indexer\"\n",
                    "exec = \"/services/indexer\"\n",
                    "after = [\"userd\", \"sessiond\"]\n",
                    "power_class = \"background\"\n",
                    "restart_policy = \"on_failure\"\n",
                    "visibility = \"user_isolated\"\n",
                    "owner_uid = 1000\n",
                    "publisher_key_sha256 = \"{}\"\n",
                    "required_caps = 0x04\n",
                    "cpu_quota_pct = 80\n",
                    "wake_interval_ms = 5000\n",
                ),
                SYSTEM_PUB
            ),
        ),
        (
            "config/services/cloudsync.toml",
            format!(
                concat!(
                    "# DinoForgeOS Opportunistic Cloud Backup & Sync Worker (AC-Only)\n",
                    "[service]\n",
                    "name = \"cloudsync\"\n",
                    "exec = \"/services/cloudsync\"\n",
                    "after = [\"userd\", \"indexer\"]\n",
                    "power_class = \"opportunistic\"\n",
                    "restart_policy = \"on_failure\"\n",
                    "visibility = \"cross_user_prompt\"\n",
                    "owner_uid = 1000\n",
                    "publisher_key_sha256 = \"{}\"\n",
                    "required_caps = 0x0C\n",
                    "cpu_quota_pct = 60\n",
                    "wake_interval_ms = 15000\n",
                ),
                SYSTEM_PUB
            ),
        ),
    ];

    for (path, body) in units {
        pack_entries.push((path.to_string(), body.into_bytes()));
    }
}

fn stage_sdk_and_sources(
    repo_root: &Path,
    generated_include_dir: &Path,
    pack_entries: &mut Vec<(String, Vec<u8>)>,
) {
    let generated_devices_hpp = generated_include_dir.join("dinoforge/devices.hpp");
    if let Ok(bytes) = fs::read(&generated_devices_hpp) {
        pack_entries.push(("sdk/include/dinoforge/devices.hpp".to_string(), bytes));
    }

    let sdk_files: &[(&str, &str)] = &[
        ("runtime/sdk/libdino/include/libdino.h", "sdk/include/libdino.h"),
        (
            "runtime/sdk/libdino/include/dinoforge/firefox_posix.h",
            "sdk/include/dinoforge/firefox_posix.h",
        ),
        ("runtime/sdk/cpp/include/dinoforge/abi.h", "sdk/include/dinoforge/abi.h"),
        ("runtime/sdk/cpp/include/dinoforge/core.hpp", "sdk/include/dinoforge/core.hpp"),
        ("runtime/sdk/cpp/include/dinoforge/dma.hpp", "sdk/include/dinoforge/dma.hpp"),
        ("runtime/sdk/cpp/include/dinoforge/fs.hpp", "sdk/include/dinoforge/fs.hpp"),
        ("runtime/sdk/cpp/include/dinoforge/accel.hpp", "sdk/include/dinoforge/accel.hpp"),
        ("runtime/sdk/libdino/src/crt0.c", "sdk/src/crt0.c"),
        ("runtime/sdk/libdino/src/libdino.c", "sdk/src/libdino.c"),
        ("runtime/sdk/libdino/src/firefox_posix.c", "sdk/src/firefox_posix.c"),
        ("runtime/sdk/loom/dinoforge.loom", "sdk/loom/dinoforge.loom"),
        ("user/cpp/hello_cpp.cpp", "sdk/examples/hello_cpp.cpp"),
    ];

    for (src_rel, dst_path) in sdk_files {
        if let Ok(bytes) = fs::read(repo_root.join(src_rel)) {
            pack_entries.push(((*dst_path).to_string(), bytes));
        }
    }
}

fn serialize_binfs_pack(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut binfs_pack = Vec::new();
    binfs_pack.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (dino_path, data) in entries {
        binfs_pack.push(dino_path.len() as u8);
        binfs_pack.extend_from_slice(dino_path.as_bytes());
        binfs_pack.extend_from_slice(&(data.len() as u32).to_le_bytes());
        binfs_pack.extend_from_slice(data);
    }
    binfs_pack
}

fn build_clang_cpp_demo(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
    gen_include_dir: &Path,
) -> Result<Option<Vec<u8>>> {
    // Only build when profile defines both gpu0 and net0 (QEMU profiles) and host clang + lld exist
    if !manifest.has_fixed_driver("rocjitsu-sim") || !manifest.has_fixed_driver("virtio-net") {
        return Ok(None);
    }
    let clang_target = match manifest.machine.arch {
        ArchKind::X86_64 => "x86_64-unknown-none-elf",
        ArchKind::Aarch64 => "aarch64-unknown-none-elf",
        ArchKind::Riscv64 => return Ok(None), // Apple Clang omits riscv64 backend
    };
    let lld = if Path::new("/opt/homebrew/bin/ld.lld").exists() {
        "/opt/homebrew/bin/ld.lld"
    } else {
        "ld.lld"
    };

    let cpp_out = out_dir.join("cpp-target");
    fs::create_dir_all(&cpp_out)?;

    let sdk_inc = repo_root.join("runtime/sdk/cpp/include");
    let libdino_inc = repo_root.join("runtime/sdk/libdino/include");
    let crt0_c = repo_root.join("runtime/sdk/libdino/src/crt0.c");
    let libdino_c = repo_root.join("runtime/sdk/libdino/src/libdino.c");
    let hello_cpp = repo_root.join("user/cpp/hello_cpp.cpp");
    let linker = repo_root.join("user/init/linker.ld");

    let crt0_o = cpp_out.join("crt0.o");
    let libdino_o = cpp_out.join("libdino.o");
    let hello_o = cpp_out.join("hello_cpp.o");
    let out_elf = cpp_out.join("hello-cpp");

    println!("[forge] Compiling Clang C++23 /bin/hello-cpp ({clang_target})...");

    let common_c = [
        "-target",
        clang_target,
        "-ffreestanding",
        "-fno-pic",
        "-fno-pie",
        "-fno-stack-protector",
        "-Os",
        "-I",
        gen_include_dir.to_str().unwrap(),
        "-I",
        sdk_inc.to_str().unwrap(),
        "-I",
        libdino_inc.to_str().unwrap(),
    ];

    let st1 = Command::new("clang")
        .args(common_c)
        .args([
            "-c",
            crt0_c.to_str().unwrap(),
            "-o",
            crt0_o.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang for crt0.c")?;
    if !st1.success() {
        bail!("clang failed compiling crt0.c");
    }

    let st2 = Command::new("clang")
        .args(common_c)
        .args([
            "-c",
            libdino_c.to_str().unwrap(),
            "-o",
            libdino_o.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang for libdino.c")?;
    if !st2.success() {
        bail!("clang failed compiling libdino.c");
    }

    let st3 = Command::new("clang++")
        .args([
            "-target",
            clang_target,
            "-std=c++23",
            "-ffreestanding",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-pic",
            "-fno-pie",
            "-fno-stack-protector",
            "-Os",
        ])
        .args([
            "-I",
            gen_include_dir.to_str().unwrap(),
            "-I",
            sdk_inc.to_str().unwrap(),
            "-I",
            libdino_inc.to_str().unwrap(),
        ])
        .args([
            "-c",
            hello_cpp.to_str().unwrap(),
            "-o",
            hello_o.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang++ for hello_cpp.cpp")?;
    if !st3.success() {
        bail!("clang++ failed compiling hello_cpp.cpp");
    }

    let st4 = Command::new(lld)
        .args([
            "-T",
            linker.to_str().unwrap(),
            "--gc-sections",
            "-o",
            out_elf.to_str().unwrap(),
            crt0_o.to_str().unwrap(),
            libdino_o.to_str().unwrap(),
            hello_o.to_str().unwrap(),
        ])
        .status()
        .with_context(|| format!("failed to invoke {lld}"))?;
    if !st4.success() {
        bail!("{lld} failed linking hello-cpp");
    }

    Ok(Some(fs::read(&out_elf)?))
}
