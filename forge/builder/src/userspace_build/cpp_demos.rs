//! Standalone Clang C++23 (`/bin/hello-cpp`) and dynamic musl/libc++ C++20 demo builders.

use anyhow::{Context, Result, bail};
use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) fn build_clang_cpp_demo(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
    gen_include_dir: &Path,
) -> Result<Option<Vec<u8>>> {
    if !manifest.has_fixed_driver("rocjitsu-sim") || !manifest.has_fixed_driver("virtio-net") {
        return Ok(None);
    }
    let clang_target = match manifest.machine.arch {
        ArchKind::X86_64 => "x86_64-unknown-none-elf",
        ArchKind::Aarch64 => "aarch64-unknown-none-elf",
        ArchKind::Riscv64 => return Ok(None),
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

fn resolve_llvm_tool(tool_name: &str) -> PathBuf {
    if let Ok(dir) = std::env::var("DINOFORGE_LLVM_BIN") {
        let cand = PathBuf::from(dir).join(tool_name);
        if cand.exists() {
            return cand;
        }
    }
    for prefix in [
        "/opt/homebrew/opt/llvm@21/bin",
        "/opt/homebrew/opt/llvm/bin",
    ] {
        let cand = PathBuf::from(prefix).join(tool_name);
        if cand.exists() {
            return cand;
        }
    }
    PathBuf::from(tool_name)
}

pub(super) fn build_cpp20_window_client_test(
    repo_root: &Path,
    manifest: &MachineManifest,
    out_dir: &Path,
) -> Result<Option<Vec<u8>>> {
    let (arch_dir, musl_triple, march_flag) = match manifest.machine.arch {
        ArchKind::Aarch64 => ("aarch64", "aarch64-unknown-linux-musl", "-march=armv8-a"),
        ArchKind::X86_64 => ("x86_64", "x86_64-unknown-linux-musl", "-march=x86-64-v2"),
        ArchKind::Riscv64 => return Ok(None),
    };
    let sysroot = repo_root.join("runtime/sdk/sysroot").join(arch_dir);
    let sys_lib = sysroot.join("lib");
    let sys_inc = sysroot.join("include");
    let cxx_inc = sys_inc.join("c++/v1");
    if !sys_lib.join("libc++.so.1").exists() || !sys_lib.join("libc.so").exists() {
        return Ok(None);
    }

    let clang_c = resolve_llvm_tool("clang");
    let clang_cxx = resolve_llvm_tool("clang++");
    let lld = if Path::new("/opt/homebrew/bin/ld.lld").exists() {
        "/opt/homebrew/bin/ld.lld".to_string()
    } else {
        "ld.lld".to_string()
    };

    let cpp_out = out_dir.join("cpp-target");
    fs::create_dir_all(&cpp_out)?;

    let sdk_inc = repo_root.join("runtime/sdk/cpp/include");
    let libdino_inc = repo_root.join("runtime/sdk/libdino/include");
    let window_c = repo_root.join("runtime/sdk/libdino/src/window_client.c");
    let client_cpp = repo_root.join("runtime/sdk/cpp/examples/window_client_test.cpp");

    let wc_o = cpp_out.join("window_client.o");
    let main_o = cpp_out.join("window_client_test.o");
    let out_elf = cpp_out.join("window_client_test");

    println!("[forge] Compiling dynamic C++20 /bin/window_client_test ({musl_triple}, musl + libc++)...");
    let target_flag = format!("--target={musl_triple}");

    let st1 = Command::new(&clang_c)
        .args([
            target_flag.as_str(),
            march_flag,
            "-O2",
            "-fPIC",
            "-ftls-model=initial-exec",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-nostdinc",
            "-isystem",
            sys_inc.to_str().unwrap(),
            "-I",
            sdk_inc.to_str().unwrap(),
            "-I",
            libdino_inc.to_str().unwrap(),
            "-c",
            window_c.to_str().unwrap(),
            "-o",
            wc_o.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang for window_client.c")?;
    if !st1.success() {
        bail!("clang failed compiling window_client.c");
    }

    let st2 = Command::new(&clang_cxx)
        .args([
            target_flag.as_str(),
            march_flag,
            "-std=c++20",
            "-O2",
            "-fPIC",
            "-ftls-model=initial-exec",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-D_LIBCPP_HAS_MUSL_LIBC",
            "-nostdinc++",
            "-nostdinc",
            "-isystem",
            cxx_inc.to_str().unwrap(),
            "-isystem",
            sys_inc.to_str().unwrap(),
            "-I",
            sdk_inc.to_str().unwrap(),
            "-I",
            libdino_inc.to_str().unwrap(),
            "-c",
            client_cpp.to_str().unwrap(),
            "-o",
            main_o.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang++ for window_client_test.cpp")?;
    if !st2.success() {
        bail!("clang++ failed compiling window_client_test.cpp");
    }

    let ld_flag = format!("--ld-path={lld}");
    let st3 = Command::new(&clang_cxx)
        .args([
            target_flag.as_str(),
            &ld_flag,
            "-nostdlib",
            "-pie",
            "-Wl,--dynamic-linker=/lib/ld-dino.so",
            "-Wl,--eh-frame-hdr",
            "-Wl,--hash-style=gnu",
            "-Wl,--pack-dyn-relocs=relr",
            "-Wl,-z,relro",
            "-Wl,-z,now",
            "-Wl,-z,noexecstack",
            "-Wl,-z,max-page-size=4096",
            "-Wl,-rpath,/lib",
            sys_lib.join("crti.o").to_str().unwrap(),
            sys_lib.join("Scrt1.o").to_str().unwrap(),
            sys_lib.join("crtbeginS.o").to_str().unwrap(),
            main_o.to_str().unwrap(),
            wc_o.to_str().unwrap(),
            sys_lib.join("libc++.so.1").to_str().unwrap(),
            sys_lib.join("libc++abi.so.1").to_str().unwrap(),
            sys_lib.join("libunwind.so.1").to_str().unwrap(),
            sys_lib.join("libc.so").to_str().unwrap(),
            sys_lib.join("libclang_rt.builtins.a").to_str().unwrap(),
            sys_lib.join("crtendS.o").to_str().unwrap(),
            sys_lib.join("crtn.o").to_str().unwrap(),
            "-o",
            out_elf.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke clang++ linking window_client_test")?;
    if !st3.success() {
        bail!("ld.lld failed linking window_client_test");
    }

    Ok(Some(fs::read(&out_elf)?))
}
