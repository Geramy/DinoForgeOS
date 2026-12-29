//! Service unit staging, SDK header/source staging, sysroot libs, and `BINFS.PACK` encoding.

use forge_manifest::{ArchKind, MachineManifest};
use std::fs;
use std::path::Path;

pub(super) fn stage_default_service_units(pack_entries: &mut Vec<(String, Vec<u8>)>) {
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

pub(super) fn stage_sdk_and_sources(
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
            "runtime/sdk/libdino/include/dinoforge/window.h",
            "sdk/include/dinoforge/window.h",
        ),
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
        ("runtime/sdk/libdino/src/window_client.c", "sdk/src/window_client.c"),
        ("runtime/sdk/libdino/src/firefox_posix.c", "sdk/src/firefox_posix.c"),
        ("runtime/sdk/loom/dinoforge.loom", "sdk/loom/dinoforge.loom"),
        ("user/cpp/hello_cpp.cpp", "sdk/examples/hello_cpp.cpp"),
        (
            "runtime/sdk/cpp/examples/window_client_test.cpp",
            "sdk/examples/window_client_test.cpp",
        ),
    ];

    for (src_rel, dst_path) in sdk_files {
        if let Ok(bytes) = fs::read(repo_root.join(src_rel)) {
            pack_entries.push(((*dst_path).to_string(), bytes));
        }
    }
}

pub(super) fn stage_sysroot_runtime_libs(
    repo_root: &Path,
    manifest: &MachineManifest,
    pack_entries: &mut Vec<(String, Vec<u8>)>,
) {
    let arch_dir = match manifest.machine.arch {
        ArchKind::Aarch64 => "aarch64",
        ArchKind::X86_64 => "x86_64",
        ArchKind::Riscv64 => return,
    };
    let sysroot_lib = repo_root
        .join("runtime/sdk/sysroot")
        .join(arch_dir)
        .join("lib");
    for (src_name, dst_path) in [
        ("ld-dino.so", "lib/ld-dino.so"),
        ("libc.so", "lib/libc.so"),
        ("libunwind.so.1", "lib/libunwind.so.1"),
        ("libc++abi.so.1", "lib/libc++abi.so.1"),
        ("libc++.so.1", "lib/libc++.so.1"),
    ] {
        if let Ok(bytes) = fs::read(sysroot_lib.join(src_name)) {
            pack_entries.push((dst_path.to_string(), bytes));
        }
    }
}

pub(super) fn serialize_binfs_pack(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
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
