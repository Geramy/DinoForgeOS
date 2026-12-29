#!/usr/bin/env python3
"""
End-to-end live QEMU verification of the native DinoForgeOS developer toolchain:
  /bin/cmake, /bin/ninja, /bin/clang, /bin/clang++, /bin/ld.lld, /bin/clangd, /bin/loomc
against /sdk/sysroot/{include,lib} + /share/cmake-3.31/Modules/Platform/DinoForge.cmake.

Runs cleanly inside isolated target/b2u4a-work/qemu-{aarch64,x86_64} with --timeout 120
and snapshot=on, guaranteeing zero stray qemu-system-* processes on exit.
"""

import argparse
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import time


TEST_CMAKE = """\
cmake_minimum_required(VERSION 3.28)
project(dino_loom_app LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(DinoForgeLoom)

add_loom_shader(
  TARGET glass_shaders
  SOURCES shaders/glass.loom
  TARGET_ISAS gfx1151
)

add_executable(dino_loom_app src/main.cpp)
target_link_loom_shaders(dino_loom_app glass_shaders)
"""

TEST_SHADER = """\
module demo.glass;

@kernel(targets = ["gfx1151", "apple-m5-max-gpu"])
fn glass_blur(n: u32, alpha: f32, x: global *const f32, y: global *mut f32) {
    let tid = @loom.global_id_x();
    if tid < n {
        y[tid] = alpha * x[tid] + y[tid];
    }
}
"""

TEST_MAIN_CPP = """\
#include <cstdint>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

static std::expected<std::size_t, std::string> read_lbin_size(const char* path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return std::unexpected(std::format("failed to open shader {}", path));
    }
    auto sz = static_cast<std::size_t>(in.tellg());
    if (sz < 16) {
        return std::unexpected(std::format("shader too small: {}", sz));
    }
    in.seekg(0);
    char magic[4]{};
    in.read(magic, 4);
    if (magic[0] != 'L' || magic[1] != 'O' || magic[2] != 'O' || magic[3] != 'M') {
        return std::unexpected(std::string("bad LOOM magic"));
    }
    return sz;
}

int main() {
    std::vector<int> values{10, 20, 30, 40};
    int thread_sum = 0;
    std::thread worker([&]() {
        for (int v : values) {
            thread_sum += v;
        }
    });
    worker.join();

    bool caught = false;
    try {
        throw std::runtime_error("unwind-ok");
    } catch (const std::runtime_error&) {
        caught = true;
    }

    auto lbin = read_lbin_size(DINOFORGE_LOOM_DIR_glass_shaders "/gfx1151/glass.lbin");
    if (!lbin) {
        std::cerr << "SHADER_ERR=" << lbin.error() << "\\n";
        return 2;
    }

    std::cout << std::format(
        "DINO_TOOLCHAIN_E2E_OK sum={} unwind={} lbin_bytes={}\\n",
        thread_sum, caught ? 1 : 0, *lbin);
    return (thread_sum == 100 && caught && *lbin >= 16) ? 0 : 1;
}
"""


def count_inodes(root: str) -> int:
    total = 1
    for _, dirs, files in os.walk(root):
        total += len(dirs) + len(files)
    return total


def stage_rootfs(repo: str, arch: str, work_dir: str) -> str:
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{arch}")
    base_rootfs = os.path.join(forge_dir, "rootfs")
    if not os.path.isdir(base_rootfs):
        raise RuntimeError(f"Missing {base_rootfs}; run cargo run -p xtask -- build --profile qemu-{arch} first")

    rootfs = os.path.join(work_dir, "rootfs")
    if os.path.exists(rootfs):
        shutil.rmtree(rootfs)
    shutil.copytree(base_rootfs, rootfs)

    native_bins = os.path.join(repo, "runtime", "sdk", "native-bins", arch)
    for name in ("clang", "clang++", "ld.lld", "clangd", "cmake", "ninja"):
        src = os.path.join(native_bins, "bin", name)
        if not os.path.isfile(src):
            raise RuntimeError(f"Missing native binary: {src}")
        dst = os.path.join(rootfs, "bin", name)
        shutil.copy2(src, dst)
        os.chmod(dst, 0o755)

    # Minimal Clang resource headers (/lib/clang/21/include)
    res_src = os.path.join(native_bins, "lib", "clang", "21", "include")
    res_dst = os.path.join(rootfs, "lib", "clang", "21", "include")
    if os.path.isdir(res_src):
        os.makedirs(os.path.dirname(res_dst), exist_ok=True)
        shutil.copytree(res_src, res_dst)

    # CMake modules (/share/cmake-3.31)
    cmake_share_src = os.path.join(native_bins, "share", "cmake-3.31")
    cmake_share_dst = os.path.join(rootfs, "share", "cmake-3.31")
    if not os.path.isdir(cmake_share_src):
        raise RuntimeError(f"Missing CMake share dir: {cmake_share_src}")
    os.makedirs(os.path.dirname(cmake_share_dst), exist_ok=True)
    shutil.copytree(cmake_share_src, cmake_share_dst)

    # Sysroot (/sdk/sysroot/include + /sdk/sysroot/lib) and matching runtime DSOs in /lib
    sysroot_src = os.path.join(repo, "runtime", "sdk", "sysroot", arch)
    sysroot_dst = os.path.join(rootfs, "sdk", "sysroot")
    for sub in ("include", "lib"):
        src_sub = os.path.join(sysroot_src, sub)
        dst_sub = os.path.join(sysroot_dst, sub)
        if os.path.exists(dst_sub):
            shutil.rmtree(dst_sub)
        shutil.copytree(src_sub, dst_sub)

    for rt_so in ("ld-dino.so", "libc.so", "libc++.so.1", "libc++abi.so.1", "libunwind.so.1"):
        src_so = os.path.join(sysroot_src, "lib", rt_so)
        if os.path.isfile(src_so):
            shutil.copy2(src_so, os.path.join(rootfs, "lib", rt_so))
            os.chmod(os.path.join(rootfs, "lib", rt_so), 0o755)

    # C++23 + Loom shader test project (/work/app)
    app_dir = os.path.join(rootfs, "work", "app")
    os.makedirs(os.path.join(app_dir, "src"), exist_ok=True)
    os.makedirs(os.path.join(app_dir, "shaders"), exist_ok=True)
    os.makedirs(os.path.join(rootfs, "work", "build"), exist_ok=True)
    os.makedirs(os.path.join(rootfs, "tmp"), exist_ok=True)

    with open(os.path.join(app_dir, "CMakeLists.txt"), "w") as f:
        f.write(TEST_CMAKE)
    with open(os.path.join(app_dir, "shaders", "glass.loom"), "w") as f:
        f.write(TEST_SHADER)
    with open(os.path.join(app_dir, "src", "main.cpp"), "w") as f:
        f.write(TEST_MAIN_CPP)

    inodes = count_inodes(rootfs)
    print(f"[e2e:{arch}] Staged rootfs inode count: {inodes} / 4096")
    if inodes >= 4096:
        raise RuntimeError(f"DinoFS inode count {inodes} >= 4096!")
    return rootfs


def build_qemu_cmd(repo: str, arch: str, work_dir: str, rootfs: str, ram: int, disk_mb: int) -> list[str]:
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{arch}")
    esp_dst = os.path.join(work_dir, "esp")
    if os.path.exists(esp_dst):
        shutil.rmtree(esp_dst)
    shutil.copytree(os.path.join(forge_dir, "esp"), esp_dst)

    disk_img = os.path.join(work_dir, "v1-disk.img")
    xtask_bin = os.path.join(repo, "target", "debug", "xtask")
    mkfs_cmd = [xtask_bin] if os.path.exists(xtask_bin) else ["cargo", "run", "-p", "xtask", "--"]
    mkfs_cmd += ["mkfs", "--out", disk_img, "--disk-mb", str(disk_mb), "--rootfs", rootfs]
    subprocess.run(mkfs_cmd, cwd=repo, check=True)

    nvme_src = os.path.join(forge_dir, "nvme-disk.img")
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    if not os.path.exists(nvme_dst):
        if os.path.exists(nvme_src):
            shutil.copy2(nvme_src, nvme_dst)
        else:
            with open(nvme_dst, "wb") as f:
                f.write(b"DINOFORGE_NVME_2.0_OK" + b"\x00" * (2 * 1024 * 1024 - 19))

    qemu_bin = f"/opt/homebrew/bin/qemu-system-{arch}"
    if not os.path.exists(qemu_bin):
        qemu_bin = f"qemu-system-{arch}"

    if arch == "aarch64":
        return [
            qemu_bin,
            "-accel", "hvf",
            "-machine", "virt,gic-version=3,highmem=on",
            "-cpu", "host",
            "-smp", "4",
            "-m", f"{ram}M",
            "-no-reboot",
            "-bios", "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp_dst}",
            "-device", "scsi-hd,drive=esp,bus=scsi0.0",
            "-drive", f"if=none,id=blk0,driver=raw,snapshot=on,file.driver=file,file.filename={disk_img},file.locking=off",
            "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive", f"if=none,id=nvme0,driver=raw,snapshot=on,file.driver=file,file.filename={nvme_dst},file.locking=off",
            "-device", "nvme,drive=nvme0,serial=DINOFORGEARM1",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-display", "none",
            "-serial", "stdio",
        ]

    ovmf_code = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
    ovmf_vars_src = os.path.join(forge_dir, "ovmf-vars.fd")
    if not os.path.exists(ovmf_vars_src):
        ovmf_vars_src = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
    ovmf_vars = os.path.join(work_dir, "ovmf-vars.fd")
    shutil.copy2(ovmf_vars_src, ovmf_vars)
    return [
        qemu_bin,
        "-machine", "q35",
        "-cpu", "max",
        "-smp", "4",
        "-m", f"{ram}M",
        "-no-reboot",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
        "-drive", f"format=raw,file=fat:rw:{esp_dst}",
        "-drive", f"if=none,id=blk0,driver=raw,snapshot=on,file.driver=file,file.filename={disk_img},file.locking=off",
        "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
        "-drive", f"if=none,id=nvme0,driver=raw,snapshot=on,file.driver=file,file.filename={nvme_dst},file.locking=off",
        "-device", "nvme,drive=nvme0,serial=DINOFORGE001",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
        "-display", "none",
        "-serial", "stdio",
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", choices=["aarch64", "x86_64"], required=True)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--ram", type=int, default=3072)
    parser.add_argument("--disk-mb", type=int, default=1024)
    parser.add_argument("--cmake-trace", action="store_true")
    parser.add_argument("--cmd", action="append", default=[])
    parser.add_argument("--file", action="append", default=[])
    args = parser.parse_args()

    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
    work_dir = os.path.join(repo, "target", "b2u4a-work", f"qemu-{args.arch}")
    os.makedirs(work_dir, exist_ok=True)

    rootfs = stage_rootfs(repo, args.arch, work_dir)
    for spec in args.file:
        rel, content = spec.split(":", 1)
        dst = os.path.join(rootfs, rel.lstrip("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w") as f:
            f.write(content.replace("\\n", "\n"))
    launch_cmd = build_qemu_cmd(repo, args.arch, work_dir, rootfs, args.ram, args.disk_mb)

    cmake_cmd = "/bin/cmake -S /work/app -B /work/build -G Ninja -DCMAKE_SYSTEM_NAME=DinoForge"
    if args.cmake_trace:
        cmake_cmd += " --trace-expand"
    if args.cmd:
        commands = [(c, "") for c in args.cmd]
    else:
        commands = [
            (
                cmake_cmd,
                "Build files have been written to: /work/build",
            ),
            (
                "/bin/ninja -C /work/build",
                "Linking CXX executable dino_loom_app",
            ),
            (
                "/work/build/dino_loom_app",
                "DINO_TOOLCHAIN_E2E_OK sum=100 unwind=1",
            ),
            (
                "/bin/clangd --compile-commands-dir=/work/build --check=/work/app/src/main.cpp",
                "All checks completed, 0 errors",
            ),
        ]

    master, slave = pty.openpty()
    proc = subprocess.Popen(
        launch_cmd,
        cwd=repo,
        stdin=slave,
        stdout=slave,
        stderr=subprocess.STDOUT,
        preexec_fn=os.setsid,
    )
    os.close(slave)

    buf = bytearray()
    step = -1
    step_start_idx = 0
    all_passed = False
    start = time.monotonic()

    try:
        while time.monotonic() - start < float(args.timeout):
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                buf.extend(chunk)
                text = buf.decode("utf-8", errors="replace")

                if step == -1:
                    idx = text.find("dinoforge> accel")
                    if idx != -1 and "dinoforge> " in text[idx + 16:]:
                        step = 0
                        step_start_idx = len(text)
                        time.sleep(0.2)
                        os.write(master, (commands[0][0] + "\n").encode("utf-8"))
                else:
                    sub = text[step_start_idx:]
                    expected = commands[step][1]
                    if expected in sub and "dinoforge> " in sub[sub.find(expected):]:
                        step += 1
                        if step >= len(commands):
                            all_passed = True
                            time.sleep(0.2)
                            os.write(master, b"exit\n")
                            time.sleep(0.4)
                            break
                        step_start_idx = len(text)
                        time.sleep(0.1)
                        os.write(master, (commands[step][0] + "\n").encode("utf-8"))
                    elif "[FAULT]" in sub or "PANIC" in sub:
                        time.sleep(0.5)
                        break
                    elif " failed: -" in sub and "dinoforge> " in sub[sub.find(" failed: -"):]:
                        time.sleep(0.2)
                        break
                    elif "Configuring incomplete, errors occurred!" in sub and "dinoforge> " in sub[sub.find("Configuring incomplete"):]:
                        time.sleep(0.2)
                        break
                    elif "ninja: build stopped" in sub and "dinoforge> " in sub[sub.find("ninja: build stopped"):]:
                        time.sleep(0.2)
                        break
            if proc.poll() is not None:
                break
    finally:
        try:
            os.close(master)
        except OSError:
            pass
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()

    print(f"\n[e2e:{args.arch}] Result: {'PASS' if all_passed else 'FAIL'} (step={step}/{len(commands)})")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
