#!/usr/bin/env python3
"""
Boots DinoForgeOS in isolated QEMU (aarch64 or x86_64) under target/b2u4b-work/qemu-<arch>,
stages /bin/python3, /lib/python313.zip, /lib/libdinoforge_loom_py.so,
/lib/python3.13/lib-dynload/*.so, and /bin/test_python_ffi, and verifies:
  1. /bin/python3 --version
  2. /bin/python3 -c "import sys, os, json, hashlib, socket, threading, subprocess, dinoforge.loom; ..."
  3. /bin/python3 /tests/python_qemu_suite.py
  4. /bin/test_python_ffi
Cleanly kills and reaps QEMU with zero stray qemu-system-* processes.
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


def stage_work_dir(repo: str, arch: str, disk_mb: int) -> tuple[str, str, str]:
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{arch}")
    work_dir = os.path.join(repo, "target", "b2u4b-work", f"qemu-{arch}")
    py_out = os.path.join(repo, "ports", "python", "out", arch)
    sysroot_lib = os.path.join(repo, "runtime", "sdk", "sysroot", arch, "lib")

    if not os.path.isdir(os.path.join(forge_dir, "esp")) or not os.path.isdir(os.path.join(forge_dir, "rootfs")):
        raise RuntimeError(f"Missing target/forge/qemu-{arch} build artifacts. Run `cargo run -p xtask -- build --profile qemu-{arch}` first.")

    os.makedirs(work_dir, exist_ok=True)

    esp_src = os.path.join(forge_dir, "esp")
    esp_dst = os.path.join(work_dir, "esp")
    if os.path.exists(esp_dst):
        shutil.rmtree(esp_dst)
    shutil.copytree(esp_src, esp_dst)

    rootfs_src = os.path.join(forge_dir, "rootfs")
    rootfs_dst = os.path.join(work_dir, "rootfs")
    if os.path.exists(rootfs_dst):
        shutil.rmtree(rootfs_dst)
    shutil.copytree(rootfs_src, rootfs_dst)

    # Ensure core sysroot runtime shared libs are present in /lib
    os.makedirs(os.path.join(rootfs_dst, "lib"), exist_ok=True)
    for libname in ("ld-dino.so", "libc.so", "libunwind.so.1", "libc++abi.so.1", "libc++.so.1"):
        src_lib = os.path.join(sysroot_lib, libname)
        if os.path.isfile(src_lib):
            shutil.copy2(src_lib, os.path.join(rootfs_dst, "lib", libname))

    # Stage ports/python/out/<arch> binaries, libs, zip stdlib, and lib-dynload
    os.makedirs(os.path.join(rootfs_dst, "bin"), exist_ok=True)
    os.makedirs(os.path.join(rootfs_dst, "tmp"), exist_ok=True)
    os.makedirs(os.path.join(rootfs_dst, "tests"), exist_ok=True)

    shutil.copy2(os.path.join(py_out, "bin", "python3"), os.path.join(rootfs_dst, "bin", "python3"))
    shutil.copy2(os.path.join(py_out, "bin", "test_python_ffi"), os.path.join(rootfs_dst, "bin", "test_python_ffi"))
    shutil.copy2(os.path.join(py_out, "lib", "libdinoforge_loom_py.so"), os.path.join(rootfs_dst, "lib", "libdinoforge_loom_py.so"))
    shutil.copy2(os.path.join(py_out, "lib", "python313.zip"), os.path.join(rootfs_dst, "lib", "python313.zip"))

    dynload_src = os.path.join(py_out, "lib", "python3.13", "lib-dynload")
    dynload_dst = os.path.join(rootfs_dst, "lib", "python3.13", "lib-dynload")
    if os.path.exists(dynload_dst):
        shutil.rmtree(dynload_dst)
    shutil.copytree(dynload_src, dynload_dst)

    suite_src = os.path.join(repo, "ports", "python", "tests", "python_qemu_suite.py")
    shutil.copy2(suite_src, os.path.join(rootfs_dst, "tests", "python_qemu_suite.py"))

    disk_img = os.path.join(work_dir, "v1-disk.img")
    xtask_bin = os.path.join(repo, "target", "debug", "xtask")
    mkfs_cmd = [xtask_bin] if os.path.exists(xtask_bin) else ["cargo", "run", "-p", "xtask", "--"]
    mkfs_cmd += ["mkfs", "--out", disk_img, "--disk-mb", str(disk_mb), "--rootfs", rootfs_dst]
    subprocess.run(mkfs_cmd, cwd=repo, check=True)

    nvme_src = os.path.join(forge_dir, "nvme-disk.img")
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    if not os.path.exists(nvme_dst):
        if os.path.exists(nvme_src):
            shutil.copy2(nvme_src, nvme_dst)
        else:
            with open(nvme_dst, "wb") as f:
                f.write(b"DINOFORGE_NVME_2.0_OK" + b"\x00" * (2 * 1024 * 1024 - 19))

    return work_dir, esp_dst, disk_img


def build_qemu_cmd(repo: str, args: argparse.Namespace) -> list[str]:
    work_dir, esp_dst, disk_img = stage_work_dir(repo, args.arch, args.disk_mb)
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{args.arch}")

    qemu_bin = os.environ.get("QEMU_BIN") or f"/opt/homebrew/bin/qemu-system-{args.arch}"
    if not os.path.exists(qemu_bin):
        qemu_bin = f"qemu-system-{args.arch}"

    if args.arch == "aarch64":
        bios = "/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
        return [
            qemu_bin,
            "-accel", "hvf",
            "-machine", "virt,gic-version=3,highmem=on",
            "-cpu", "host",
            "-smp", "4",
            "-m", f"{args.ram}M",
            "-no-reboot",
            "-bios", bios,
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
        "-m", f"{args.ram}M",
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
    parser.add_argument("--arch", choices=["aarch64", "x86_64"], default="aarch64")
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--ram", type=int, default=2048)
    parser.add_argument("--disk-mb", type=int, default=512)
    args = parser.parse_args()

    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
    launch_cmd = build_qemu_cmd(repo, args)

    inline_py = (
        "import sys,os,json,hashlib,socket,threading,subprocess,dinoforge.loom\n"
        "r=subprocess.run(['/bin/python3','-c','import sys;sys.exit(7)'])\n"
        "t=dinoforge.loom.Tensor.from_list([[1,2],[3,4]])\n"
        "print('INLINE_OK',sys.version.split()[0],r.returncode,t.is_zero_copy,hashlib.sha256(json.dumps((t@t).to_list()).encode()).hexdigest()[:8])"
    )
    inline_smoke = "/bin/python3 -c " + f"exec({inline_py!r})".replace(" ", "\\x20")
    assert len(inline_smoke) < 512, f"inline_smoke too long ({len(inline_smoke)})"

    commands = [
        ("/bin/python3 --version", "Python 3.13."),
        (inline_smoke, "INLINE_OK 3.13."),
        ("/bin/python3 /tests/python_qemu_suite.py", "PYTHON_QEMU_SUITE_PASSED"),
        ("/bin/test_python_ffi", "All DinoForgeOS Python C-ABI tests passed!"),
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
                    elif "[FAULT]" in sub or "PANIC" in sub or "AssertionError" in sub or "Traceback" in sub:
                        # Wait briefly for full traceback output before exiting
                        time.sleep(0.5)
                        try:
                            while select.select([master], [], [], 0.1)[0]:
                                extra = os.read(master, 4096)
                                if not extra:
                                    break
                                sys.stdout.buffer.write(extra)
                                sys.stdout.buffer.flush()
                        except OSError:
                            pass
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

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
