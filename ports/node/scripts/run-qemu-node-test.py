#!/usr/bin/env python3
"""
Boots DinoForgeOS in QEMU (aarch64 or x86_64) with >=512 MiB DinoFS disk,
runs:
  1. /bin/test_libuv (libuv v1.49.2 async + timer + zero-fork uv_spawn)
  2. /bin/node -e "console.log('NODE_OK', process.arch, process.platform)"
  3. /bin/node /tests/node_qemu_suite.js (W^X JIT + async fs + http + child_process + test_napi.node)
  4. /bin/node /usr/lib/node_modules/typescript/bin/tsc --version
Cleanly shuts down QEMU and guarantees zero stray qemu-system-* processes.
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


def build_qemu_cmd(repo: str, args: argparse.Namespace) -> list[str]:
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{args.arch}")
    work_dir = os.path.join(repo, "target", "node-work", f"qemu-{args.arch}")
    os.makedirs(work_dir, exist_ok=True)

    esp_src = os.path.join(forge_dir, "esp")
    esp_dst = os.path.join(work_dir, "esp")
    if os.path.exists(esp_dst):
        shutil.rmtree(esp_dst)
    shutil.copytree(esp_src, esp_dst)

    rootfs_src = os.path.join(forge_dir, "rootfs")
    disk_img = os.path.join(work_dir, "v1-disk.img")
    xtask_bin = os.path.join(repo, "target", "debug", "xtask")
    mkfs_cmd = [xtask_bin] if os.path.exists(xtask_bin) else ["cargo", "run", "-p", "xtask", "--"]
    mkfs_cmd += ["mkfs", "--out", disk_img, "--disk-mb", str(args.disk_mb), "--rootfs", rootfs_src]
    subprocess.run(mkfs_cmd, cwd=repo, check=True)

    nvme_src = os.path.join(forge_dir, "nvme-disk.img")
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    if not os.path.exists(nvme_dst):
        if os.path.exists(nvme_src):
            shutil.copy2(nvme_src, nvme_dst)
        else:
            with open(nvme_dst, "wb") as f:
                f.write(b"DINOFORGE_NVME_2.0_OK" + b"\x00" * (2 * 1024 * 1024 - 19))

    qemu_bin = f"/opt/homebrew/bin/qemu-system-{args.arch}"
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
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--ram", type=int, default=2048)
    parser.add_argument("--disk-mb", type=int, default=512)
    args = parser.parse_args()

    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
    launch_cmd = build_qemu_cmd(repo, args)

    commands = [
        ("test_libuv", "LIBUV_DINOFORGE_OK"),
        ("node -e \"console.log('NODE_OK', process.arch, process.platform)\"", "NODE_OK "),
        ("node /tests/node_qemu_suite.js", "NODE_QEMU_SUITE_PASSED"),
        ("node /usr/lib/node_modules/typescript/bin/tsc --version", "Version "),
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
                    elif "[FAULT]" in sub or "PANIC" in sub or "NODE_QEMU_SUITE_FAILED" in sub:
                        time.sleep(0.5)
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
