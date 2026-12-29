#!/usr/bin/env python3
"""
Verifies compiled Rust `std` binaries (`rust_std_smoke`, `rust_std_smoke_abort`,
and `rust_cpp_ffi`) inside live QEMU (`aarch64` or `x86_64`) with strict timeout
and process cleanup.
"""
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


def qemu_cmd(repo_root: Path, arch: str) -> list[str]:
    out_dir = repo_root / "target" / "forge" / f"qemu-{arch}"
    esp_dir = out_dir / "esp"
    disk_img = out_dir / "v1-disk.img"
    nvme_img = out_dir / "nvme-disk.img"

    if not esp_dir.is_dir() or not disk_img.is_file():
        raise RuntimeError(
            f"Missing built profile artifacts in {out_dir}; run `cargo run -p xtask -- build --profile qemu-{arch}` first"
        )

    if arch == "aarch64":
        qbin = os.environ.get("QEMU_BIN") or "/opt/homebrew/bin/qemu-system-aarch64"
        if not Path(qbin).exists():
            qbin = shutil.which("qemu-system-aarch64") or qbin
        fw = next(
            p
            for p in [
                "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
                "/usr/local/share/qemu/edk2-aarch64-code.fd",
                "/usr/share/AAVMF/AAVMF_CODE.fd",
            ]
            if Path(p).exists()
        )
        cmd = [qbin]
        if sys.platform == "darwin":
            cmd += ["-accel", "hvf", "-machine", "virt,gic-version=3,highmem=on", "-cpu", "host"]
        else:
            cmd += ["-machine", "virt,gic-version=3", "-cpu", "cortex-a72"]
        cmd += [
            "-smp", "2", "-m", "1024M", "-no-reboot",
            "-bios", fw,
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp_dir}",
            "-device", "scsi-hd,drive=esp,bus=scsi0.0",
            "-drive", f"if=none,id=blk0,driver=raw,snapshot=on,file.driver=file,file.filename={disk_img},file.locking=off",
            "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive", f"if=none,id=nvme0,driver=raw,snapshot=on,file.driver=file,file.filename={nvme_img},file.locking=off",
            "-device", "nvme,drive=nvme0,serial=DINOFORGEARM1",
            "-netdev", "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
            "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-display", "none", "-serial", "stdio",
        ]
        return cmd

    if arch == "x86_64":
        qbin = os.environ.get("QEMU_BIN") or "/opt/homebrew/bin/qemu-system-x86_64"
        if not Path(qbin).exists():
            qbin = shutil.which("qemu-system-x86_64") or qbin
        code = next(
            p
            for p in [
                "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
                "/usr/local/share/qemu/edk2-x86_64-code.fd",
                "/usr/share/OVMF/OVMF_CODE.fd",
            ]
            if Path(p).exists()
        )
        vars_fd = out_dir / "ovmf-vars.fd"
        if not vars_fd.exists():
            vars_src = next(
                p
                for p in [
                    "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
                    "/usr/local/share/qemu/edk2-i386-vars.fd",
                    "/usr/share/OVMF/OVMF_VARS.fd",
                ]
                if Path(p).exists()
            )
            shutil.copy2(vars_src, vars_fd)
        return [
            qbin,
            "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "1024M", "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_fd}",
            "-drive", f"format=raw,file=fat:rw:{esp_dir}",
            "-drive", f"if=none,id=blk0,driver=raw,snapshot=on,file.driver=file,file.filename={disk_img},file.locking=off",
            "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive", f"if=none,id=nvme0,driver=raw,snapshot=on,file.driver=file,file.filename={nvme_img},file.locking=off",
            "-device", "nvme,drive=nvme0,serial=DINOFORGE001",
            "-netdev", "user,id=net0,guestfwd=tcp:10.0.2.100:80-cmd:printf 'HTTP/1.0 200 OK\\r\\n\\r\\nDinoForgeOS Live TCP/HTTP OK!'",
            "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-display", "none", "-vga", "none", "-serial", "stdio",
        ]

    raise ValueError(f"Unsupported arch: {arch}")


def verify_arch(repo_root: Path, arch: str, timeout_s: int = 45) -> None:
    cmd = qemu_cmd(repo_root, arch)
    print(f"[qemu-verify:{arch}] Launching: {' '.join(cmd)}")
    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)

    def _kill_child(*_args: object) -> None:
        if proc.poll() is None:
            proc.kill()
        raise SystemExit(1)

    prev_term = signal.signal(signal.SIGTERM, _kill_child)
    prev_int = signal.signal(signal.SIGINT, _kill_child)

    buf = ""
    deadline = time.monotonic() + timeout_s
    stage = 0
    # Stages:
    # 0 -> wait for interactive `dinoforge> ` after startup script
    # 1 -> run `rust_cpp_ffi`, wait for `[rust_cpp_ffi] ALL_FFI_TESTS_PASSED` and prompt
    # 2 -> run `rust_std_smoke_abort`, wait for `[rust_std_smoke] ALL_STD_TESTS_PASSED` and prompt
    # 3 -> run `rust_std_smoke`, wait for `[rust_std_smoke] ALL_STD_TESTS_PASSED`
    passed = {"unwind": False, "abort": False, "ffi": False}

    def read_chunk(wait_s: float) -> str:
        r, _, _ = select.select([master_fd], [], [], wait_s)
        if master_fd in r:
            try:
                data = os.read(master_fd, 4096)
                if data:
                    text = data.decode("utf-8", errors="replace")
                    sys.stdout.write(text)
                    sys.stdout.flush()
                    return text
            except OSError:
                pass
        return ""

    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            chunk = read_chunk(0.1)
            if chunk:
                buf += chunk

            if stage == 0:
                # Startup script ends with `accel` then prints `dinoforge> `
                if "loom-rt:" in buf and buf.rstrip(" ").endswith("dinoforge>"):
                    buf = ""
                    os.write(master_fd, b"rust_cpp_ffi\n")
                    stage = 1
            elif stage == 1:
                if buf.rstrip(" ").endswith("dinoforge>"):
                    passed["ffi"] = "[rust_cpp_ffi] ALL_FFI_TESTS_PASSED" in buf
                    buf = ""
                    os.write(master_fd, b"rust_std_smoke_abort\n")
                    stage = 2
            elif stage == 2:
                if buf.rstrip(" ").endswith("dinoforge>"):
                    passed["abort"] = "[rust_std_smoke] ALL_STD_TESTS_PASSED" in buf
                    buf = ""
                    os.write(master_fd, b"rust_std_smoke\n")
                    stage = 3
            elif stage == 3:
                if "[rust_std_smoke] ALL_STD_TESTS_PASSED" in buf:
                    passed["unwind"] = True
                    break
                if buf.rstrip(" ").endswith("dinoforge>"):
                    break

        if not all(passed.values()):
            raise RuntimeError(
                f"[qemu-verify:{arch}] Incomplete pass status={passed} at stage={stage}"
            )
        print(f"\n[qemu-verify:{arch}] VERIFIED ALL RUST STD + C++23 FFI TESTS PASSED!")
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    arch_arg = sys.argv[1] if len(sys.argv) > 1 else "all"
    timeout_s = int(sys.argv[2]) if len(sys.argv) > 2 else 45
    arches = ["aarch64", "x86_64"] if arch_arg == "all" else [arch_arg]
    for a in arches:
        verify_arch(repo_root, a, timeout_s=timeout_s)


if __name__ == "__main__":
    main()
