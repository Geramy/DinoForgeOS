#!/usr/bin/env python3
"""
run_ae05_qemu.py — Event-Driven Isolated DinoForgeOS `dinoforgeos-ae0.5` QEMU Runner.

Stages cleanly into `target/ae05-work/qemu-<arch>/` from `target/forge/qemu-<arch>/`
(never touching `target/forge/`, never using `hostfwd` port bindings), injects
`/bin/dino_ae05_bench` from `target/ae05-work/<arch>/bin/dino_ae05_bench`, packs
`dinofs.img`, boots QEMU with `-qmp unix:<qmp.sock>,server=on,wait=off`, reacts
immediately on serial stream completion hooks (`dinoforge>` -> launch;
`[dino_ae05_bench] E2E_AE05_PASS` / `E2E_AE05_FAIL` -> immediate QMP `quit`),
extracts `DINO_AE05_BENCH_JSON_BEGIN .. END` to `target/ae05-work/dino_ae05_bench_<arch>.json`,
and enforces `--timeout` strictly as a hung-VM watchdog with zero blind sleeps.

Per AGENTS.md §10.6, defaults to the host's native CPU architecture (`aarch64` with
`-accel hvf` on Apple Silicon macOS).
"""
import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path


def native_arch() -> str:
    m = platform.machine().lower()
    if m in ("arm64", "aarch64"):
        return "aarch64"
    return "x86_64"


def find_firmware(arch: str) -> tuple[Path, Path | None]:
    candidates = [
        Path("/opt/homebrew/share/qemu"),
        Path("/usr/local/share/qemu"),
        Path("/usr/share/qemu"),
        Path("/usr/share/OVMF"),
    ]
    if arch == "aarch64":
        for d in candidates:
            for name in ("edk2-aarch64-code.fd", "QEMU_EFI.fd"):
                p = d / name
                if p.exists():
                    return p, None
        raise FileNotFoundError("Could not find edk2-aarch64-code.fd")
    for d in candidates:
        code = d / "edk2-x86_64-code.fd"
        for vname in ("edk2-x86_64-vars.fd", "edk2-i386-vars.fd"):
            vf = d / vname
            if code.exists() and vf.exists():
                return code, vf
    raise FileNotFoundError("Could not find edk2-x86_64-{code,vars}.fd")


def qmp_quit(qmp_sock: Path) -> bool:
    if not qmp_sock.exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect(str(qmp_sock))
            s.recv(4096)
            s.sendall(b'{"execute":"qmp_capabilities"}\n')
            s.recv(4096)
            s.sendall(b'{"execute":"quit"}\n')
            return True
    except OSError:
        return False


def stage_ae05_work(
    repo_root: Path, arch: str, disk_mb: int, nvme_mb: int
) -> tuple[Path, Path, Path, Path]:
    profile = f"qemu-{arch}"
    forge_dir = repo_root / "target" / "forge" / profile
    bench_bin = repo_root / "target" / "ae05-work" / arch / "bin" / "dino_ae05_bench"
    work_dir = repo_root / "target" / "ae05-work" / profile

    if not (forge_dir / "esp").is_dir() or not (forge_dir / "rootfs").is_dir():
        raise RuntimeError(f"Missing {forge_dir}; wait for xtask build --profile {profile}")
    if not bench_bin.is_file():
        raise RuntimeError(f"Missing {bench_bin}; compile dino_ae05_bench for {arch} first")

    work_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("esp", "rootfs"):
        p = work_dir / sub
        if p.exists():
            shutil.rmtree(p)
    for fsub in ("dinofs.img", "nvme-disk.img", "serial.log", "ovmf-vars.fd", "qmp.sock"):
        (work_dir / fsub).unlink(missing_ok=True)

    esp_dir = work_dir / "esp"
    rootfs_dir = work_dir / "rootfs"
    shutil.copytree(forge_dir / "esp", esp_dir)
    shutil.copytree(forge_dir / "rootfs", rootfs_dir, symlinks=False)

    (rootfs_dir / "bin").mkdir(parents=True, exist_ok=True)
    shutil.copy2(bench_bin, rootfs_dir / "bin" / "dino_ae05_bench")

    disk_img = work_dir / "dinofs.img"
    subprocess.run(
        [
            "cargo",
            "run",
            "--offline",
            "-p",
            "xtask",
            "--",
            "mkfs",
            "--out",
            str(disk_img),
            "--disk-mb",
            str(disk_mb),
            "--rootfs",
            str(rootfs_dir),
        ],
        cwd=repo_root,
        check=True,
    )

    nvme_img = work_dir / "nvme-disk.img"
    with nvme_img.open("wb") as f:
        f.write(b"DINOFORGE_NVME_2.0_OK::AE05\x00")
        f.truncate(nvme_mb * 1024 * 1024)

    return work_dir, esp_dir, disk_img, nvme_img


def run_arch(
    repo_root: Path,
    arch: str,
    ram_mb: int,
    oversub: float,
    chunk_mb: int,
    file_mb: int,
    disk_mb: int,
    nvme_mb: int,
    timeout_secs: int,
    tcg: bool,
) -> dict:
    if arch != native_arch() and not tcg:
        raise RuntimeError(
            f"Refusing cross-arch live QEMU ({arch} on {native_arch()} host) per AGENTS.md §10.6; "
            "pass --tcg only on dedicated CI."
        )

    work_dir, esp_dir, disk_img, nvme_img = stage_ae05_work(repo_root, arch, disk_mb, nvme_mb)
    fw_code, fw_vars_tpl = find_firmware(arch)
    qmp_sock = work_dir / "qmp.sock"
    serial_log = work_dir / "serial.log"

    if arch == "aarch64":
        qemu_bin = os.environ.get("QEMU_BIN", "/opt/homebrew/bin/qemu-system-aarch64")
        if not Path(qemu_bin).exists():
            qemu_bin = shutil.which("qemu-system-aarch64") or qemu_bin
        use_hvf = not tcg and platform.system() == "Darwin" and platform.machine() == "arm64"
        accel_args = ["-accel", "hvf", "-cpu", "host"] if use_hvf else ["-cpu", "cortex-a72"]
        cmd = [
            qemu_bin,
            *accel_args,
            "-machine", "virt,gic-version=3,highmem=on",
            "-smp", "4",
            "-m", f"{ram_mb}M",
            "-no-reboot",
            "-bios", str(fw_code),
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp_dir}",
            "-device", "scsi-hd,drive=esp,bus=scsi0.0",
            "-drive", f"if=none,id=blk0,format=raw,file={disk_img}",
            "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive", f"if=none,id=nvme0,format=raw,file={nvme_img}",
            "-device", "nvme,drive=nvme0,serial=DINOFORGEAE05",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-vga", "none",
            "-device", "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
            "-display", "none",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-serial", "stdio",
        ]
    else:
        qemu_bin = os.environ.get("QEMU_BIN", "/opt/homebrew/bin/qemu-system-x86_64")
        if not Path(qemu_bin).exists():
            qemu_bin = shutil.which("qemu-system-x86_64") or qemu_bin
        ovmf_vars = work_dir / "ovmf-vars.fd"
        assert fw_vars_tpl is not None
        shutil.copy2(fw_vars_tpl, ovmf_vars)
        cmd = [
            qemu_bin,
            "-machine", "q35",
            "-cpu", "max",
            "-smp", "4",
            "-m", f"{ram_mb}M",
            "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={fw_code}",
            "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
            "-drive", f"format=raw,file=fat:rw:{esp_dir}",
            "-drive", f"if=none,id=blk0,format=raw,file={disk_img}",
            "-device", "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive", f"if=none,id=nvme0,format=raw,file={nvme_img}",
            "-device", "nvme,drive=nvme0,serial=DINOFORGEAE05",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-vga", "none",
            "-device", "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
            "-display", "none",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-serial", "stdio",
        ]

    print(
        f"[ae05-qemu:{arch}] Launching {qemu_bin} (ram={ram_mb}M, oversub={oversub:.2f}x, watchdog={timeout_secs}s)..."
    )
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )

    chunks: list[str] = []
    stream_eof = False
    cond = threading.Condition()
    log_fp = serial_log.open("w", encoding="utf-8", errors="replace")

    def reader() -> None:
        nonlocal stream_eof
        assert proc.stdout is not None
        while True:
            b = proc.stdout.read(512)
            if not b:
                break
            s = b.decode("utf-8", errors="replace")
            log_fp.write(s)
            log_fp.flush()
            with cond:
                chunks.append(s)
                cond.notify_all()
        with cond:
            stream_eof = True
            cond.notify_all()

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    try:
        deadline = time.monotonic() + timeout_secs
        prompt_sent = False
        done_hook = False

        with cond:
            while True:
                full = "".join(chunks)

                if (
                    not prompt_sent
                    and "[init] started /services/serviced" in full
                    and "dinoforge>" in full.split("[init] started /services/serviced", 1)[1]
                ):
                    assert proc.stdin is not None
                    cmd_str = (
                        f"/bin/dino_ae05_bench --ram-mb {ram_mb} --oversub {oversub} "
                        f"--chunk-mb {chunk_mb} --file-mb {file_mb}\n"
                    )
                    proc.stdin.write(cmd_str.encode("utf-8"))
                    proc.stdin.flush()
                    prompt_sent = True
                    print(f"[ae05-qemu:{arch}] Sent immediately on prompt: {cmd_str.strip()}")

                if prompt_sent:
                    if (
                        "[dino_ae05_bench] E2E_AE05_PASS" in full
                        or "[dino_ae05_bench] E2E_AE05_FAIL" in full
                    ):
                        done_hook = True
                        break
                    tail = full.split("[init] started /services/serviced", 1)[-1]
                    if "spawn /bin/dino_ae05_bench failed:" in tail:
                        done_hook = True
                        break
                    if "/bin/dino_ae05_bench" in tail:
                        after_cmd = tail.split("/bin/dino_ae05_bench", 1)[1]
                        if "\ndinoforge>" in after_cmd and "DINO_AE05_BENCH_JSON_END" not in after_cmd:
                            done_hook = True
                            break

                if stream_eof or proc.poll() is not None:
                    break

                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                cond.wait(timeout=rem)

        full = "".join(chunks)
        if done_hook and qmp_quit(qmp_sock):
            print(f"[ae05-qemu:{arch}] Completion hook received -> QMP quit sent")

        m = re.search(
            r"DINO_AE05_BENCH_JSON_BEGIN\s*(\{.*?\})\s*DINO_AE05_BENCH_JSON_END",
            full,
            flags=re.DOTALL,
        )
        if not m:
            raise RuntimeError(
                f"ae0.5 benchmark did not emit JSON within {timeout_secs}s watchdog (see {serial_log})"
            )
        data = json.loads(m.group(1))
        out_json = repo_root / "target" / "ae05-work" / f"dino_ae05_bench_{arch}.json"
        out_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"[ae05-qemu:{arch}] Saved {out_json}")
        if "[dino_ae05_bench] E2E_AE05_FAIL" in full or not data.get("pass", False):
            raise RuntimeError(f"ae0.5 benchmark reported E2E_AE05_FAIL (see {serial_log})")
        return data
    finally:
        try:
            if proc.poll() is None:
                if not qmp_quit(qmp_sock):
                    proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
        finally:
            t.join(timeout=2)
            log_fp.close()
            qmp_sock.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=["aarch64", "x86_64"], default=native_arch())
    ap.add_argument("--ram", type=int, default=640)
    ap.add_argument("--oversub", type=float, default=2.5)
    ap.add_argument("--chunk-mb", type=int, default=16)
    ap.add_argument("--file-mb", type=int, default=2)
    ap.add_argument("--disk-mb", type=int, default=256)
    ap.add_argument("--nvme-mb", type=int, default=2048)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--tcg", action="store_true")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    run_arch(
        repo_root,
        args.arch,
        args.ram,
        args.oversub,
        args.chunk_mb,
        args.file_mb,
        args.disk_mb,
        args.nvme_mb,
        args.timeout,
        args.tcg,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
