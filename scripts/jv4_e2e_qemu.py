#!/usr/bin/env python3
"""
Deterministic, strictly event-driven QEMU + Host PKI E2E harness for dinoforgeos-jv4.5.

Covers all 6 acceptance criteria across qemu-aarch64 and qemu-x86_64:
  1. verified-boot : Tier-0 signed kernel boots cleanly with Verified attestation state.
  2. tamper-reject : 1-bit tampered kernel/sig OR wrong-tier (Tier-4 TLS) cert rejected cleanly.
  3. host-pki      : Tier-1 sysconfig.bin, Tier-2 sessiond/userd/sshd, Tier-3 .dpk PKI & CRL checks.
  4. dev-sandbox   : Tier-3/UnlockedDevSandbox hard-rejected (-EPERM) on Tier-2 syscalls & invalid sigs.
  5. dev-sandbox   : Local clang++-compiled C++23 dev binary executes safely in Developer Mode.
  6. ui-screenshot : Settings -> Security -> Boot & PKI renders honest real-time status (QMP PNG).

MANDATORY ZERO-TIMER RULE:
  - ZERO sleep() calls anywhere in this harness.
  - Serial stdout is consumed event-driven line-by-line; actions & QMP screendump/quit fire
    immediately when deterministic markers arrive on the stream.
  - --timeout is strictly an upper-bound hung-VM safety watchdog via threading.Timer.
  - Isolated strictly under target/jv4-work/ (never mutates target/forge/ or peer work dirs).
"""

from __future__ import annotations

import argparse
import atexit
import os
import pathlib
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from typing import Callable


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK_ROOT = REPO_ROOT / "target" / "jv4-work"
PROBE_CPP = REPO_ROOT / "tests" / "jv4" / "pki_sandbox_probe.cpp"

DINO_SIG_HEADER_MAGIC = b"DFSIG01\x00"
DINO_SIG_END_MAGIC = b"DFSIGEND"
DINO_SIG_VERSION = 1

ACTIVE_CHILDREN: set[subprocess.Popen[bytes]] = set()
ACTIVE_SOCKS: set[pathlib.Path] = set()


def _cleanup_all() -> None:
    for proc in list(ACTIVE_CHILDREN):
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
        ACTIVE_CHILDREN.discard(proc)
    for sock in list(ACTIVE_SOCKS):
        try:
            sock.unlink(missing_ok=True)
        except Exception:
            pass
        ACTIVE_SOCKS.discard(sock)


atexit.register(_cleanup_all)


def encode_dfsig_envelope(
    payload_len: int,
    signer_cert_pem: bytes,
    chain_pem: bytes,
    sig_der: bytes,
    tier: int = 0,
    flags: int = 0,
) -> bytes:
    header_len = 40
    footer_len = 16
    total_len = (
        header_len + len(signer_cert_pem) + len(chain_pem) + len(sig_der) + footer_len
    )
    header = struct.pack(
        "<8sIIQIIII",
        DINO_SIG_HEADER_MAGIC,
        DINO_SIG_VERSION,
        tier,
        payload_len,
        len(signer_cert_pem),
        len(chain_pem),
        len(sig_der),
        flags,
    )
    footer = struct.pack("<Q8s", total_len, DINO_SIG_END_MAGIC)
    return header + signer_cert_pem + chain_pem + sig_der + footer


def detect_host_arch() -> str:
    m = os.uname().machine.lower()
    if m in ("arm64", "aarch64"):
        return "aarch64"
    if m in ("x86_64", "amd64"):
        return "x86_64"
    raise RuntimeError(f"unsupported host machine architecture '{m}'")


def resolve_qemu_bin(arch: str) -> str:
    env_bin = os.environ.get("QEMU_BIN", "").strip()
    if env_bin:
        return env_bin
    if arch == "aarch64":
        for p in (
            "/opt/homebrew/bin/qemu-system-aarch64",
            "/usr/local/bin/qemu-system-aarch64",
            "qemu-system-aarch64",
        ):
            if "/" not in p or pathlib.Path(p).exists():
                return p
    elif arch == "x86_64":
        for p in (
            "/opt/homebrew/bin/qemu-system-x86_64",
            "/usr/local/bin/qemu-system-x86_64",
            "qemu-system-x86_64",
        ):
            if "/" not in p or pathlib.Path(p).exists():
                return p
    raise RuntimeError(f"unsupported arch '{arch}'")


def find_ovmf_pair() -> tuple[pathlib.Path, pathlib.Path]:
    for code, vars_f in (
        (
            "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
            "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
        ),
        (
            "/usr/local/share/qemu/edk2-x86_64-code.fd",
            "/usr/local/share/qemu/edk2-i386-vars.fd",
        ),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
    ):
        c_p, v_p = pathlib.Path(code), pathlib.Path(vars_f)
        if c_p.exists() and v_p.exists():
            return c_p, v_p
    raise RuntimeError("OVMF/EDK2 x86_64 firmware not found")


def find_aavmf_code() -> pathlib.Path:
    for code in (
        "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
        "/usr/local/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
    ):
        p = pathlib.Path(code)
        if p.exists():
            return p
    raise RuntimeError("AAVMF/EDK2 aarch64 firmware not found")


def build_qemu_cmd(
    arch: str,
    case_dir: pathlib.Path,
    esp_dir: pathlib.Path,
    disk_img: pathlib.Path,
    nvme_img: pathlib.Path,
    qmp_sock: pathlib.Path,
    ram_mb: int,
    headless: bool = True,
) -> list[str]:
    qemu_bin = resolve_qemu_bin(arch)
    if arch == "x86_64":
        ovmf_code, ovmf_vars_tpl = find_ovmf_pair()
        ovmf_vars = case_dir / "ovmf-vars.fd"
        if not ovmf_vars.exists():
            shutil.copy2(ovmf_vars_tpl, ovmf_vars)
        cmd = [
            qemu_bin,
            "-machine",
            "q35",
            "-cpu",
            "max",
            "-smp",
            "4",
            "-m",
            f"{ram_mb}M",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,file={ovmf_vars}",
            "-drive",
            f"format=raw,file=fat:rw:{esp_dir}",
            "-drive",
            f"if=none,id=blk0,format=raw,file={disk_img}",
            "-device",
            "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive",
            f"if=none,id=nvme0,format=raw,file={nvme_img}",
            "-device",
            "nvme,drive=nvme0,serial=DINOFORGEJV4X",
            "-netdev",
            "user,id=net0",
            "-device",
            "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-device",
            "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
            "-device",
            "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
            "-vga",
            "none",
            "-device",
            "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
            "-serial",
            "stdio",
            "-chardev",
            f"pipe,id=qmp0,path={qmp_sock}",
            "-mon",
            "chardev=qmp0,mode=control",
        ]
    elif arch == "aarch64":
        aavmf = find_aavmf_code()
        cmd = [qemu_bin]
        if sys.platform == "darwin" and os.uname().machine == "arm64":
            cmd += ["-accel", "hvf", "-machine", "virt,gic-version=3,highmem=on", "-cpu", "host"]
        else:
            cmd += ["-machine", "virt,gic-version=3", "-cpu", "cortex-a72"]
        cmd += [
            "-smp",
            "4",
            "-m",
            f"{ram_mb}M",
            "-no-reboot",
            "-bios",
            str(aavmf),
            "-device",
            "virtio-scsi-pci,id=scsi0",
            "-drive",
            f"if=none,id=esp,format=raw,file=fat:rw:{esp_dir}",
            "-device",
            "scsi-hd,drive=esp,bus=scsi0.0",
            "-drive",
            f"if=none,id=blk0,format=raw,file={disk_img}",
            "-device",
            "virtio-blk-pci,drive=blk0,disable-legacy=on,disable-modern=off",
            "-drive",
            f"if=none,id=nvme0,format=raw,file={nvme_img}",
            "-device",
            "nvme,drive=nvme0,serial=DINOFORGEJV4A",
            "-netdev",
            "user,id=net0",
            "-device",
            "virtio-net-pci,netdev=net0,disable-legacy=on,disable-modern=off",
            "-device",
            "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
            "-device",
            "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
            "-vga",
            "none",
            "-device",
            "virtio-gpu-pci,disable-legacy=on,disable-modern=off",
            "-serial",
            "stdio",
            "-chardev",
            f"pipe,id=qmp0,path={qmp_sock}",
            "-mon",
            "chardev=qmp0,mode=control",
        ]
    else:
        raise ValueError(f"unsupported arch {arch}")

    if headless:
        cmd += ["-display", "none"]
    return cmd


class QmpClient:
    """Zero-sleep synchronous QMP named-pipe (FIFO) client (sandbox-safe, no AF_UNIX connect)."""

    def __init__(self, fd_in: int, fd_out: int) -> None:
        self.fd_in = fd_in
        self.fd_out = fd_out
        self.rfile = os.fdopen(fd_out, "r", encoding="utf-8", errors="replace", closefd=False)
        self._closed = False
        greeting = self._readline_timeout(10.0)
        if not greeting:
            raise RuntimeError("QMP FIFO closed on greeting")
        self.exec({"execute": "qmp_capabilities"})

    def _readline_timeout(self, timeout_s: float) -> str:
        sel = selectors.DefaultSelector()
        sel.register(self.fd_out, selectors.EVENT_READ)
        try:
            events = sel.select(timeout=timeout_s)
            if not events:
                raise TimeoutError("QMP FIFO read timed out")
            return self.rfile.readline()
        finally:
            sel.close()

    def exec(self, payload: dict) -> dict:
        import json

        raw = json.dumps(payload) + "\n"
        os.write(self.fd_in, raw.encode("utf-8"))
        while True:
            line = self._readline_timeout(10.0)
            if not line:
                raise RuntimeError(f"QMP FIFO closed during {payload}")
            msg = json.loads(line)
            if "error" in msg:
                raise RuntimeError(f"QMP error for {payload}: {msg}")
            if "return" in msg:
                return msg

    def click(self, x: int, y: int, screen_w: int, screen_h: int) -> None:
        abs_x = min(32767, max(0, (x * 32767) // max(1, screen_w)))
        abs_y = min(32767, max(0, (y * 32767) // max(1, screen_h)))
        self.exec(
            {
                "execute": "input-send-event",
                "arguments": {
                    "events": [
                        {"type": "abs", "data": {"axis": "x", "value": abs_x}},
                        {"type": "abs", "data": {"axis": "y", "value": abs_y}},
                    ]
                },
            }
        )
        self.exec(
            {
                "execute": "input-send-event",
                "arguments": {
                    "events": [
                        {"type": "btn", "data": {"down": True, "button": "left"}},
                    ]
                },
            }
        )
        self.exec(
            {
                "execute": "input-send-event",
                "arguments": {
                    "events": [
                        {"type": "btn", "data": {"down": False, "button": "left"}},
                    ]
                },
            }
        )

    def screendump(self, ppm_path: pathlib.Path) -> None:
        self.exec({"execute": "screendump", "arguments": {"filename": str(ppm_path)}})

    def quit(self) -> None:
        try:
            self.exec({"execute": "quit"})
        except Exception:
            pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.rfile.close()
        except Exception:
            pass


def ppm_to_png_and_check(ppm_path: pathlib.Path, png_path: pathlib.Path) -> tuple[int, int, float]:
    """Converts P6 PPM to PNG via sips/zlib and verifies non-blank rendered pixel diversity."""
    data = ppm_path.read_bytes()
    tokens: list[str] = []
    i = 0
    n = len(data)
    while len(tokens) < 4 and i < n:
        while i < n and chr(data[i]).isspace():
            i += 1
        if i < n and data[i] == ord("#"):
            while i < n and data[i] != ord("\n"):
                i += 1
            continue
        start = i
        while i < n and not chr(data[i]).isspace():
            i += 1
        if i > start:
            tokens.append(data[start:i].decode("ascii"))
    if len(tokens) < 4 or tokens[0] != "P6":
        raise RuntimeError(f"invalid PPM in {ppm_path}")
    w, h, _maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    while i < n and chr(data[i]).isspace():
        i += 1
    rgb = data[i : i + w * h * 3]
    if len(rgb) < w * h * 3:
        raise RuntimeError(f"truncated PPM body ({len(rgb)} < {w * h * 3})")

    # Count pixels distinct from top-left pixel (and non-zero)
    bg0, bg1, bg2 = rgb[0], rgb[1], rgb[2]
    diff_cnt = 0
    step = 12  # sample every 4th pixel for fast verification
    sampled = 0
    for off in range(0, len(rgb) - 2, step):
        sampled += 1
        if rgb[off] != bg0 or rgb[off + 1] != bg1 or rgb[off + 2] != bg2:
            diff_cnt += 1
    diversity = diff_cnt / max(1, sampled)

    sips = pathlib.Path("/usr/bin/sips")
    if sips.exists():
        subprocess.run(
            [str(sips), "-s", "format", "png", str(ppm_path), "--out", str(png_path)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        import zlib

        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        rows = bytearray()
        stride = w * 3
        for y in range(h):
            rows.append(0)
            rows.extend(rgb[y * stride : (y + 1) * stride])
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        idat = zlib.compress(bytes(rows), level=6)
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
        png_path.write_bytes(png)

    return w, h, diversity


@dataclass
class SerialResult:
    lines: list[str]
    timed_out: bool
    returncode: int | None


class SerialPacer:
    """Event-driven UART byte-echo pacer so QEMU PL011 16-byte RX FIFO never overflows."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.pending = bytearray()
        self.awaiting: int | None = None

    def send_line(self, cmd: str) -> None:
        data = (cmd + "\n").encode("utf-8")
        self.pending.extend(data)
        self._kick()

    def _kick(self) -> None:
        if self.awaiting is not None or not self.pending:
            return
        b = self.pending.pop(0)
        assert self.proc.stdin is not None
        self.proc.stdin.write(bytes([b]))
        self.proc.stdin.flush()
        self.awaiting = b

    def on_rx_chunk(self, chunk: bytes) -> None:
        if self.awaiting is None:
            return
        target = 10 if self.awaiting in (10, 13) else self.awaiting
        pos = chunk.find(bytes([target]))
        if pos != -1:
            self.awaiting = None
            self._kick()
            rest = chunk[pos + 1 :]
            if rest and self.awaiting is not None:
                self.on_rx_chunk(rest)


def run_qemu_event_driven(
    cmd: list[str],
    qmp_sock: pathlib.Path,
    timeout_secs: int,
    on_line: Callable[[str, SerialPacer, Callable[[], QmpClient]], bool],
    on_prompt_ready: Callable[[SerialPacer], None] | None = None,
) -> SerialResult:
    """
    Runs QEMU with stdin/stdout pipes and a strict threading.Timer watchdog.
    on_line(line, proc, get_qmp) returns True when the case has reached a terminal state
    and QEMU should terminate cleanly.
    """
    in_fifo = pathlib.Path(f"{qmp_sock}.in")
    out_fifo = pathlib.Path(f"{qmp_sock}.out")
    for fp in (in_fifo, out_fifo):
        fp.unlink(missing_ok=True)
        os.mkfifo(fp)
        ACTIVE_SOCKS.add(fp)

    fd_in = os.open(in_fifo, os.O_RDWR)
    fd_out = os.open(out_fifo, os.O_RDWR)

    proc = subprocess.Popen(
        cmd,
        cwd=REPO_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    ACTIVE_CHILDREN.add(proc)

    timed_out = False
    qmp_holder: list[QmpClient | None] = [None]

    def get_qmp() -> QmpClient:
        if qmp_holder[0] is None:
            qmp_holder[0] = QmpClient(fd_in, fd_out)
        return qmp_holder[0]  # type: ignore[return-value]

    def watchdog() -> None:
        nonlocal timed_out
        timed_out = True
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass

    timer = threading.Timer(float(timeout_secs), watchdog)
    timer.daemon = True
    timer.start()

    lines: list[str] = []
    sel = selectors.DefaultSelector()
    assert proc.stdout is not None
    os.set_blocking(proc.stdout.fileno(), False)
    sel.register(proc.stdout, selectors.EVENT_READ)

    pacer = SerialPacer(proc)
    buf = b""
    prompt_fired = False
    stop_early = False

    try:
        while not stop_early:
            if timed_out:
                break
            events = sel.select(timeout=1.0)
            if not events:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            pacer.on_rx_chunk(chunk)
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                lines.append(text)
                if on_line(text, pacer, get_qmp):
                    stop_early = True
                    break
            # Detect interactive prompt `dinoforge> ` which has no trailing newline
            if not stop_early and not prompt_fired and buf.endswith(b"dinoforge> "):
                prompt_text = buf.decode("utf-8", errors="replace")
                lines.append(prompt_text)
                buf = b""
                prompt_fired = True
                if on_prompt_ready is not None:
                    on_prompt_ready(pacer)
                elif on_line(prompt_text, pacer, get_qmp):
                    stop_early = True
                    break
        if buf:
            tail = buf.decode("utf-8", errors="replace").rstrip("\r")
            lines.append(tail)
            on_line(tail, pacer, get_qmp)
    finally:
        timer.cancel()
        sel.close()
        if qmp_holder[0] is not None:
            qmp_holder[0].quit()
            qmp_holder[0].close()
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
        ACTIVE_CHILDREN.discard(proc)
        for fd in (fd_in, fd_out):
            try:
                os.close(fd)
            except Exception:
                pass
        for fp in (in_fifo, out_fifo):
            try:
                fp.unlink(missing_ok=True)
            except Exception:
                pass
            ACTIVE_SOCKS.discard(fp)

    return SerialResult(lines=lines, timed_out=timed_out, returncode=proc.returncode)


def stage_case_workspace(arch: str, case_name: str, artifacts_root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    src = artifacts_root / f"qemu-{arch}"
    if not src.exists():
        raise FileNotFoundError(f"missing built profile directory: {src}")
    case_dir = WORK_ROOT / f"qemu-{arch}" / case_name
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    esp_dir = case_dir / "esp"
    shutil.copytree(src / "esp", esp_dir)

    nvme_img = case_dir / "nvme-disk.img"
    nvme_img.write_bytes(b"DINOFORGE_NVME_2.0_OK::JV45" + b"\x00" * (2 * 1024 * 1024 - 26))

    disk_img = case_dir / "v1-disk.img"
    return case_dir, esp_dir, disk_img, nvme_img


def pack_disk_image(rootfs_dir: pathlib.Path, disk_img: pathlib.Path) -> None:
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
            "512",
            "--rootfs",
            str(rootfs_dir),
            "--alloc-groups",
            "4",
        ],
        cwd=REPO_ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )


def compile_cpp_probe(arch: str) -> pathlib.Path:
    out_elf = WORK_ROOT / f"qemu-{arch}" / "dev_probe.elf"
    out_elf.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            str(REPO_ROOT / "tools" / "dinoforge-c++"),
            "--profile",
            f"qemu-{arch}",
            str(PROBE_CPP),
            "-o",
            str(out_elf),
        ],
        cwd=REPO_ROOT,
        check=True,
    )
    return out_elf


def mint_ephemeral_tier4_sig(kernel_bytes: bytes, tmp_dir: pathlib.Path) -> bytes:
    """Mints an ECDSA P-384 Tier-4 TLS cert (`1.3.6.1.4.1.61337.1.4`) + signature over `kernel_bytes`."""
    ext_root = tmp_dir / "root.ext"
    ext_t4 = tmp_dir / "tier4.ext"
    ext_root.write_text(
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
    )
    ext_t4.write_text(
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "certificatePolicies = 1.3.6.1.4.1.61337.1.4\n"
    )
    k_bin = tmp_dir / "KERNEL.ELF"
    k_bin.write_bytes(kernel_bytes)

    def run_ssl(args: list[str]) -> None:
        subprocess.run(["openssl", *args], cwd=tmp_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    run_ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "root.key"])
    run_ssl(["req", "-new", "-sha384", "-key", "root.key", "-subj", "/O=DinoForgeOS/CN=Ephemeral Root CA", "-out", "root.csr"])
    run_ssl(["x509", "-req", "-sha384", "-in", "root.csr", "-signkey", "root.key", "-days", "7", "-extfile", "root.ext", "-out", "root.crt"])

    run_ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "tier4.key"])
    run_ssl(["req", "-new", "-sha384", "-key", "tier4.key", "-subj", "/O=DinoForgeOS/CN=Wrong Tier4 TLS", "-out", "tier4.csr"])
    run_ssl(["x509", "-req", "-sha384", "-in", "tier4.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-days", "7", "-extfile", "tier4.ext", "-out", "tier4.crt"])
    run_ssl(["dgst", "-sha384", "-sign", "tier4.key", "-out", "kernel.sig", "KERNEL.ELF"])

    return encode_dfsig_envelope(
        payload_len=len(kernel_bytes),
        signer_cert_pem=(tmp_dir / "tier4.crt").read_bytes(),
        chain_pem=(tmp_dir / "root.crt").read_bytes(),
        sig_der=(tmp_dir / "kernel.sig").read_bytes(),
        tier=0,
        flags=0,
    )


def case_tamper_reject(arch: str, artifacts_root: pathlib.Path, timeout_secs: int) -> None:
    print(f"[jv4.5][{arch}] === Criterion 2: Tampered / Wrong-Tier Kernel Rejection ===")
    for subcase in ("wrong-tier-tier4", "tamper-1bit-sig"):
        case_dir, esp_dir, disk_img, nvme_img = stage_case_workspace(arch, f"tamper-{subcase}", artifacts_root)
        # Lightweight empty disk for early-boot rejection case (boot fails before DinoFS mount)
        pack_disk_image(artifacts_root / f"qemu-{arch}" / "rootfs", disk_img)

        efi_dir = esp_dir / "EFI" / "DINOFORGE"
        (efi_dir / "BOOT.POLICY").write_text("verified_boot=enforcing\n")
        kernel_bytes = (efi_dir / "KERNEL.ELF").read_bytes()

        ssl_tmp = case_dir / "ephemeral_pki"
        ssl_tmp.mkdir(parents=True, exist_ok=True)
        env_bytes = bytearray(mint_ephemeral_tier4_sig(kernel_bytes, ssl_tmp))
        if subcase == "tamper-1bit-sig":
            env_bytes[len(env_bytes) - 24] ^= 0x01
        (efi_dir / "KERNEL.SIG").write_bytes(bytes(env_bytes))

        qmp_sock = pathlib.Path("target/jv4-work") / f"q-{os.getpid()}-{subcase[:4]}.sock"
        cmd = build_qemu_cmd(arch, case_dir, esp_dir, disk_img, nvme_img, qmp_sock, ram_mb=512 if arch == "x86_64" else 1024)

        saw_reject = False
        saw_loaded = False

        def on_line(line: str, _pacer: SerialPacer, _get_qmp: Callable[[], QmpClient]) -> bool:
            nonlocal saw_reject, saw_loaded
            if "[boot/pki] REJECTED \\EFI\\DINOFORGE\\KERNEL.ELF" in line:
                saw_reject = True
                return True
            if "[boot] Loaded \\EFI\\DINOFORGE\\KERNEL.ELF" in line:
                saw_loaded = True
                return True
            return False

        res = run_qemu_event_driven(cmd, qmp_sock, timeout_secs, on_line)
        (case_dir / "serial.log").write_text("\n".join(res.lines) + "\n")
        if res.timed_out or not saw_reject or saw_loaded:
            raise AssertionError(
                f"[{arch}/{subcase}] expected boot rejection; timed_out={res.timed_out} "
                f"saw_reject={saw_reject} saw_loaded={saw_loaded}; log={case_dir / 'serial.log'}"
            )
        print(f"[jv4.5][{arch}] PASS {subcase}: UEFI bootloader rejected kernel cleanly")


def case_verified_boot(
    arch: str,
    artifacts_root: pathlib.Path,
    timeout_secs: int,
    signed_kernel: pathlib.Path | None,
    kernel_sig: pathlib.Path | None,
) -> str:
    print(f"[jv4.5][{arch}] === Criterion 1: Tier-0 Signed Kernel Verified Boot ===")
    case_dir, esp_dir, disk_img, nvme_img = stage_case_workspace(arch, "verified-boot", artifacts_root)
    efi_dir = esp_dir / "EFI" / "DINOFORGE"
    if signed_kernel is not None:
        shutil.copy2(signed_kernel, efi_dir / "KERNEL.ELF")
    if kernel_sig is not None:
        shutil.copy2(kernel_sig, efi_dir / "KERNEL.SIG")

    kernel_bytes = (efi_dir / "KERNEL.ELF").read_bytes()
    has_attached = kernel_bytes.endswith(DINO_SIG_END_MAGIC)
    has_detached = (efi_dir / "KERNEL.SIG").is_file()
    if not has_attached and not has_detached:
        msg = "BLOCKED_NO_ORACLE_SIG (Root CA private key offline; supply --signed-kernel or --kernel-sig)"
        print(f"[jv4.5][{arch}] {msg}")
        return msg

    (efi_dir / "BOOT.POLICY").write_text("verified_boot=enforcing\n")
    pack_disk_image(artifacts_root / f"qemu-{arch}" / "rootfs", disk_img)

    qmp_sock = pathlib.Path("target/jv4-work") / f"q-{os.getpid()}-ver.sock"
    cmd = build_qemu_cmd(arch, case_dir, esp_dir, disk_img, nvme_img, qmp_sock, ram_mb=512 if arch == "x86_64" else 1024)

    saw_verified = False
    saw_kernel_handoff = False
    saw_ready = False

    def on_line(line: str, _pacer: SerialPacer, _get_qmp: Callable[[], QmpClient]) -> bool:
        nonlocal saw_verified, saw_kernel_handoff, saw_ready
        if "[boot/pki] Verified Tier-0 kernel signature -> status=Verified" in line:
            saw_verified = True
        if (
            "[boot/pki] BootVerifyHandoff" in line
            and "verified=true" in line
            and "policy=Enforcing" in line
            and "dev_mode=false" in line
        ):
            saw_kernel_handoff = True
        if "[shell/r3] DinoForgeOS Shell ready" in line or "dinoforge>" in line:
            saw_ready = True
            if saw_verified and saw_kernel_handoff:
                return True
        return False

    res = run_qemu_event_driven(cmd, qmp_sock, timeout_secs, on_line)
    (case_dir / "serial.log").write_text("\n".join(res.lines) + "\n")
    if res.timed_out or not (saw_verified and saw_kernel_handoff and saw_ready):
        raise AssertionError(
            f"[{arch}/verified-boot] failed; timed_out={res.timed_out} verified={saw_verified} "
            f"handoff={saw_kernel_handoff} ready={saw_ready}; log={case_dir / 'serial.log'}"
        )
    print(f"[jv4.5][{arch}] PASS verified-boot: Tier-0 kernel Verified + booted cleanly")
    return "PASS"


def case_dev_sandbox(arch: str, artifacts_root: pathlib.Path, timeout_secs: int) -> None:
    print(f"[jv4.5][{arch}] === Criteria 3/4/5: Developer Mode clang++ Probe & Tier-2 Syscall Gate ===")
    dev_elf = compile_cpp_probe(arch)
    case_dir, esp_dir, disk_img, nvme_img = stage_case_workspace(arch, "dev-sandbox", artifacts_root)
    (esp_dir / "EFI" / "DINOFORGE" / "BOOT.POLICY").write_text("unlocked_dev\n")

    rootfs_copy = case_dir / "rootfs"
    shutil.copytree(artifacts_root / f"qemu-{arch}" / "rootfs", rootfs_copy)
    jv4_app_dir = rootfs_copy / "apps" / "jv4"
    jv4_app_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(dev_elf, jv4_app_dir / "dev_probe.elf")

    # Create a bad/wrong-tier signed copy to prove invalid .dinoforge.sig is hard-rejected even in Dev mode
    probe_bytes = dev_elf.read_bytes()
    ssl_tmp = case_dir / "bad_sig_pki"
    ssl_tmp.mkdir(parents=True, exist_ok=True)
    bad_env = mint_ephemeral_tier4_sig(probe_bytes, ssl_tmp)
    (jv4_app_dir / "bad_sig_probe.elf").write_bytes(probe_bytes + bad_env)

    pack_disk_image(rootfs_copy, disk_img)

    qmp_sock = pathlib.Path("target/jv4-work") / f"q-{os.getpid()}-dev.sock"
    cmd = build_qemu_cmd(arch, case_dir, esp_dir, disk_img, nvme_img, qmp_sock, ram_mb=512 if arch == "x86_64" else 1024)

    stage = 0
    saw_prompt = False
    saw_serviced = False
    saw_probe_pass = False
    saw_bad_sig_reject = False
    saw_hello_cpp = False
    saw_pki_cert = False

    def maybe_start(pacer: SerialPacer) -> None:
        nonlocal stage
        if stage == 0 and saw_prompt and saw_serviced:
            stage = 1
            pacer.send_line("/apps/jv4/dev_probe.elf --expect-dev")

    def on_prompt(pacer: SerialPacer) -> None:
        nonlocal saw_prompt
        saw_prompt = True
        maybe_start(pacer)

    def on_line(line: str, pacer: SerialPacer, _get_qmp: Callable[[], QmpClient]) -> bool:
        nonlocal stage, saw_serviced, saw_probe_pass, saw_bad_sig_reject, saw_hello_cpp, saw_pki_cert
        if not saw_serviced and "[/services/serviced] daemon listening on" in line:
            saw_serviced = True
            maybe_start(pacer)
        if stage == 1 and "JV4_PROBE_PASS" in line:
            saw_probe_pass = True
            stage = 2
            pacer.send_line("/apps/jv4/bad_sig_probe.elf")
        elif stage == 2 and "spawn /apps/jv4/bad_sig_probe.elf failed: -1" in line:
            saw_bad_sig_reject = True
            stage = 3
            pacer.send_line("cat etc/dinoforge/pki/tier0.crt")
        elif stage == 3 and "-----END CERTIFICATE-----" in line:
            saw_pki_cert = True
            stage = 4
            pacer.send_line("/bin/hello-cpp")
        elif stage == 4 and "[/bin/hello-cpp] clang C++23 OK!" in line:
            saw_hello_cpp = True
            return True
        elif "JV4_PROBE_FAIL" in line or "[jv4-probe] FAIL" in line:
            return True
        return False

    res = run_qemu_event_driven(cmd, qmp_sock, timeout_secs, on_line, on_prompt_ready=on_prompt)
    (case_dir / "serial.log").write_text("\n".join(res.lines) + "\n")
    if res.timed_out or not (saw_probe_pass and saw_bad_sig_reject and saw_pki_cert and saw_hello_cpp):
        raise AssertionError(
            f"[{arch}/dev-sandbox] failed; timed_out={res.timed_out} probe={saw_probe_pass} "
            f"bad_sig_reject={saw_bad_sig_reject} pki_cert={saw_pki_cert} hello_cpp={saw_hello_cpp}; "
            f"log={case_dir / 'serial.log'}"
        )
    print(f"[jv4.5][{arch}] PASS dev-sandbox: clang++ C++23 probe + EPERM Tier-2 gate + invalid-sig reject")


def build_isolated_sessiond(arch: str) -> pathlib.Path | None:
    """Builds user/bin sessiond cleanly into target/jv4-work/ without touching target/forge/."""
    target_triple = "aarch64-unknown-none" if arch == "aarch64" else "x86_64-unknown-none"
    cpu = "cortex-a72" if arch == "aarch64" else "x86-64-v3"
    linker = REPO_ROOT / "user" / "init" / "linker.ld"
    rustflags = (
        f"-C target-cpu={cpu} -C relocation-model=static "
        f"-C link-arg=-T{linker} -C link-arg=-zmax-page-size=4096"
    )
    tdir = WORK_ROOT / f"user-bin-{arch}"
    env = os.environ.copy()
    env["RUSTFLAGS"] = rustflags
    subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(REPO_ROOT / "user" / "bin" / "Cargo.toml"),
            "--bin",
            "sessiond",
            "--target",
            target_triple,
            "--release",
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "--target-dir",
            str(tdir),
        ],
        cwd=REPO_ROOT / "user" / "bin",
        env=env,
        check=True,
    )
    out_bin = tdir / target_triple / "release" / "sessiond"
    return out_bin if out_bin.is_file() else None


def case_ui_screenshot(arch: str, artifacts_root: pathlib.Path, timeout_secs: int) -> pathlib.Path:
    print(f"[jv4.5][{arch}] === Criterion 6: Settings -> Security -> Boot & PKI QMP Screenshot ===")
    case_dir, esp_dir, disk_img, nvme_img = stage_case_workspace(arch, "ui-screenshot", artifacts_root)
    rootfs_copy = case_dir / "rootfs"
    shutil.copytree(artifacts_root / f"qemu-{arch}" / "rootfs", rootfs_copy)
    fresh_sessiond = build_isolated_sessiond(arch)
    if fresh_sessiond is not None:
        shutil.copy2(fresh_sessiond, rootfs_copy / "services" / "sessiond")
    pack_disk_image(rootfs_copy, disk_img)

    qmp_sock = pathlib.Path("target/jv4-work") / f"q-{os.getpid()}-ui.sock"
    cmd = build_qemu_cmd(arch, case_dir, esp_dir, disk_img, nvme_img, qmp_sock, ram_mb=512 if arch == "x86_64" else 1024)

    ppm_out = case_dir / "settings-trust-pki.ppm"
    png_out = WORK_ROOT / f"qemu-{arch}" / "settings-trust-pki.png"

    ui_ready = False
    dims_wh = [1280, 800]
    opened_settings = False
    painted_seen = False

    def open_trust_pki_panel(qmp: QmpClient) -> None:
        nonlocal opened_settings
        if opened_settings:
            return
        opened_settings = True
        w, h = dims_wh[0], dims_wh[1]
        # 1. Click DinoMenu button (menu_dino_rect = 8,5,118,26)
        qmp.click(67, 18, w, h)
        # 2. Click "System Settings" (row i=5: x=12+10..234, y=42+48+5*34=260, h=30)
        qmp.click(120, 275, w, h)
        # Settings window geometry (win_count==2): wx=min(136, W-766), wy=min(104, H-646), ww=min(740, W-48)
        ww = min(740, max(320, w - 48))
        wh = min(550, max(240, h - 140))
        wx = min(136, max(0, w - ww - 26))
        wy = min(104, max(0, h - wh - 96))
        body_x, body_y, body_w = wx + 14, wy + 44, ww - 28
        detail_x = body_x + 178 + 14
        detail_w = max(200, body_w - 192)
        # 3. Click Security sidebar category (i=3)
        qmp.click(body_x + 80, body_y + 8 + 3 * 44 + 19, w, h)
        # 4. Click "Boot & PKI" header subtab
        qmp.click(detail_x + detail_w - 56, body_y + 11, w, h)
        # 5. Click CRL / Live Attestation pill -> triggers RunAttestation + post-flush TRUST_PKI_PAINTED
        crl_x = detail_x + detail_w - 60
        crl_y = body_y + 28 + 88 + 10 + 34
        qmp.click(crl_x, crl_y, w, h)

    def on_prompt(pacer: SerialPacer) -> None:
        pacer.send_line("/services/sessiond --daemon --skip-oobe &")

    def on_line(line: str, _pacer: SerialPacer, get_qmp: Callable[[], QmpClient]) -> bool:
        nonlocal ui_ready, painted_seen
        if not ui_ready and "[/services/sessiond] LIVE DinoShell Retained-Layer Compositor" in line:
            ui_ready = True
            if "(" in line and "x" in line:
                try:
                    dims = line.split("(", 1)[1].split(",", 1)[0].strip()
                    ws, hs = dims.split("x", 1)
                    dims_wh[0], dims_wh[1] = int(ws), int(hs)
                except Exception:
                    pass
            return False

        if ui_ready and "[ui/perm] Showing Sandbox Consent Modal" in line:
            w, h = dims_wh[0], dims_wh[1]
            mw = min(460, max(160, w - 32))
            mh = 228
            mx = max(0, (w - mw) // 2)
            my = max(0, (h - mh) // 2)
            bw = max(80, (mw - 52) // 2)
            get_qmp().click(mx + 20 + bw // 2, my + mh - 38, w, h)
            return False

        if ui_ready and "[ui/perm] User decision for req_id=" in line:
            open_trust_pki_panel(get_qmp())
            return False

        if ui_ready and "[/services/sessiond] TRUST_PKI_PAINTED checks=1" in line:
            painted_seen = True
            qmp = get_qmp()
            qmp.screendump(ppm_out)
            qmp.quit()
            return True
        return False

    res = run_qemu_event_driven(cmd, qmp_sock, timeout_secs, on_line, on_prompt_ready=on_prompt)
    (case_dir / "serial.log").write_text("\n".join(res.lines) + "\n")
    if res.timed_out or not ui_ready or not painted_seen or not ppm_out.exists():
        raise AssertionError(
            f"[{arch}/ui-screenshot] failed; timed_out={res.timed_out} ui_ready={ui_ready} "
            f"painted_seen={painted_seen} ppm={ppm_out.exists()}; log={case_dir / 'serial.log'}"
        )
    w, h, div = ppm_to_png_and_check(ppm_out, png_out)
    ppm_out.unlink(missing_ok=True)
    if div < 0.10:
        raise AssertionError(f"[{arch}/ui-screenshot] PNG looks blank (diversity={div:.3f})")
    print(f"[jv4.5][{arch}] PASS ui-screenshot: {png_out} ({w}x{h}, diversity={div:.2f})")
    return png_out


def run_host_pki_matrix() -> None:
    print("[jv4.5][host] === Criterion 3: Host 5-Tier PKI, Tier-1 SysConfig, Tier-2/3 ELF & .dpk Tests ===")
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-D warnings"
    suites = [
        ("kernel-crypto-pki", ["cargo", "test", "--offline", "--manifest-path", "dinoforge/kernel/crypto-pki/Cargo.toml"]),
        ("dinoforge-boot", ["cargo", "test", "--offline", "--manifest-path", "dinoforge/boot/Cargo.toml"]),
        ("kernel-core-pki", ["cargo", "test", "--offline", "--manifest-path", "dinoforge/kernel/core/Cargo.toml", "--test", "elf_sig_trust_tests", "--test", "sysconfig_kernel_tests"]),
        ("user-dinocfgc", ["cargo", "test", "--offline", "--manifest-path", "user/dinocfgc/Cargo.toml"]),
        ("dinopkg-core", ["cargo", "test", "--offline", "--manifest-path", "services/dinopkg/core/Cargo.toml"]),
        ("dinopkg-client", ["cargo", "test", "--offline", "--manifest-path", "services/dinopkg/client/Cargo.toml"]),
        ("dinopkg-verifier", ["cargo", "test", "--offline", "--manifest-path", "services/dinopkg/verifier/Cargo.toml"]),
        ("loom-ui-trust", ["cargo", "test", "--offline", "--manifest-path", "runtime/loom-ui/Cargo.toml", "--test", "trust_security_ui_tests"]),
        ("xtask-tests", ["cargo", "test", "--offline", "-p", "xtask", "--test", "xtask_tests"]),
    ]
    for name, cmd in suites:
        print(f"[jv4.5][host] running {name} ...")
        subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=True)
    print("[jv4.5][host] PASS all 9 host PKI / Trust UI / .dpk / SysConfig test suites")


def cross_verify_non_host_arch(arch: str, artifacts_root: pathlib.Path) -> None:
    """Fast cross-arch ELF64 + artifact verification without slow TCG QEMU loops (AGENTS.md 10.6)."""
    print(f"[jv4.5][{arch}] === Cross-Arch Fast Verification (No Slow TCG QEMU Loop) ===")
    elf_path = compile_cpp_probe(arch)
    raw = elf_path.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2:
        raise AssertionError(f"[{arch}] dev_probe.elf is not ELF64: {elf_path}")
    e_machine = struct.unpack_from("<H", raw, 18)[0]
    expected_em = 183 if arch == "aarch64" else 62
    if e_machine != expected_em:
        raise AssertionError(f"[{arch}] unexpected e_machine={e_machine}, expected {expected_em}")

    esp_kernel = artifacts_root / f"qemu-{arch}" / "esp" / "EFI" / "DINOFORGE" / "KERNEL.ELF"
    if esp_kernel.is_file():
        kraw = esp_kernel.read_bytes()
        if len(kraw) < 64 or kraw[:4] != b"\x7fELF" or kraw[4] != 2:
            raise AssertionError(f"[{arch}] built KERNEL.ELF invalid ELF64: {esp_kernel}")
        kmachine = struct.unpack_from("<H", kraw, 18)[0]
        if kmachine != expected_em:
            raise AssertionError(f"[{arch}] built KERNEL.ELF e_machine={kmachine} != {expected_em}")
    print(
        f"[jv4.5][{arch}] PASS cross-arch ELF64 audit: dev_probe.elf ({len(raw)}B, e_machine={e_machine}) verified"
    )


def main() -> int:
    host_arch = detect_host_arch()
    parser = argparse.ArgumentParser(description="dinoforgeos-jv4.5 QEMU & Host 5-Tier PKI E2E Runner")
    parser.add_argument(
        "--arch",
        choices=["host", "aarch64", "x86_64"],
        default="host",
        help=f"Target live QEMU architecture (default: host={host_arch} per AGENTS.md §10.6)",
    )
    parser.add_argument(
        "--allow-tcg",
        action="store_true",
        help="Explicitly permit non-host cross-arch TCG QEMU execution (disabled by default)",
    )
    parser.add_argument(
        "--skip-cross-check",
        action="store_true",
        help="Skip non-host cross-arch C++23 ELF64 verification",
    )
    parser.add_argument(
        "--case",
        choices=["all", "host-pki", "tamper-reject", "verified-boot", "dev-sandbox", "ui-screenshot"],
        default="all",
    )
    parser.add_argument("--artifacts-dir", type=pathlib.Path, default=REPO_ROOT / "target" / "forge")
    parser.add_argument("--signed-kernel", type=pathlib.Path, default=None)
    parser.add_argument("--kernel-sig", type=pathlib.Path, default=None)
    parser.add_argument("--timeout", type=int, default=120, help="Upper-bound hung-VM watchdog in seconds")
    args = parser.parse_args()

    def handle_sig(_signum: int, _frame: object) -> None:
        _cleanup_all()
        sys.exit(128 + _signum)

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    live_arch = host_arch if args.arch == "host" else args.arch
    if live_arch != host_arch and not args.allow_tcg:
        raise SystemExit(
            f"Refusing slow cross-arch TCG QEMU ({live_arch} on {host_arch} host) per AGENTS.md §10.6; "
            "use --arch host or pass --allow-tcg only if explicitly requested."
        )

    if args.case in ("all", "host-pki"):
        run_host_pki_matrix()

    if not args.skip_cross_check and args.case in ("all", "dev-sandbox"):
        other_arch = "x86_64" if live_arch == "aarch64" else "aarch64"
        cross_verify_non_host_arch(other_arch, args.artifacts_dir)

    if args.case in ("all", "verified-boot"):
        case_verified_boot(live_arch, args.artifacts_dir, args.timeout, args.signed_kernel, args.kernel_sig)
    if args.case in ("all", "tamper-reject"):
        case_tamper_reject(live_arch, args.artifacts_dir, args.timeout)
    if args.case in ("all", "dev-sandbox"):
        case_dev_sandbox(live_arch, args.artifacts_dir, args.timeout)
    if args.case in ("all", "ui-screenshot"):
        case_ui_screenshot(live_arch, args.artifacts_dir, args.timeout)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
