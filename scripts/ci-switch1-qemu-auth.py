#!/usr/bin/env python3
"""Run the Switch 1 QEMU gate with a disposable, signed development chain.

This never changes the production Stage-0 or release signer. The temporary
private key is removed before the CI step exits.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(args, env=env, check=True)


def crc32c(data: bytes) -> int:
    crc = 0xFFFF_FFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F6_3B78 if crc & 1 else 0)
    return crc ^ 0xFFFF_FFFF


def objcopy_path() -> Path:
    rustc = os.environ.get("RUSTC", "rustc")
    sysroot = Path(subprocess.check_output([rustc, "--print", "sysroot"], text=True).strip())
    version = subprocess.check_output([rustc, "-vV"], text=True)
    host = next(line[6:] for line in version.splitlines() if line.startswith("host: "))
    objcopy = sysroot / "lib" / "rustlib" / host / "bin" / "llvm-objcopy"
    if not objcopy.is_file():
        raise FileNotFoundError(f"rustup llvm-tools-preview is required: {objcopy}")
    return objcopy


def prepare_chain(temp: Path) -> tuple[Path, Path, Path]:
    temp.mkdir(parents=True, exist_ok=True)
    board = Path("dinoforge/boot/boards/tegra210_switch1")
    key = temp / "stage1-test.key"
    pub_der = temp / "stage1-test.pub.der"
    pub_point = temp / "stage1-test.pub.sec1"
    run("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key))
    run("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(pub_der))
    der = pub_der.read_bytes()
    if len(der) < 97 or der[-97] != 0x04:
        raise ValueError("generated P-384 key has no uncompressed SEC1 public point")
    pub_point.write_bytes(der[-97:])

    bpmp = board / "bpmp-stage0"
    stage1 = board / "stage1-aarch64"
    cargo = shutil.which("cargo")
    if cargo is None:
        raise FileNotFoundError("cargo not found")
    test_env = {**os.environ, "STAGE1_TEST_PUBKEY_FILE": str(pub_point)}
    run(
        cargo, "-Z", "build-std=core,alloc", "-Z", "build-std-features=compiler-builtins-mem",
        "build", "--manifest-path", str(bpmp / "Cargo.toml"), "--target", "armv4t-none-eabi",
        "--release", "--features", "stage1-test-key", "--target-dir", str(temp / "bpmp-target"),
        env=test_env,
    )
    run(
        cargo, "-Z", "build-std=core,alloc", "-Z", "build-std-features=compiler-builtins-mem",
        "build", "--manifest-path", str(stage1 / "Cargo.toml"), "--target", "aarch64-unknown-none",
        "--release", "--features", "unverified-dev", "--target-dir", str(temp / "stage1-target"),
    )

    objcopy = objcopy_path()
    payload = temp / "payload-test-key.bin"
    stage1_bin = temp / "STAGE1-unverified-dev.BIN"
    run(str(objcopy), "-O", "binary", str(temp / "bpmp-target/armv4t-none-eabi/release/bpmp-stage0"), str(payload))
    run(str(objcopy), "-O", "binary", str(temp / "stage1-target/aarch64-unknown-none/release/dinoforge-switch1-stage1"), str(stage1_bin))
    raw = bytearray(payload.read_bytes())
    if raw[:4] != b"\x0e\x00\x00\xea" or raw[4:12] != b"DFSW1PL\0" or len(raw) > 126 * 1024:
        raise ValueError("test-key BPMP payload violates Switch 1 IRAM/header gate")
    struct.pack_into("<II", raw, 52, crc32c(raw[64:]), len(raw))
    payload.write_bytes(raw)

    signature = temp / "STAGE1.BIN.sig"
    run("openssl", "dgst", "-sha384", "-sign", str(key), "-out", str(signature), str(stage1_bin))
    if not 8 <= signature.stat().st_size <= 128:
        raise ValueError("test Stage-1 signature size is outside BPMP reader bounds")
    return payload, stage1_bin, signature


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--forge-dir", type=Path, required=True)
    parser.add_argument("--tegra-qemu", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="df-switch1-ci-auth-") as td:
        payload, stage1, signature = prepare_chain(Path(td))
        command = [
            sys.executable, "scripts/verify-switch1-boot.py",
            "--forge-dir", str(args.forge_dir), "--payload", str(payload), "--stage1", str(stage1),
            "--stage1-sig", str(signature),
            "--tegra-qemu", str(args.tegra_qemu), "--require-tegra-kernel",
            "--timeout", str(args.timeout), "--verbose",
        ]
        return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
