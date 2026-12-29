#!/usr/bin/env python3
"""
Isolated, event-driven live QEMU E2E verification for DinoForgeOS `/bin/dino`
against dinopkg-hub-us-west-1 (https://192.102.139.135).

Enforces AGENTS.md §10.4-10.6:
  - Host-native QEMU only (qemu-aarch64 with -accel hvf on arm64 host); x86_64
    is verified via static ELF64/W^X audit + hub package index check.
  - Isolated staging directory target/imh6-work/qemu-<arch>/ with no hostfwd.
  - Kills ONLY QEMU processes referencing target/imh6-work/.
  - Strictly event-driven PTY + QMP `quit` (ZERO time.sleep calls; --timeout is
    watchdog-only).
"""

import argparse
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request


DEFAULT_HUB_URL = "https://192.102.139.135"


def host_native_arch() -> str:
    m = platform.machine().lower()
    if m in ("arm64", "aarch64"):
        return "aarch64"
    if m in ("x86_64", "amd64"):
        return "x86_64"
    raise RuntimeError(f"Unsupported host architecture: {m}")


def audit_elf64_wx(path: str, expected_arch: str) -> dict:
    if not os.path.isfile(path):
        raise RuntimeError(f"Missing ELF64 binary: {path}")
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError(f"{path} is not a little-endian ELF64 binary")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)

    arch_map = {183: "aarch64", 62: "x86_64"}
    actual_arch = arch_map.get(e_machine, f"unknown({e_machine})")
    if actual_arch != expected_arch:
        raise RuntimeError(f"{path}: expected arch {expected_arch}, got {actual_arch}")

    interp = None
    wx_segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", data, off)[:6]
        if p_type == 1 and (p_flags & 0x2) and (p_flags & 0x1):
            wx_segments.append(i)
        if p_type == 3:
            interp = data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("utf-8", "replace")

    wx_sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_flags = struct.unpack_from("<Q", data, off + 8)[0]
        if (sh_flags & 0x1) and (sh_flags & 0x4):
            wx_sections.append(i)

    if wx_segments or wx_sections:
        raise RuntimeError(
            f"{path}: W^X violation (wx_segments={wx_segments}, wx_sections={wx_sections})"
        )
    if interp != "/lib/ld-dino.so":
        raise RuntimeError(f"{path}: expected PT_INTERP=/lib/ld-dino.so, got {interp!r}")

    return {
        "path": path,
        "arch": actual_arch,
        "e_type": "ET_DYN" if e_type == 3 else f"e_type({e_type})",
        "pt_interp": interp,
        "wx_segments": 0,
        "wx_sections": 0,
    }


def fetch_hub_json(hub_url: str, path: str, root_ca: str) -> dict:
    ctx = ssl.create_default_context(cafile=root_ca)
    url = hub_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
        if resp.status != 200:
            raise RuntimeError(f"GET {url} returned HTTP {resp.status}")
        return json.loads(resp.read().decode("utf-8"))


def verify_hub_and_build_trust(repo: str, hub_url: str) -> dict:
    root_ca = os.path.join(repo, "config", "certs", "dinoforge-root-ca.crt")
    if not os.path.isfile(root_ca):
        raise RuntimeError(f"Missing Root CA certificate: {root_ca}")

    ckpt_resp = fetch_hub_json(hub_url, "/v1/log/checkpoint", root_ca)
    ckpt = ckpt_resp["checkpoint"]
    reg_key_id = ckpt["registry_key_id"]
    reg_pubkey = ckpt["ed25519_pubkey"]

    pkgs_resp = fetch_hub_json(hub_url, "/v1/packages", root_ca)
    pkgs = pkgs_resp.get("packages", [])

    have_arm_v1 = any(p["name"] == "dino-hello" and p["version"] == "0.1.0" and p["arch"] == "aarch64" and not p.get("yanked") for p in pkgs)
    have_arm_v2 = any(p["name"] == "dino-hello" and p["version"] == "0.2.0" and p["arch"] == "aarch64" and not p.get("yanked") for p in pkgs)
    have_x86_v1 = any(p["name"] == "dino-hello" and p["version"] == "0.1.0" and p["arch"] == "x86_64" and not p.get("yanked") for p in pkgs)
    have_netprobe = any(p["name"] == "dino-netprobe" and p["version"] == "0.1.0" and p["arch"] == "aarch64" and not p.get("yanked") for p in pkgs)

    if not (have_arm_v1 and have_arm_v2 and have_x86_v1 and have_netprobe):
        raise RuntimeError(
            f"Hub {hub_url} missing required sample packages: "
            f"arm_v1={have_arm_v1} arm_v2={have_arm_v2} x86_v1={have_x86_v1} netprobe={have_netprobe}"
        )

    publishers = {}
    for p in pkgs:
        pub = p.get("envelope", {}).get("publisher")
        if pub and "publisher_key_id" in pub and "ed25519_pubkey" in pub:
            publishers[pub["publisher_key_id"]] = pub["ed25519_pubkey"]

    return {
        "publishers": publishers,
        "registries": {reg_key_id: reg_pubkey},
        "pinned_checkpoint": None,
    }


def count_inodes(root: str) -> int:
    total = 1
    for _, dirs, files in os.walk(root):
        total += len(dirs) + len(files)
    return total


def ensure_root_ca_in_bundle(bundle_path: str, root_ca_path: str) -> None:
    with open(root_ca_path, "r", encoding="utf-8") as f:
        root_pem = f.read().strip()
    body_lines = [l.strip() for l in root_pem.splitlines() if "CERTIFICATE" not in l and l.strip()]
    marker = body_lines[0][:32]
    existing = ""
    if os.path.isfile(bundle_path):
        with open(bundle_path, "r", encoding="utf-8") as f:
            existing = f.read()
    if marker not in existing:
        with open(bundle_path, "w", encoding="utf-8") as f:
            if existing:
                f.write(existing.rstrip() + "\n")
            f.write("# DinoForgeOS Root CA\n" + root_pem + "\n")


def stage_workspace(repo: str, arch: str, work_dir: str, trust_data: dict) -> tuple[str, str]:
    forge_dir = os.path.join(repo, "target", "forge", f"qemu-{arch}")
    base_rootfs = os.path.join(forge_dir, "rootfs")
    base_esp = os.path.join(forge_dir, "esp")
    if not os.path.isdir(base_rootfs) or not os.path.isdir(base_esp):
        raise RuntimeError(
            f"Missing {forge_dir}; build profile first: cargo run -p xtask -- build --profile qemu-{arch}"
        )

    rootfs = os.path.join(work_dir, "rootfs")
    esp_dst = os.path.join(work_dir, "esp")
    for p in (rootfs, esp_dst):
        if os.path.exists(p):
            shutil.rmtree(p)
    shutil.copytree(base_rootfs, rootfs)
    shutil.copytree(base_esp, esp_dst)

    # 1. Stage cross-compiled /bin/dino binary + updated sysroot libc.so.
    dino_src = os.path.join(repo, "services", "dinopkg", "client", "out", arch, "bin", "dino")
    if not os.path.isfile(dino_src):
        raise RuntimeError(f"Missing cross-compiled dino binary: {dino_src}")
    dino_dst = os.path.join(rootfs, "bin", "dino")
    shutil.copy2(dino_src, dino_dst)
    os.chmod(dino_dst, 0o755)

    sysroot_libc = os.path.join(repo, "runtime", "sdk", "sysroot", arch, "lib", "libc.so")
    if os.path.isfile(sysroot_libc):
        libc_dst = os.path.join(rootfs, "lib", "libc.so")
        shutil.copy2(sysroot_libc, libc_dst)
        os.chmod(libc_dst, 0o755)

    # 2. Stage NSS-backed TLS curl as /bin/curl-tls (keeping /bin/curl fast for user/init boot)
    #    plus libcurl.so.4 + libz.so.1 so `dino pkg install` works over HTTPS.
    sysdeps_dir = os.path.join(repo, "ports", "sysdeps", "out", arch)
    curl_src = os.path.join(sysdeps_dir, "bin", "curl")
    libcurl_src = os.path.join(sysdeps_dir, "lib", "libcurl.so.4.8.0")
    libz_src = os.path.join(sysdeps_dir, "lib", "libz.so.1.3.1")
    for src in (curl_src, libcurl_src, libz_src):
        if not os.path.isfile(src):
            raise RuntimeError(f"Missing TLS curl/sysdep artifact: {src}")

    shutil.copy2(curl_src, os.path.join(rootfs, "bin", "curl-tls"))
    os.chmod(os.path.join(rootfs, "bin", "curl-tls"), 0o755)
    for lib_name in ("libcurl.so.4", "libcurl.so"):
        dst = os.path.join(rootfs, "lib", lib_name)
        shutil.copy2(libcurl_src, dst)
        os.chmod(dst, 0o755)
    for lib_name in ("libz.so.1", "libz.so"):
        dst = os.path.join(rootfs, "lib", lib_name)
        shutil.copy2(libz_src, dst)
        os.chmod(dst, 0o755)

    # 3. Stage /etc/ssl/certs/ca-certificates.crt + /etc/dinoforge/pki/ public certs ONLY.
    certs_src_dir = os.path.join(repo, "config", "certs")
    pki_dst_dir = os.path.join(rootfs, "etc", "dinoforge", "pki")
    ssl_certs_dir = os.path.join(rootfs, "etc", "ssl", "certs")
    os.makedirs(pki_dst_dir, exist_ok=True)
    os.makedirs(ssl_certs_dir, exist_ok=True)

    root_ca_src = os.path.join(certs_src_dir, "dinoforge-root-ca.crt")
    shutil.copy2(root_ca_src, os.path.join(pki_dst_dir, "root-ca.crt"))
    shutil.copy2(root_ca_src, os.path.join(pki_dst_dir, "dinoforge-root-ca.crt"))

    tier_map = {
        "dinoforge-tier0-kernel-ca.crt": "tier0.crt",
        "dinoforge-tier1-driver-ca.crt": "tier1.crt",
        "dinoforge-tier2-system-ca.crt": "tier2.crt",
        "dinoforge-tier3-pkg-ca.crt": "tier3.crt",
        "dinoforge-tier4-tls-ca.crt": "tier4.crt",
    }
    for src_name, dst_name in tier_map.items():
        shutil.copy2(os.path.join(certs_src_dir, src_name), os.path.join(pki_dst_dir, dst_name))

    sys_bundle = os.path.join(ssl_certs_dir, "ca-certificates.crt")
    ensure_root_ca_in_bundle(sys_bundle, root_ca_src)
    shutil.copy2(sys_bundle, os.path.join(pki_dst_dir, "ca-certificates.crt"))

    # 4. Stage /etc/dinopkg/trust.json (public Ed25519 keys ONLY), /etc/resolv.conf,
    #    /tmp, and store/consent dirs (outside Class-D FBE /config/).
    trust_path = os.path.join(rootfs, "etc", "dinopkg", "trust.json")
    os.makedirs(os.path.dirname(trust_path), exist_ok=True)
    with open(trust_path, "w", encoding="utf-8") as f:
        json.dump(trust_data, f, indent=2)
        f.write("\n")

    resolv_path = os.path.join(rootfs, "etc", "resolv.conf")
    if not os.path.exists(resolv_path):
        with open(resolv_path, "w", encoding="utf-8") as f:
            f.write("nameserver 10.0.2.3\n")

    for d in (
        os.path.join(rootfs, "tmp"),
        os.path.join(rootfs, "store", "packages"),
        os.path.join(rootfs, "store", "generations"),
        os.path.join(rootfs, "data", "services", "userd"),
        os.path.join(rootfs, "data", "services", "dinopkg"),
    ):
        os.makedirs(d, exist_ok=True)

    inodes = count_inodes(rootfs)
    print(f"[imh6-e2e:{arch}] Staged rootfs={rootfs} inodes={inodes}/4096")
    if inodes >= 4096:
        raise RuntimeError(f"DinoFS inode count {inodes} >= 4096")

    disk_img = os.path.join(work_dir, "v1-disk.img")
    xtask_bin = os.path.join(repo, "target", "debug", "xtask")
    mkfs_cmd = [xtask_bin] if os.path.exists(xtask_bin) else ["cargo", "run", "-p", "xtask", "--"]
    mkfs_cmd += ["mkfs", "--out", disk_img, "--disk-mb", "512", "--rootfs", rootfs]
    subprocess.run(mkfs_cmd, cwd=repo, check=True)

    nvme_src = os.path.join(forge_dir, "nvme-disk.img")
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    if os.path.exists(nvme_src):
        shutil.copy2(nvme_src, nvme_dst)
    else:
        with open(nvme_dst, "wb") as f:
            f.write(b"DINOFORGE_NVME_2.0_OK" + b"\x00" * (2 * 1024 * 1024 - 19))

    return disk_img, esp_dst


def kill_imh6_stray_qemu() -> None:
    subprocess.run(
        ["pkill", "-TERM", "-f", "target/imh6-work/"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def qmp_quit(qmp_sock: str) -> None:
    if not os.path.exists(qmp_sock):
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect(qmp_sock)
            s.recv(4096)
            s.sendall(b'{"execute":"qmp_capabilities"}\n')
            s.recv(4096)
            s.sendall(b'{"execute":"quit"}\n')
            s.recv(4096)
    except OSError:
        pass


def build_qemu_cmd(repo: str, arch: str, work_dir: str, disk_img: str, esp_dst: str, ram: int) -> tuple[list[str], str]:
    qmp_sock = os.path.join(work_dir, "qmp.sock")
    if os.path.exists(qmp_sock):
        os.unlink(qmp_sock)
    nvme_dst = os.path.join(work_dir, "nvme-disk.img")
    qemu_bin = f"/opt/homebrew/bin/qemu-system-{arch}"
    if not os.path.exists(qemu_bin):
        qemu_bin = f"qemu-system-{arch}"

    if arch == "aarch64":
        bios = "/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
        if not os.path.exists(bios):
            bios = "/usr/share/AAVMF/AAVMF_CODE.fd"
        cmd = [
            qemu_bin,
            "-accel", "hvf",
            "-machine", "virt,gic-version=3,highmem=on",
            "-cpu", "host",
            "-smp", "4",
            "-m", f"{ram}M",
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
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-display", "none",
            "-serial", "stdio",
        ]
        return cmd, qmp_sock

    forge_dir = os.path.join(repo, "target", "forge", "qemu-x86_64")
    ovmf_code = "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
    ovmf_vars_src = os.path.join(forge_dir, "ovmf-vars.fd")
    if not os.path.exists(ovmf_vars_src):
        ovmf_vars_src = "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
    ovmf_vars = os.path.join(work_dir, "ovmf-vars.fd")
    shutil.copy2(ovmf_vars_src, ovmf_vars)
    cmd = [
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
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-display", "none",
        "-serial", "stdio",
    ]
    return cmd, qmp_sock


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QEMU E2E for DinoForgeOS /bin/dino")
    parser.add_argument("--arch", choices=["aarch64", "x86_64"], default=host_native_arch())
    parser.add_argument("--hub", default=DEFAULT_HUB_URL)
    parser.add_argument("--timeout", type=int, default=120, help="Upper-bound hung-VM watchdog (seconds)")
    parser.add_argument("--ram", type=int, default=2048)
    parser.add_argument("--stage-only", action="store_true", help="Audit, verify hub, and stage target/imh6-work without launching QEMU")
    parser.add_argument("--diag", action="store_true", help="Run diagnostic steps (/bin/dino --help, /bin/curl-tls --version, /bin/dino pkg list)")
    parser.add_argument("--allow-tcg", action="store_true", help="Override §10.6 host-native QEMU guard")
    args = parser.parse_args()

    native = host_native_arch()
    if args.arch != native and not args.allow_tcg:
        raise RuntimeError(
            f"AGENTS.md §10.6 forbids slow cross-arch TCG QEMU ({args.arch} on {native} host). "
            f"Run with --arch {native} for live QEMU; x86_64 is verified via static ELF64/W^X audit."
        )

    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))

    # Always audit both aarch64 and x86_64 /bin/dino binaries for strict W^X & PT_INTERP.
    for audit_arch in ("aarch64", "x86_64"):
        dino_path = os.path.join(repo, "services", "dinopkg", "client", "out", audit_arch, "bin", "dino")
        info = audit_elf64_wx(dino_path, audit_arch)
        print(f"[imh6-audit] {info}")

    trust_data = verify_hub_and_build_trust(repo, args.hub)
    print(f"[imh6-hub] Verified {args.hub} sample packages & Root-CA TLS; trust keys={list(trust_data['registries'].keys())}")

    work_dir = os.path.join(repo, "target", "imh6-work", f"qemu-{args.arch}")
    os.makedirs(work_dir, exist_ok=True)
    disk_img, esp_dst = stage_workspace(repo, args.arch, work_dir, trust_data)

    if args.stage_only:
        print(f"[imh6-e2e:{args.arch}] Stage-only complete: {work_dir}")
        return 0

    kill_imh6_stray_qemu()
    launch_cmd, qmp_sock = build_qemu_cmd(repo, args.arch, work_dir, disk_img, esp_dst, args.ram)

    if args.diag:
        steps = [
            ("/bin/dino --help", "USAGE:"),
            ("/bin/curl-tls --version", "libcurl/"),
            ("cat /etc/dinopkg/trust.json", "registries"),
            ("/bin/dino pkg list", "generation:"),
            (f"/bin/curl-tls -fsS --cacert /etc/dinoforge/pki/ca-certificates.crt {args.hub}/health", '"status":"ok"'),
        ]
    else:
        steps = [
            (f"/bin/dino pkg install dino-hello@0.1.0 --hub {args.hub}", "installed dino-hello 0.1.0 ->"),
            (f"/bin/dino pkg install dino-hello@0.2.0 --hub {args.hub}", "installed dino-hello 0.2.0 ->"),
            ("/bin/dino pkg list", "dino-hello 0.2.0"),
            ("/bin/dino pkg rollback", "rolled back gen-2 -> gen-1 in "),
            ("/bin/dino pkg list", "dino-hello 0.1.0"),
            ("cat /store/current", "generations/gen-1"),
            ("stat /store/generations/gen-1/bin/dino-hello", "dino-hello"),
            (f"/bin/dino pkg install dino-netprobe --hub {args.hub}", "explicit user consent required"),
            ("/bin/dino pkg consent list", "dino-netprobe"),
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
    passed = False
    rollback_us = None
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

                if "[FAULT]" in text or "PANIC!" in text:
                    print("\nE2E_IMH6_FAIL reason=kernel_fault_or_panic")
                    break

                if step == -1:
                    accel_idx = text.find("dinoforge> accel")
                    if accel_idx != -1 and "dinoforge> " in text[accel_idx + 16 :]:
                        step = 0
                        step_start_idx = len(text)
                        os.write(master, (steps[0][0] + "\n").encode("utf-8"))
                else:
                    sub = text[step_start_idx:]
                    expected = steps[step][1]
                    if expected in sub and "dinoforge> " in sub[sub.find(expected) :]:
                        if not args.diag and step == 3:
                            m = re.search(r"rolled back gen-2 -> gen-1 in (\d+)us", sub)
                            if not m:
                                print("\nE2E_IMH6_FAIL reason=missing_rollback_timing")
                                break
                            rollback_us = int(m.group(1))
                            if rollback_us >= 100_000:
                                print(f"\nE2E_IMH6_FAIL reason=rollback_exceeded_100ms ({rollback_us}us)")
                                break
                        step += 1
                        if step >= len(steps):
                            passed = True
                            print(f"\nE2E_IMH6_PASS arch={args.arch} rollback_us={rollback_us}")
                            qmp_quit(qmp_sock)
                            break
                        step_start_idx = len(text)
                        os.write(master, (steps[step][0] + "\n").encode("utf-8"))
                    elif "spawn " in sub and " failed:" in sub and "dinoforge> " in sub[sub.find(" failed:") :]:
                        print(f"\nE2E_IMH6_FAIL step={step} cmd={steps[step][0]!r}")
                        qmp_quit(qmp_sock)
                        break
                    elif "dino: error:" in sub and expected != "explicit user consent required":
                        if "dinoforge> " in sub[sub.find("dino: error:") :]:
                            print(f"\nE2E_IMH6_FAIL step={step} cmd={steps[step][0]!r}")
                            qmp_quit(qmp_sock)
                            break
            if proc.poll() is not None:
                break
        else:
            print(f"\nE2E_IMH6_FAIL reason=watchdog_timeout ({args.timeout}s)")
            qmp_quit(qmp_sock)
    finally:
        try:
            os.close(master)
        except OSError:
            pass
        qmp_quit(qmp_sock)
        if proc.poll() is None:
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
        kill_imh6_stray_qemu()

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
