#!/usr/bin/env python3
"""
DinoForgeOS Development Rootfs Packager & Stager
================================================
Packs all cross-compiled DinoForgeOS development applications and toolchains
for a target architecture (aarch64 or x86_64) into a signed-ready `.tar.zst`
archive, and stages/verifies that archive into any profile's DinoFS rootfs
before `xtask mkfs` builds the bootable/prebuilt OS image.

Bundled development suite:
  - Firefox Nightly (WebRender-on-Loom + e10s + DejaVu Sans Mono + NSS/NSPR)
  - VS Code 1.152.0 (upstream workbench + dinoforge-vscode-host + rg + native addons)
  - Node.js v22 (/bin/node + /lib/libuv.so)
  - LLVM/Clang 21 + LLD + Clangd + CMake 3.31 + Ninja + C/C++23 Sysroot
  - Python 3.13 + dinoforge.loom
  - Git (full CLI + git-remote-https + git-core)
  - GitHub CLI (`gh`)
  - OpenSSH (`ssh`, `ssh-keygen`, `ssh-agent`, `sshd`, `sftp-server`)
  - Curl, POSIX `sh`, `pcre2grep`, and shared libraries (`ld-dino.so`, `libc.so`, `libc++.so.1`, etc.)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP_CMAKE_PLATFORMS = (
    "Windows", "Darwin", "AIX", "SunOS", "FreeBSD", "NetBSD",
    "OpenBSD", "DragonFly", "BlueGene", "Catamount", "Cray", "Fuchsia",
    "Haiku", "HP-UX", "IRIX", "MSYS", "CYGWIN", "QNX", "SerenityOS",
    "SCO_SV", "SINIX", "Tru64", "ULTRIX", "UnixWare", "Xenix", "iOS",
    "tvOS", "watchOS", "visionOS", "Android", "DOS", "eCos", "GHS",
    "Midipix", "MirBSD", "MP-RAS", "OS2", "RISCos", "Syllable", "WASI",
)

SKIP_CMAKE_COMPILERS = (
    "MSVC", "Intel", "XL", "SunPro", "PGI", "NVHPC", "Watcom", "Borland",
    "Bruce", "Compaq", "Cray", "Embarcadero", "Fujitsu", "GHS", "HP", "IAR",
    "LCC", "Microchip", "NAG", "OrangeC", "PathScale", "QCC", "SDCC", "SCO",
    "Tasking", "TI", "TinyCC", "VisualAge", "zOS", "ARMCC", "ADSP", "AppleClang",
    "CrayClang", "Flang", "G95", "IntelLLVM", "NVIDIA", "OpenWatcom", "PGI",
    "TI_DSP",
)

REQUIRED_ROOTFS_BINARIES = (
    "apps/firefox/firefox",
    "apps/firefox/libxul.so",
    "apps/vscode/bin/dinoforge-vscode-host",
    "apps/vscode/workbench/out/server-main.js",
    "bin/node",
    "bin/python3",
    "bin/git",
    "bin/gh",
    "bin/clang",
    "bin/clang++",
    "bin/ld.lld",
    "bin/clangd",
    "bin/cmake",
    "bin/ninja",
    "bin/ssh",
    "bin/ssh-keygen",
    "bin/curl",
    "bin/rg",
    "sbin/sshd",
    "lib/ld-dino.so",
    "lib/libc.so",
    "lib/libuv.so",
)

ELF_MACHINE_BY_ARCH = {
    "aarch64": 183,  # EM_AARCH64
    "x86_64": 62,    # EM_X86_64
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_elf_arch(path: Path, expected_arch: str) -> None:
    data = path.read_bytes()[:20]
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"{path} is not a valid ELF binary")
    e_machine = int.from_bytes(data[18:20], "little")
    want = ELF_MACHINE_BY_ARCH[expected_arch]
    if e_machine != want:
        raise RuntimeError(
            f"{path} has ELF e_machine={e_machine}, expected {want} ({expected_arch})"
        )


def copy_file_clean(src: Path, dst: Path, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    shutil.copy2(src, dst)
    if mode is not None:
        os.chmod(dst, mode)


def stage_overlay_tree(src: Path, dst: Path, skip_names: set[str] | None = None) -> None:
    if not src.is_dir():
        return
    skip_names = skip_names or set()
    for root_dir, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip_names and d != "__pycache__"]
        rel = Path(root_dir).relative_to(src)
        out_dir = dst / rel
        out_dir.mkdir(parents=True, exist_ok=True)
        for fname in files:
            if fname in skip_names or fname.endswith((".pyc", ".pyo", ".a", ".la")):
                continue
            sp = Path(root_dir) / fname
            dp = out_dir / fname
            if sp.is_symlink():
                target = os.readlink(sp)
                resolved = sp.resolve()
                if resolved.is_file():
                    copy_file_clean(resolved, dp)
                elif not dp.exists():
                    os.symlink(target, dp)
            elif sp.is_file():
                copy_file_clean(sp, dp)


def count_tree_stats(root: Path) -> tuple[int, int]:
    inodes = 0
    total_bytes = 0
    for root_dir, dirs, files in os.walk(root):
        inodes += len(dirs) + len(files)
        for fname in files:
            p = Path(root_dir) / fname
            try:
                st = p.lstat()
                if stat.S_ISREG(st.st_mode):
                    total_bytes += st.st_size
            except OSError:
                pass
    return inodes, total_bytes


def stage_all_ports(repo: Path, arch: str, dst: Path) -> dict:
    for rel in (
        "bin", "sbin", "lib", "lib/node_modules", "usr/lib/node_modules",
        "libexec", "etc/dinoforge", "etc/ssl/certs", "etc/ssh",
        "apps/firefox", "apps/vscode", "sdk/sysroot", "tmp",
    ):
        (dst / rel).mkdir(parents=True, exist_ok=True)

    # 1. Firefox Nightly (WebRender-on-Loom + e10s + DejaVu Sans Mono + NSS/NSPR)
    ff_out = repo / "ports" / "firefox" / "out" / arch
    if not (ff_out / "apps" / "firefox" / "libxul.so").is_file():
        raise FileNotFoundError(f"Missing Firefox build in {ff_out}")
    stage_overlay_tree(ff_out / "apps" / "firefox", dst / "apps" / "firefox")
    if (ff_out / "etc").is_dir():
        stage_overlay_tree(ff_out / "etc", dst / "etc")
    if (ff_out / "lib").is_dir():
        for item in (ff_out / "lib").iterdir():
            if item.is_file():
                copy_file_clean(item, dst / "lib" / item.name, 0o755)

    # 2. C/C++23 Sysroot & runtime DSOs (ld-dino.so, libc.so, libc++.so.1, libuv.so)
    sysroot_src = repo / "runtime" / "sdk" / "sysroot" / arch
    for sub in ("include", "lib"):
        s_dir = sysroot_src / sub
        d_dir = dst / "sdk" / "sysroot" / sub
        if d_dir.exists():
            shutil.rmtree(d_dir)
        shutil.copytree(s_dir, d_dir)

    for libname in ("ld-dino.so", "libc.so", "libunwind.so.1", "libc++abi.so.1", "libc++.so.1"):
        src_p = sysroot_src / "lib" / libname
        if src_p.is_file():
            copy_file_clean(src_p, dst / "lib" / libname, 0o755)

    node_libuv = repo / "ports" / "node" / "dist" / arch / "lib" / "libuv.so"
    if not node_libuv.is_file():
        raise FileNotFoundError(f"Missing Node libuv.so at {node_libuv}")
    copy_file_clean(node_libuv, dst / "lib" / "libuv.so", 0o755)

    # 3. Sysdeps (curl, sh, pcre2grep + shared libs like libssl/libcrypto/libz/libcurl)
    sysdeps_out = repo / "ports" / "sysdeps" / "out" / arch
    if (sysdeps_out / "bin").is_dir():
        for name in ("curl", "sh", "pcre2grep", "xmlwf"):
            p = sysdeps_out / "bin" / name
            if p.is_file():
                copy_file_clean(p, dst / "bin" / name, 0o755)
    if (sysdeps_out / "lib").is_dir():
        for item in (sysdeps_out / "lib").iterdir():
            if item.is_file() and ".so" in item.name and not item.name.endswith(".a"):
                if not (dst / "lib" / item.name).exists():
                    copy_file_clean(item, dst / "lib" / item.name, 0o755)

    # 4. Native LLVM/Clang 21 + LLD + Clangd + CMake 3.31 + Ninja
    native_bins = repo / "runtime" / "sdk" / "native-bins" / arch
    for name in ("clang", "clang++", "ld.lld", "clangd", "cmake", "ninja"):
        src = native_bins / "bin" / name
        if not src.is_file():
            raise FileNotFoundError(f"Missing native toolchain binary: {src}")
        copy_file_clean(src, dst / "bin" / name, 0o755)

    res_src = native_bins / "lib" / "clang" / "21" / "include"
    if res_src.is_dir():
        res_dst = dst / "lib" / "clang" / "21" / "include"
        res_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(res_src, res_dst, dirs_exist_ok=True)

    cmake_share_src = native_bins / "share" / "cmake-3.31"
    cmake_share_dst = dst / "share" / "cmake-3.31"
    if cmake_share_src.is_dir():
        cmake_share_dst.mkdir(parents=True, exist_ok=True)
        for root_dir, _dirs, files in os.walk(cmake_share_src):
            rel = Path(root_dir).relative_to(cmake_share_src)
            rel_str = str(rel)
            if rel_str.startswith("Templates"):
                continue
            out_dir = cmake_share_dst / rel
            out_dir.mkdir(parents=True, exist_ok=True)
            for fname in files:
                if rel_str.startswith("Modules/Platform") and fname.startswith(SKIP_CMAKE_PLATFORMS):
                    continue
                if rel_str == "Modules":
                    if fname.startswith("Find") and fname not in ("FindThreads.cmake", "FindPkgConfig.cmake"):
                        continue
                    if fname.startswith((
                        "CMakeCSharp", "CMakeCUDA", "CMakeFortran", "CMakeHIP", "CMakeISPC",
                        "CMakeJava", "CMakeOBJC", "CMakeSwift", "CPack", "CTest",
                        "ExternalProject", "FetchContent", "GoogleTest", "UseJava", "UseSWIG",
                        "FortranCInterface", "DeployQt4", "BundleUtilities",
                    )):
                        continue
                if rel_str.startswith("Modules/Compiler") and not fname.endswith("-DetermineCompiler.cmake"):
                    if fname.startswith(SKIP_CMAKE_COMPILERS):
                        continue
                copy_file_clean(Path(root_dir) / fname, out_dir / fname)

    # 5. Python 3.13 + dinoforge.loom
    py_out = repo / "ports" / "python" / "out" / arch
    if not (py_out / "bin" / "python3").is_file():
        raise FileNotFoundError(f"Missing Python 3.13 build in {py_out}")
    stage_overlay_tree(py_out, dst, skip_names={"test_python_ffi", "test", "tests", "idlelib", "tkinter", "turtle.py", "turtledemo", "ensurepip"})

    # 6. Node.js v22
    node_bin = repo / "ports" / "node" / "dist" / arch / "bin" / "node"
    if not node_bin.is_file():
        raise FileNotFoundError(f"Missing Node.js binary: {node_bin}")
    copy_file_clean(node_bin, dst / "bin" / "node", 0o755)

    # 7. VS Code 1.152.0 (upstream workbench + dinoforge-vscode-host + rg + native addons)
    pkg_script = repo / "ports" / "vscode" / "scripts" / "package-vscode-app.sh"
    subprocess.run([str(pkg_script), arch, str(dst / "apps" / "vscode")], cwd=repo, check=True)
    vs_out = repo / "ports" / "vscode" / "out" / arch
    if (vs_out / "bin" / "rg").is_file():
        copy_file_clean(vs_out / "bin" / "rg", dst / "bin" / "rg", 0o755)
    if (vs_out / "lib" / "node_modules").is_dir():
        for mod in (vs_out / "lib" / "node_modules").iterdir():
            if mod.is_file():
                copy_file_clean(mod, dst / "lib" / "node_modules" / mod.name, 0o755)
                copy_file_clean(mod, dst / "usr" / "lib" / "node_modules" / mod.name, 0o755)

    # 8. Git (full CLI + git-remote-https + git-core)
    git_out = repo / "ports" / "git" / "out" / arch
    if not (git_out / "bin" / "git").is_file():
        raise FileNotFoundError(f"Missing Git build in {git_out}")
    copy_file_clean(git_out / "bin" / "git", dst / "bin" / "git", 0o755)
    git_core_src = git_out / "libexec" / "git-core"
    if git_core_src.is_dir():
        git_core_dst = dst / "libexec" / "git-core"
        git_core_dst.mkdir(parents=True, exist_ok=True)
        for name in ("git-remote-http", "git-http-fetch", "git-http-push"):
            p = git_core_src / name
            if p.is_file():
                copy_file_clean(p, git_core_dst / name, 0o755)
        if (git_core_dst / "git-remote-http").is_file():
            copy_file_clean(git_core_dst / "git-remote-http", git_core_dst / "git-remote-https", 0o755)
            copy_file_clean(git_core_dst / "git-remote-http", dst / "bin" / "git-remote-https", 0o755)

    # 9. GitHub CLI (`gh`)
    gh_bin = repo / "ports" / "gh" / "out" / arch / "bin" / "gh"
    if not gh_bin.is_file():
        raise FileNotFoundError(f"Missing GitHub CLI binary: {gh_bin}")
    copy_file_clean(gh_bin, dst / "bin" / "gh", 0o755)

    # 10. OpenSSH (`ssh`, `ssh-keygen`, `ssh-agent`, `sshd`, `sshd-session`, `sftp-server`)
    ssh_out = repo / "ports" / "openssh" / "out" / arch
    if not (ssh_out / "bin" / "ssh").is_file():
        raise FileNotFoundError(f"Missing OpenSSH build in {ssh_out}")
    for name in ("ssh", "ssh-keygen", "ssh-agent"):
        p = ssh_out / "bin" / name
        if p.is_file():
            copy_file_clean(p, dst / "bin" / name, 0o755)
    if (ssh_out / "sbin" / "sshd").is_file():
        copy_file_clean(ssh_out / "sbin" / "sshd", dst / "sbin" / "sshd", 0o755)
    if (ssh_out / "libexec").is_dir():
        for name in ("sshd-session", "sftp-server"):
            p = ssh_out / "libexec" / name
            if p.is_file():
                copy_file_clean(p, dst / "libexec" / name, 0o755)
    if (ssh_out / "etc").is_dir():
        stage_overlay_tree(ssh_out / "etc", dst / "etc" / "ssh")

    # Verify every required ELF binary matches target arch
    entries: dict[str, dict] = {}
    for rel in REQUIRED_ROOTFS_BINARIES:
        p = dst / rel
        if not p.is_file():
            raise RuntimeError(f"Missing required dev-rootfs file after staging: {rel}")
        if not rel.endswith(".js"):
            check_elf_arch(p, arch)
        entries[rel] = {"size": p.stat().st_size, "sha256": sha256_file(p)}

    inodes, total_bytes = count_tree_stats(dst)
    manifest = {
        "schema": "dinoforge.dev-ports.v1",
        "arch": arch,
        "inodes": inodes,
        "total_bytes": total_bytes,
        "binaries": entries,
    }
    (dst / "etc" / "dinoforge" / "dev-ports-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def verify_signature(archive: Path, sig: Path, ca_root: Path, ca_tier: Path) -> None:
    subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_root), str(ca_tier)],
        check=True,
    )
    tier_txt = subprocess.check_output(
        ["openssl", "x509", "-in", str(ca_tier), "-noout", "-text"],
        text=True,
    )
    if "1.3.6.1.4.1.61337.1.2" not in tier_txt:
        raise RuntimeError(f"{ca_tier} missing Tier-2 OID 1.3.6.1.4.1.61337.1.2")
    with tempfile.NamedTemporaryFile(suffix=".pub", delete=False) as tf:
        pub_path = Path(tf.name)
    try:
        pub_pem = subprocess.check_output(
            ["openssl", "x509", "-in", str(ca_tier), "-pubkey", "-noout"],
        )
        pub_path.write_bytes(pub_pem)
        subprocess.run(
            ["openssl", "dgst", "-sha384", "-verify", str(pub_path), "-signature", str(sig), str(archive)],
            check=True,
        )
    finally:
        pub_path.unlink(missing_ok=True)


def cmd_pack(args: argparse.Namespace) -> None:
    repo = Path(args.repo).resolve()
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=f"df-dev-ports-{args.arch}-") as td:
        stage_dir = Path(td) / "rootfs"
        manifest = stage_all_ports(repo, args.arch, stage_dir)
        inodes = manifest["inodes"]
        mb = manifest["total_bytes"] / (1024 * 1024)
        print(
            f"[dev-ports] Staged {args.arch}: {inodes} inodes, {mb:.1f} MiB uncompressed "
            f"({len(manifest['binaries'])} verified ELF/runtime roots)"
        )
        if inodes > 3600:
            raise RuntimeError(
                f"Staged dev-ports inode count {inodes} too close to DinoFS MAX_INODES=4096!"
            )

        tar_proc = subprocess.Popen(
            ["tar", "-cf", "-", "-C", str(stage_dir), "."],
            stdout=subprocess.PIPE,
        )
        zstd_level = f"-{args.level}"
        subprocess.run(
            ["zstd", "-T0", zstd_level, "-f", "-o", str(out_path)],
            stdin=tar_proc.stdout,
            check=True,
        )
        assert tar_proc.stdout is not None
        tar_proc.stdout.close()
        rc = tar_proc.wait()
        if rc != 0:
            raise RuntimeError(f"tar exited with {rc}")

    out_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"[dev-ports] Wrote {out_path} ({out_mb:.1f} MiB, sha256={sha256_file(out_path)})")


def cmd_apply(args: argparse.Namespace) -> None:
    archive = Path(args.archive).resolve()
    rootfs = Path(args.rootfs).resolve()
    if not archive.is_file():
        raise FileNotFoundError(f"Archive not found: {archive}")
    if args.sig:
        verify_signature(archive, Path(args.sig), Path(args.ca_root), Path(args.ca_tier))
        print(f"[dev-ports] Verified Tier-2 ECDSA-SHA384 signature on {archive.name}")

    rootfs.mkdir(parents=True, exist_ok=True)
    # Preserve profile-specific /etc/dinoforge/sysconfig.toml & /config/devices.toml if present
    preserved: dict[Path, bytes] = {}
    for rel in (
        "etc/dinoforge/sysconfig.toml",
        "config/devices.toml",
        "config/users.toml",
        "etc/ssl/certs/ca-certificates.crt",
    ):
        p = rootfs / rel
        if p.is_file():
            preserved[p] = p.read_bytes()

    zstd_proc = subprocess.Popen(["zstd", "-dc", str(archive)], stdout=subprocess.PIPE)
    subprocess.run(
        ["tar", "-xf", "-", "-C", str(rootfs)],
        stdin=zstd_proc.stdout,
        check=True,
    )
    assert zstd_proc.stdout is not None
    zstd_proc.stdout.close()
    rc = zstd_proc.wait()
    if rc != 0:
        raise RuntimeError(f"zstd -dc exited with {rc}")

    for p, data in preserved.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    for rel in REQUIRED_ROOTFS_BINARIES:
        p = rootfs / rel
        if not p.is_file():
            raise RuntimeError(f"After extraction, missing required dev binary: {rel}")

    inodes, total_bytes = count_tree_stats(rootfs)
    print(
        f"[dev-ports] Applied {archive.name} -> {rootfs} "
        f"(total {inodes} inodes, {total_bytes / (1024 * 1024):.1f} MiB)"
    )
    if inodes >= 4000:
        raise RuntimeError(f"Combined rootfs inode count {inodes} exceeds safe DinoFS ceiling (4000/4096)")


def main() -> None:
    ap = argparse.ArgumentParser(description="Pack and stage DinoForgeOS full development rootfs binaries")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Pack all cross-compiled dev binaries for an arch into .tar.zst")
    p_pack.add_argument("--arch", choices=("aarch64", "x86_64"), required=True)
    p_pack.add_argument("--out", required=True)
    p_pack.add_argument("--repo", default=".")
    p_pack.add_argument("--level", type=int, default=9)
    p_pack.set_defaults(func=cmd_pack)

    p_apply = sub.add_parser("apply", help="Verify and apply a dev-ports .tar.zst into a profile rootfs/")
    p_apply.add_argument("--archive", required=True)
    p_apply.add_argument("--rootfs", required=True)
    p_apply.add_argument("--sig")
    p_apply.add_argument("--ca-root", default="config/certs/dinoforge-root-ca.crt")
    p_apply.add_argument("--ca-tier", default="config/certs/dinoforge-tier2-system-ca.crt")
    p_apply.set_defaults(func=cmd_apply)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
