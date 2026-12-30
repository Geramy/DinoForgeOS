#!/usr/bin/env python3
"""Deterministic Nintendo Switch 1 (Tegra X1) bootloader & full-chain QEMU verification.

Verifies:
  1. Stage-0 BPMP `payload.bin` Tegra X1 IRAM bounds, 64-byte header, absence of embedded
     KERNEL.ELF, and ARMv4T disassembly (real entry prologue + compiled code + all 8 Tegra210
     hardware MMIO base constants: CAR, PMC, I2C5, EMC, MC, SDMMC1, SB, FLOW).
  2. Stage-1 AArch64 `EFI/DINOFORGE/STAGE1.BIN` size, 64-byte `ARMd` header, absence of the
     legacy placeholder `wfe` NOP-sled stub, and AArch64 disassembly (MMU setup: TTBR0_EL1,
     TTBR1_EL1, SCTLR_EL1, MAIR_EL1, TCR_EL1; resident EL3 PSCI monitor: VBAR_EL3; indirect
     branch `br xN`; `eret`).
  3. Live `qemu-system-aarch64` Cortex-A57 execution smoke test of `STAGE1.BIN` using
     event-driven UART stream matching for `[DINOBOOT-STAGE1]` (zero blind sleeps, strict
     watchdog timeout, guaranteed QEMU cleanup with zero stray processes).
  4. Full end-to-end `yellows8/tegra_qemu` (`-machine tegrax1`) boot gate from a multi-block
     MBR+FAT32 SD image (8 or 32 sectors/cluster) through BPMP Stage-0 ->
     `STAGE1.BIN` -> higher-half `KERNEL.ELF` -> Tegra X1 GICv2 + live ARM Generic Timer IRQs
     (`timer_ticks > 0` and `hook_ticks > 0`) -> live `TegraSdmmc1` DinoFS rootfs mount ->
     resident `VBAR_EL3` PSCI SMP -> Ring-3 `INIT.ELF`.
  5. Optional two-boot SD persistence gate checks BOOT.LOG readback and rejects changed image
     sectors outside BOOT.LOG/ROOTFS.IMG extents on each boot.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import selectors
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Sequence

from switch1_sd_audit import Fat32Image, changed_sectors, poison_file_tail, sector_digests

# ---------------------------------------------------------------------------
# Tegra X1 / Switch 1 Bootloader Constants
# ---------------------------------------------------------------------------

TEGRA210_IRAM_SPAN = 196_608  # 192 KiB (0x4001_0000 .. 0x4004_0000)
STAGE0_MIN_SIZE = 68
STAGE0_MAX_SIZE = 129_024  # 126 KiB (strictly < 196_608 IRAM span)

ARMV4T_BRANCH_OVER_HEADER = 0xEA00_000E  # b +0x40
SWITCH1_PAYLOAD_MAGIC = b"DFSW1PL\0"
SWITCH1_IRAM_ENTRY = 0x4001_0000
SWITCH1_CCPLEX_ENTRY_PHYS = 0x8008_0000

STAGE1_MIN_SIZE = 4096
ARM64_BRANCH_OVER_HEADER = 0x1400_0010  # b +0x40
ARM64_IMAGE_MAGIC_BYTES = b"ARM\x64"  # "ARMd" at 0x38..0x3C

AARCH64_NOP = 0xD503_201F
AARCH64_WFE = 0xD503_205F
AARCH64_B_SELF = 0x17FF_FFFF
ARMV4T_B_SELF = 0xEAFF_FFFE

# Required Tegra210 hardware MMIO peripheral base addresses & non-overlapping apertures.
TEGRA210_MMIO_BASES: list[tuple[str, int, int]] = [
    ("CAR", 0x6000_6000, 0x1000),
    ("PMC", 0x7000_E400, 0x0800),
    ("I2C5", 0x7000_D000, 0x0100),
    ("EMC", 0x7001_B000, 0x1000),
    ("MC", 0x7001_9000, 0x1000),
    ("SDMMC1", 0x700B_0000, 0x0200),
    ("SB", 0x6000_C200, 0x0100),
    ("FLOW", 0x6000_7000, 0x0100),
]

STAGE1_REQUIRED_INSNS: list[tuple[str, re.Pattern[str]]] = [
    ("msr ttbr0_el1", re.compile(r"\bmsr\s+ttbr0_el1\s*,", re.IGNORECASE)),
    ("msr ttbr1_el1", re.compile(r"\bmsr\s+ttbr1_el1\s*,", re.IGNORECASE)),
    ("msr sctlr_el1", re.compile(r"\bmsr\s+sctlr_el1\s*,", re.IGNORECASE)),
    ("msr mair_el1", re.compile(r"\bmsr\s+mair_el1\s*,", re.IGNORECASE)),
    ("msr tcr_el1", re.compile(r"\bmsr\s+tcr_el1\s*,", re.IGNORECASE)),
    ("msr vbar_el3", re.compile(r"\bmsr\s+vbar_el3\s*,", re.IGNORECASE)),
    ("br xN", re.compile(r"\bbr\s+x(?:[0-9]|[12][0-9]|30)\b", re.IGNORECASE)),
    ("eret", re.compile(r"\beret\b", re.IGNORECASE)),
]

STAGE1_SERIAL_MARKER = "[DINOBOOT-STAGE1]"

# Disassembly line regex: "      40: e321f0d3     \tmsr\tCPSR_c, #211"
OBJDUMP_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{4,8}(?:\s+[0-9a-fA-F]{4})?)\s+(.+?)\s*$"
)

# ---------------------------------------------------------------------------
# Process Tracking & Guaranteed Cleanup
# ---------------------------------------------------------------------------

_ACTIVE_PROCS: set[subprocess.Popen[bytes]] = set()
_CLEANUP_LOCK = threading.Lock()


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    """Forcefully and cleanly terminate a subprocess and its process group."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def _cleanup_all_procs() -> None:
    with _CLEANUP_LOCK:
        procs = list(_ACTIVE_PROCS)
        _ACTIVE_PROCS.clear()
    for proc in procs:
        _terminate_proc(proc)


def _signal_handler(signum: int, _frame: object) -> None:
    _cleanup_all_procs()
    sys.exit(128 + signum)


atexit.register(_cleanup_all_procs)


# ---------------------------------------------------------------------------
# Result Data Structures
# ---------------------------------------------------------------------------


@dataclass
class CheckResult:
    stage: str
    name: str
    passed: bool
    detail: str


@dataclass
class VerificationReport:
    source: str
    payload_path: str | None = None
    stage1_path: str | None = None
    checks: list[CheckResult] = field(default_factory=list)
    qemu_uart_lines: list[str] = field(default_factory=list)
    tegra_uart_lines: list[str] = field(default_factory=list)

    def add(self, stage: str, name: str, passed: bool, detail: str) -> bool:
        self.checks.append(CheckResult(stage=stage, name=name, passed=passed, detail=detail))
        return passed

    @property
    def all_passed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)


# ---------------------------------------------------------------------------
# Toolchain Discovery (llvm-objdump & qemu-system-aarch64)
# ---------------------------------------------------------------------------


def find_llvm_objdump(override: str | None = None) -> str:
    """Locate `llvm-objdump` via override, `rustc --print sysroot`, or PATH."""
    candidates: list[str] = []
    if override:
        candidates.append(override)

    try:
        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
        if sysroot:
            sysroot_path = Path(sysroot)
            for match in sorted(sysroot_path.glob("lib/rustlib/*/bin/llvm-objdump")):
                candidates.append(str(match))
    except (OSError, subprocess.SubprocessError):
        pass

    for name in ("llvm-objdump",):
        found = shutil.which(name)
        if found:
            candidates.append(found)

    for homebrew_llvm in (
        "/opt/homebrew/opt/llvm/bin/llvm-objdump",
        "/usr/local/opt/llvm/bin/llvm-objdump",
    ):
        if os.path.isfile(homebrew_llvm):
            candidates.append(homebrew_llvm)

    for cand in candidates:
        if not cand or not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            continue
        try:
            res = subprocess.run(
                [cand, "--version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                return cand
        except (OSError, subprocess.SubprocessError):
            continue

    raise FileNotFoundError(
        "llvm-objdump not found via `rustc --print sysroot` or PATH "
        "(install rustup component `llvm-tools` or pass --objdump-bin)"
    )


def find_qemu_aarch64(override: str | None = None) -> str:
    """Locate a working `qemu-system-aarch64` binary."""
    candidates: list[str] = []
    if override:
        candidates.append(override)
    candidates.extend(
        [
            "/opt/homebrew/bin/qemu-system-aarch64",
            "/usr/local/bin/qemu-system-aarch64",
            "/usr/bin/qemu-system-aarch64",
        ]
    )
    in_path = shutil.which("qemu-system-aarch64")
    if in_path and in_path not in candidates:
        candidates.append(in_path)

    for cand in candidates:
        if not cand or not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            continue
        try:
            res = subprocess.run(
                [cand, "--version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                return cand
        except (OSError, subprocess.SubprocessError):
            continue

    raise FileNotFoundError(
        "working qemu-system-aarch64 not found (checked Homebrew, /usr/local/bin, /usr/bin, PATH)"
    )


# ---------------------------------------------------------------------------
# Minimal ELF32 / ELF64 Wrappers for Universal `llvm-objdump` Disassembly
# ---------------------------------------------------------------------------


def _wrap_raw_as_elf32_arm(raw: bytes, vaddr: int = 0) -> bytes:
    """Wrap raw ARMv4T binary bytes into a minimal ELF32 (EM_ARM) image at `vaddr`."""
    shstr = b"\x00.text\x00.shstrtab\x00"
    ehdr_size = 52
    text_off = 64
    shstr_off = text_off + len(raw)
    shoff = (shstr_off + len(shstr) + 3) & ~3
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        40,  # EM_ARM
        1,  # EV_CURRENT
        vaddr,
        0,  # e_phoff
        shoff,
        0x0500_0000,  # EF_ARM_EABI_VER5
        ehdr_size,
        0,
        0,
        40,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx
    )
    sh_null = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack("<IIIIIIIIII", 1, 1, 6, vaddr, text_off, len(raw), 0, 0, 4, 0)
    sh_str = struct.pack("<IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    buf = bytearray(ehdr)
    buf.extend(b"\x00" * (text_off - len(buf)))
    buf.extend(raw)
    buf.extend(shstr)
    buf.extend(b"\x00" * (shoff - len(buf)))
    buf.extend(sh_null)
    buf.extend(sh_text)
    buf.extend(sh_str)
    return bytes(buf)


def _wrap_raw_as_elf64_aarch64(raw: bytes, vaddr: int = 0) -> bytes:
    """Wrap raw AArch64 binary bytes into a minimal ELF64 (EM_AARCH64) image at `vaddr`."""
    shstr = b"\x00.text\x00.shstrtab\x00"
    ehdr_size = 64
    text_off = 64
    shstr_off = text_off + len(raw)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        vaddr,
        0,  # e_phoff
        shoff,
        0,
        ehdr_size,
        0,
        0,
        64,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack("<IIQQQQIIQQ", 1, 1, 6, vaddr, text_off, len(raw), 0, 0, 4, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    buf = bytearray(ehdr)
    buf.extend(raw)
    buf.extend(shstr)
    buf.extend(b"\x00" * (shoff - len(buf)))
    buf.extend(sh_null)
    buf.extend(sh_text)
    buf.extend(sh_str)
    return bytes(buf)


def disassemble_raw(
    objdump_bin: str,
    raw: bytes,
    arch: str,
    vaddr: int = 0,
) -> list[tuple[int, str, str]]:
    """Disassemble a raw binary blob using `llvm-objdump` via minimal ELF wrapper.

    Returns a list of `(address, raw_hex_word, instruction_text)` tuples.
    """
    if arch == "armv4t":
        elf_bytes = _wrap_raw_as_elf32_arm(raw, vaddr=vaddr)
        extra_args = ["--triple=armv4t-none-eabi", "--mattr=+v4t"]
    elif arch == "aarch64":
        elf_bytes = _wrap_raw_as_elf64_aarch64(raw, vaddr=vaddr)
        extra_args = ["--triple=aarch64-none-elf"]
    else:
        raise ValueError(f"unsupported arch: {arch}")

    with tempfile.NamedTemporaryFile(prefix=f"df_{arch}_", suffix=".elf", delete=True) as tmp:
        tmp.write(elf_bytes)
        tmp.flush()
        proc = subprocess.run(
            [objdump_bin, "-D", "--section=.text", *extra_args, tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"llvm-objdump ({arch}) failed with rc={proc.returncode}: {proc.stderr.strip()}"
            )

    insns: list[tuple[int, str, str]] = []
    for line in proc.stdout.splitlines():
        m = OBJDUMP_LINE_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            word_hex = m.group(2).strip()
            text = m.group(3).strip()
            insns.append((addr, word_hex, text))
    return insns


# ---------------------------------------------------------------------------
# Stage-0 BPMP `payload.bin` Verification
# ---------------------------------------------------------------------------


def _scan_tegra210_mmio_constants(
    data: bytes,
    insns: Sequence[tuple[int, str, str]],
) -> tuple[dict[str, str], list[str]]:
    """Locate all 8 Tegra210 hardware MMIO base constants in literal pools/rodata or ARMv4T code."""
    # Pass 1: scan 4-byte aligned little-endian words starting after the 64-byte header.
    found: dict[str, str] = {}
    scan_limit = min(len(data), TEGRA210_IRAM_SPAN)
    aligned_end = scan_limit & ~3

    # Prefer exact base hit over folded-offset hit within the same peripheral aperture.
    for off in range(64, aligned_end, 4):
        word = struct.unpack_from("<I", data, off)[0]
        for name, base, aperture in TEGRA210_MMIO_BASES:
            if word == base:
                found[name] = f"0x{word:08X} @ 0x{off:X} (exact)"
            elif base < word < base + aperture and name not in found:
                found[name] = f"0x{word:08X} @ 0x{off:X} (+0x{word - base:X})"

    # Pass 2: for any still-missing peripheral, check ARMv4T `mov rX, #0x60000000/#0x70000000`
    # followed closely by `orr`/`add rY, rX, #imm` materialization in disassembly.
    missing_after_pool = [
        (name, base, aperture)
        for name, base, aperture in TEGRA210_MMIO_BASES
        if name not in found
    ]
    if missing_after_pool:
        mov_re = re.compile(
            r"^\s*mov\s+(r\d+|sl|fp|ip|lr)\s*,\s*#(0x[0-9a-fA-F]+|\d+)\b", re.IGNORECASE
        )
        comb_re = re.compile(
            r"^\s*(?:orr|add)\s+(r\d+|sl|fp|ip|lr)\s*,\s*(r\d+|sl|fp|ip|lr)\s*,\s*#(0x[0-9a-fA-F]+|\d+)\b",
            re.IGNORECASE,
        )
        recent_mov: dict[str, tuple[int, int]] = {}  # reg -> (idx, imm_val)
        for idx, (addr, _hex, text) in enumerate(insns):
            if addr < 0x40:
                continue
            m_mov = mov_re.match(text)
            if m_mov:
                reg = m_mov.group(1).lower()
                val = int(m_mov.group(2), 0)
                recent_mov[reg] = (idx, val)
                continue
            m_comb = comb_re.match(text)
            if m_comb:
                dst_reg = m_comb.group(1).lower()
                src_reg = m_comb.group(2).lower()
                if src_reg in recent_mov:
                    src_idx, prev_val = recent_mov[src_reg]
                    if idx - src_idx <= 8:
                        imm_val = int(m_comb.group(3), 0)
                        combined = prev_val | imm_val
                        recent_mov[dst_reg] = (idx, combined)
                        for name, base, aperture in missing_after_pool:
                            if name not in found and base <= combined < base + aperture:
                                found[name] = f"0x{combined:08X} @ 0x{addr:X} (mov+orr/add)"

    missing = [
        f"{name} (0x{base:08X})"
        for name, base, _aperture in TEGRA210_MMIO_BASES
        if name not in found
    ]
    return found, missing


def verify_stage0_payload(
    payload_path: Path | None,
    objdump_bin: str | None,
    report: VerificationReport,
    verbose: bool = False,
) -> None:
    stage = "stage0"
    if payload_path is None or not payload_path.is_file():
        report.add(
            stage,
            "payload_exists",
            False,
            f"payload.bin not found ({payload_path})",
        )
        return

    data = payload_path.read_bytes()
    size = len(data)
    report.payload_path = str(payload_path)

    # 1a. Size check: 68 <= size <= 129_024 (strictly < 196_608 Tegra X1 IRAM span)
    size_ok = STAGE0_MIN_SIZE <= size <= STAGE0_MAX_SIZE and size < TEGRA210_IRAM_SPAN
    if size > TEGRA210_IRAM_SPAN:
        size_detail = (
            f"{size:,} bytes ({size / (1024 * 1024):.2f} MiB) EXCEEDS Tegra X1 "
            f"{TEGRA210_IRAM_SPAN:,}-byte IRAM span and {STAGE0_MAX_SIZE:,}-byte (126 KiB) limit"
        )
    elif size > STAGE0_MAX_SIZE:
        size_detail = (
            f"{size:,} bytes ({size / 1024:.1f} KiB) exceeds {STAGE0_MAX_SIZE:,}-byte (126 KiB) limit"
        )
    elif size < STAGE0_MIN_SIZE:
        size_detail = f"{size:,} bytes < minimum {STAGE0_MIN_SIZE} bytes"
    else:
        size_detail = (
            f"{size:,} bytes ({size / 1024:.1f} KiB) within [{STAGE0_MIN_SIZE}, {STAGE0_MAX_SIZE:,}] "
            f"(< {TEGRA210_IRAM_SPAN:,} Tegra X1 IRAM span)"
        )
    report.add(stage, "iram_size_bounds", size_ok, size_detail)

    # 1b. 64-byte header verification
    if size < 64:
        report.add(stage, "header_64b", False, f"truncated payload ({size} < 64 bytes)")
        return

    header_errors: list[str] = []
    if data[0:4] == b"\x7fELF":
        header_errors.append("starts with \\x7fELF instead of ARMv4T branch")
    if data[0:2] == b"MZ":
        header_errors.append("starts with MZ/PE header instead of ARMv4T branch")

    branch_word = struct.unpack_from("<I", data, 0x00)[0]
    if branch_word != ARMV4T_BRANCH_OVER_HEADER:
        header_errors.append(
            f"0x00..0x04 = 0x{branch_word:08X} (expected 0x{ARMV4T_BRANCH_OVER_HEADER:08X} `b +0x40`)"
        )

    magic = data[0x04:0x0C]
    if magic != SWITCH1_PAYLOAD_MAGIC:
        header_errors.append(f"0x04..0x0C = {magic!r} (expected {SWITCH1_PAYLOAD_MAGIC!r})")

    iram_entry = struct.unpack_from("<I", data, 0x14)[0]
    if iram_entry != SWITCH1_IRAM_ENTRY:
        header_errors.append(
            f"iram_entry = 0x{iram_entry:08X} (expected 0x{SWITCH1_IRAM_ENTRY:08X})"
        )

    ccplex_entry_phys = struct.unpack_from("<Q", data, 0x1C)[0]
    if ccplex_entry_phys != SWITCH1_CCPLEX_ENTRY_PHYS:
        header_errors.append(
            f"ccplex_entry_phys = 0x{ccplex_entry_phys:016X} "
            f"(expected 0x{SWITCH1_CCPLEX_ENTRY_PHYS:016X})"
        )

    if header_errors:
        report.add(stage, "header_64b", False, "; ".join(header_errors))
    else:
        report.add(
            stage,
            "header_64b",
            True,
            f"branch=0x{branch_word:08X} magic=DFSW1PL\\0 iram_entry=0x{iram_entry:08X} "
            f"ccplex_entry_phys=0x{ccplex_entry_phys:08X}",
        )

    # 1c. Must NOT contain an embedded ELF binary (e.g. KERNEL.ELF) anywhere in payload.bin.
    # Distinguish a real ELF header (e_ident class 1/2, LSB data 1, version 1, valid e_type)
    # from a 4-byte `b"\x7fELF"` rejection constant inside the SD loader's validation code.
    elf_pos = -1
    search_off = 0
    while True:
        pos = data.find(b"\x7fELF", search_off)
        if pos == -1:
            break
        if pos + 20 <= len(data):
            ei_class, ei_data, ei_ver = data[pos + 4], data[pos + 5], data[pos + 6]
            e_type = struct.unpack_from("<H", data, pos + 16)[0]
            if ei_class in (1, 2) and ei_data == 1 and ei_ver == 1 and e_type in (1, 2, 3):
                elf_pos = pos
                break
        search_off = pos + 4
    if elf_pos != -1:
        report.add(
            stage,
            "no_embedded_elf",
            False,
            f"found embedded ELF image header at offset 0x{elf_pos:X} ({elf_pos:,} bytes)",
        )
    else:
        report.add(stage, "no_embedded_elf", True, "zero embedded ELF images in payload.bin")

    # 1d. Disassemble with llvm-objdump (ARMv4T)
    if not objdump_bin:
        report.add(stage, "armv4t_disassembly", False, "llvm-objdump unavailable")
        return

    # Cap disassembly window to the Tegra X1 IRAM span so broken multi-MB blobs fail fast.
    disasm_slice = data[: min(size, TEGRA210_IRAM_SPAN)]
    try:
        insns = disassemble_raw(objdump_bin, disasm_slice, arch="armv4t", vaddr=0)
    except Exception as exc:
        report.add(stage, "armv4t_disassembly", False, f"disassembly error: {exc}")
        return

    # Inspect entry prologue starting at 0x40..0x100
    prologue_insns = [(a, h, t) for a, h, t in insns if 0x40 <= a < 0x100]
    body_insns = [(a, h, t) for a, h, t in insns if a >= 0x40]

    has_msr_cpsr = any(re.search(r"\bmsr\s+cpsr_c\b", t, re.IGNORECASE) for _, _, t in prologue_insns)
    has_sp_setup = any(
        re.search(r"\b(?:ldr|mov|add|sub)\s+sp\b", t, re.IGNORECASE) for _, _, t in prologue_insns
    )
    has_branch_or_reloc = any(
        re.search(r"\b(?:bl|bx|blx|b|beq|bne|blo|ldr\s+pc)\b", t, re.IGNORECASE)
        for _, _, t in prologue_insns
    )

    # Detect legacy 31-instruction hardcoded stub:
    # `emit_armv4t_bpmp_stub` ends at 0xB8 with `0xEAFF_FFFE` (`b .`) and has zero `bl`/`bx` calls.
    legacy_stub_halt_at_b8 = (
        len(data) >= 0xBC and struct.unpack_from("<I", data, 0xB8)[0] == ARMV4T_B_SELF
    )
    subroutine_calls = [
        (a, t)
        for a, _, t in body_insns
        if re.search(r"^\s*(?:bl|bx|blx)\b", t, re.IGNORECASE)
    ]
    # Also detect if the embedded ARMd image sits right at 0x100 (legacy Stage-1-inside-IRAM layout)
    legacy_armd_at_100 = len(data) >= 0x140 and data[0x138:0x13C] == ARM64_IMAGE_MAGIC_BYTES

    prologue_errors: list[str] = []
    if not has_msr_cpsr:
        prologue_errors.append("missing `msr cpsr_c` in 0x40..0x100 entry prologue")
    if not has_sp_setup:
        prologue_errors.append("missing stack (`sp`) setup in 0x40..0x100 entry prologue")
    if not has_branch_or_reloc:
        prologue_errors.append("missing relocation/branch in 0x40..0x100 entry prologue")
    if legacy_stub_halt_at_b8 and (legacy_armd_at_100 or not subroutine_calls):
        prologue_errors.append(
            "detected legacy 31-instruction hardcoded BPMP stub (b . at 0xB8, no compiled Rust code)"
        )
    elif not subroutine_calls:
        prologue_errors.append(
            "no ARMv4T subroutine calls/returns (`bl`/`bx`) found; payload lacks compiled Rust code"
        )

    if prologue_errors:
        report.add(stage, "armv4t_entry_and_code", False, "; ".join(prologue_errors))
    else:
        first_call_addr, first_call_txt = subroutine_calls[0]
        report.add(
            stage,
            "armv4t_entry_and_code",
            True,
            f"msr cpsr_c + sp setup + reloc/branch verified at 0x40; "
            f"{len(subroutine_calls)} bl/bx instructions (first @ 0x{first_call_addr:X}: `{first_call_txt}`)",
        )

    # 1e. Verify all 8 Tegra210 hardware MMIO base constants
    found_mmio, missing_mmio = _scan_tegra210_mmio_constants(disasm_slice, insns)
    if missing_mmio:
        found_str = ", ".join(f"{k}={v}" for k, v in found_mmio.items()) or "none"
        report.add(
            stage,
            "tegra210_mmio_constants",
            False,
            f"missing {len(missing_mmio)}/8 Tegra210 MMIO bases: {', '.join(missing_mmio)} "
            f"(found: {found_str})",
        )
    else:
        detail = (
            ", ".join(f"{k}={found_mmio[k]}" for k, _, _ in TEGRA210_MMIO_BASES)
            if verbose
            else "all 8/8 Tegra210 MMIO bases present (CAR, PMC, I2C5, EMC, MC, SDMMC1, SB, FLOW)"
        )
        report.add(stage, "tegra210_mmio_constants", True, detail)


# ---------------------------------------------------------------------------
# Stage-1 AArch64 `EFI/DINOFORGE/STAGE1.BIN` Verification
# ---------------------------------------------------------------------------


def _detect_legacy_wfe_nop_stub(data: bytes) -> str | None:
    """Return a diagnostic string if the old placeholder `wfe` NOP-sled stub is present."""
    if len(data) < 0x80:
        return None
    word_78 = struct.unpack_from("<I", data, 0x78)[0]
    word_7c = struct.unpack_from("<I", data, 0x7C)[0]
    nops_5c_78 = sum(
        1 for off in range(0x5C, 0x78, 4) if struct.unpack_from("<I", data, off)[0] == AARCH64_NOP
    )
    if word_78 == AARCH64_WFE and (nops_5c_78 >= 4 or word_7c == AARCH64_B_SELF):
        return (
            f"legacy placeholder wfe NOP-sled stub detected "
            f"({nops_5c_78} NOPs in 0x5C..0x78 + wfe 0x{word_78:08X} at 0x78)"
        )

    # Also check anywhere in 0x40..0x100 for >=4 consecutive NOPs directly preceding `wfe`.
    limit = min(len(data), 0x100) & ~3
    nop_run = 0
    for off in range(0x40, limit, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if w == AARCH64_NOP:
            nop_run += 1
        elif w == AARCH64_WFE and nop_run >= 4:
            return f"NOP sled ({nop_run}x 0xD503201F) followed by wfe (0xD503205F) at 0x{off:X}"
        else:
            nop_run = 0
    return None


def verify_stage1_binary(
    stage1_path: Path | None,
    objdump_bin: str | None,
    report: VerificationReport,
    verbose: bool = False,
) -> None:
    stage = "stage1"
    if stage1_path is None or not stage1_path.is_file():
        report.add(
            stage,
            "stage1_exists",
            False,
            f"EFI/DINOFORGE/STAGE1.BIN not found ({stage1_path})",
        )
        return

    data = stage1_path.read_bytes()
    size = len(data)
    report.stage1_path = str(stage1_path)

    # 2a. Size >= 4096
    report.add(
        stage,
        "stage1_size",
        size >= STAGE1_MIN_SIZE,
        f"{size:,} bytes ({'>=' if size >= STAGE1_MIN_SIZE else '<'} {STAGE1_MIN_SIZE} minimum)",
    )

    # 2b. 64-byte ARMd header
    if size < 68:
        report.add(stage, "armd_header_64b", False, f"truncated STAGE1.BIN ({size} < 68 bytes)")
        return

    hdr_errs: list[str] = []
    if data[0:4] == b"\x7fELF" or data[0x40:0x44] == b"\x7fELF":
        hdr_errs.append("unexpected \\x7fELF header at 0x00 or 0x40")
    if data[0:2] == b"MZ" or data[0x40:0x42] == b"MZ":
        hdr_errs.append("unexpected MZ/PE header at 0x00 or 0x40")

    code0 = struct.unpack_from("<I", data, 0x00)[0]
    if code0 != ARM64_BRANCH_OVER_HEADER:
        hdr_errs.append(
            f"0x00..0x04 = 0x{code0:08X} (expected 0x{ARM64_BRANCH_OVER_HEADER:08X} `b +0x40`)"
        )

    armd_magic = data[0x38:0x3C]
    if armd_magic != ARM64_IMAGE_MAGIC_BYTES:
        hdr_errs.append(
            f"0x38..0x3C = {armd_magic!r} (expected {ARM64_IMAGE_MAGIC_BYTES!r} `ARMd`)"
        )

    entry_word = struct.unpack_from("<I", data, 0x40)[0]
    if entry_word == 0:
        hdr_errs.append("0x40..0x44 entry instruction is 0x00000000")

    if hdr_errs:
        report.add(stage, "armd_header_64b", False, "; ".join(hdr_errs))
    else:
        report.add(
            stage,
            "armd_header_64b",
            True,
            f"code0=0x{code0:08X} magic=ARMd entry@0x40=0x{entry_word:08X}",
        )

    # 2c. Old placeholder `wfe` NOP-sled stub MUST be absent
    stub_hit = _detect_legacy_wfe_nop_stub(data)
    if stub_hit:
        report.add(stage, "no_placeholder_wfe_stub", False, stub_hit)
    else:
        report.add(
            stage,
            "no_placeholder_wfe_stub",
            True,
            "legacy wfe NOP-sled placeholder stub absent",
        )

    # 2d. Disassemble with llvm-objdump (AArch64) & confirm real MMU + kernel handoff insns
    if not objdump_bin:
        report.add(stage, "aarch64_mmu_and_handoff", False, "llvm-objdump unavailable")
        return

    # Disassemble up to 2 MiB (real Stage-1 flat code+rodata is typically 16-256 KiB).
    disasm_slice = data[: min(size, 2 * 1024 * 1024)]
    try:
        insns = disassemble_raw(objdump_bin, disasm_slice, arch="aarch64", vaddr=0)
    except Exception as exc:
        report.add(stage, "aarch64_mmu_and_handoff", False, f"disassembly error: {exc}")
        return

    matched: dict[str, str] = {}
    for addr, _word_hex, text in insns:
        if addr < 0x40:
            continue
        for label, pattern in STAGE1_REQUIRED_INSNS:
            if label not in matched and pattern.search(text):
                matched[label] = f"0x{addr:X}: `{text}`"
        if len(matched) == len(STAGE1_REQUIRED_INSNS):
            break

    missing = [label for label, _ in STAGE1_REQUIRED_INSNS if label not in matched]
    if missing:
        found_str = ", ".join(matched.keys()) or "none"
        report.add(
            stage,
            "aarch64_mmu_and_handoff",
            False,
            f"missing {len(missing)}/{len(STAGE1_REQUIRED_INSNS)} required AArch64 instructions: "
            f"{', '.join(missing)} (found: {found_str})",
        )
    else:
        detail = (
            "; ".join(f"{k} @ {matched[k]}" for k, _ in STAGE1_REQUIRED_INSNS)
            if verbose
            else f"all {len(STAGE1_REQUIRED_INSNS)}/{len(STAGE1_REQUIRED_INSNS)} AArch64 MMU, EL3 VBAR & handoff instructions verified "
            "(TTBR0_EL1, TTBR1_EL1, SCTLR_EL1, MAIR_EL1, TCR_EL1, VBAR_EL3, br xN, eret)"
        )
        report.add(stage, "aarch64_mmu_and_handoff", True, detail)


# ---------------------------------------------------------------------------
# Stage-3 Live QEMU Cortex-A57 Execution Smoke Test (Event-Driven, Zero Sleep)
# ---------------------------------------------------------------------------


def _list_qemu_pids() -> set[int]:
    """Return currently running `qemu-system-*` PIDs using `pgrep` (best-effort)."""
    try:
        res = subprocess.run(
            ["pgrep", "-f", "qemu-system-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return set()
        pids: set[int] = set()
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.isdigit():
                pids.add(int(line))
        return pids
    except (OSError, subprocess.SubprocessError):
        return set()


def _pid_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def verify_qemu_stage1_boot(
    stage1_path: Path | None,
    qemu_bin: str | None,
    timeout_secs: float,
    report: VerificationReport,
) -> None:
    stage = "qemu"
    if stage1_path is None or not stage1_path.is_file():
        report.add(
            stage,
            "qemu_stage1_banner",
            False,
            "cannot run QEMU smoke test: EFI/DINOFORGE/STAGE1.BIN does not exist",
        )
        return

    if not qemu_bin:
        report.add(
            stage,
            "qemu_stage1_banner",
            False,
            "working qemu-system-aarch64 binary not found",
        )
        return

    cmd = [
        qemu_bin,
        "-machine",
        "virt",
        "-cpu",
        "cortex-a57",
        "-m",
        "512",
        "-nographic",
        "-no-reboot",
        "-kernel",
        str(stage1_path),
    ]

    pre_qemu_pids = _list_qemu_pids()
    start_ts = time.monotonic()
    deadline = start_ts + float(timeout_secs)
    timed_out = False
    marker_found = False
    marker_line = ""
    lines: list[str] = []
    partial_buf = b""

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    child_pid = proc.pid
    with _CLEANUP_LOCK:
        _ACTIVE_PROCS.add(proc)

    def _watchdog() -> None:
        nonlocal timed_out
        timed_out = True
        _terminate_proc(proc)

    timer = threading.Timer(float(timeout_secs), _watchdog)
    timer.daemon = True
    timer.start()

    sel = selectors.DefaultSelector()
    assert proc.stdout is not None
    stdout_fd = proc.stdout.fileno()
    os.set_blocking(stdout_fd, False)
    sel.register(proc.stdout, selectors.EVENT_READ)

    try:
        while not marker_found and not timed_out:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(stdout_fd, 4096)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            partial_buf += chunk

            # Drain complete lines and check deterministically for the Stage-1 UART banner.
            while b"\n" in partial_buf:
                raw_line, partial_buf = partial_buf.split(b"\n", 1)
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                lines.append(text)
                if STAGE1_SERIAL_MARKER in text:
                    marker_found = True
                    marker_line = text
                    break

            # Also trigger immediately if the banner appeared without a trailing newline yet.
            if not marker_found and STAGE1_SERIAL_MARKER.encode("ascii") in partial_buf:
                text = partial_buf.decode("utf-8", errors="replace").rstrip("\r")
                lines.append(text)
                marker_found = True
                marker_line = text
                partial_buf = b""
                break

        if not marker_found and partial_buf:
            tail = partial_buf.decode("utf-8", errors="replace").rstrip("\r")
            lines.append(tail)
            if STAGE1_SERIAL_MARKER in tail:
                marker_found = True
                marker_line = tail
    finally:
        timer.cancel()
        try:
            sel.unregister(proc.stdout)
        except Exception:
            pass
        sel.close()
        _terminate_proc(proc)
        try:
            proc.stdout.close()
        except Exception:
            pass
        with _CLEANUP_LOCK:
            _ACTIVE_PROCS.discard(proc)

    elapsed_ms = int((time.monotonic() - start_ts) * 1000)
    report.qemu_uart_lines = lines

    if marker_found:
        report.add(
            stage,
            "qemu_stage1_banner",
            True,
            f"emitted `{marker_line}` on Cortex-A57 UART in {elapsed_ms} ms (cleanly terminated)",
        )
    elif timed_out:
        preview = " | ".join(lines[:5]) if lines else "<no UART output>"
        report.add(
            stage,
            "qemu_stage1_banner",
            False,
            f"watchdog timeout after {timeout_secs:g}s without `{STAGE1_SERIAL_MARKER}` "
            f"(silent/hung stub? UART: {preview})",
        )
    else:
        preview = " | ".join(lines[:5]) if lines else "<no UART output>"
        report.add(
            stage,
            "qemu_stage1_banner",
            False,
            f"QEMU exited (rc={proc.returncode}) in {elapsed_ms} ms without `{STAGE1_SERIAL_MARKER}` "
            f"(UART: {preview})",
        )

    # Confirm zero stray qemu-system-* processes remain from this run.
    post_qemu_pids = _list_qemu_pids()
    stray_new = sorted(post_qemu_pids - pre_qemu_pids)
    child_alive = _pid_is_alive(child_pid) or proc.poll() is None
    if child_alive or stray_new:
        report.add(
            stage,
            "qemu_no_stray_processes",
            False,
            f"stray QEMU process(es) detected: child_pid={child_pid} alive={child_alive}, "
            f"new_qemu_pids={stray_new}",
        )
    else:
        report.add(
            stage,
            "qemu_no_stray_processes",
            True,
            f"QEMU pid {child_pid} reaped cleanly; zero stray qemu-system-* processes",
        )


# ---------------------------------------------------------------------------
# Stage 4: Live Tegra X1 Hardware-Emulated Boot (`yellows8/tegra_qemu`)
# ---------------------------------------------------------------------------

BPMP_SERIAL_MARKER = "[DINOBOOT-BPMP]"
KERNEL_BANNER_MARKER = "DinoForgeOS v2.1"
KERNEL_BRINGUP_COMPLETE_MARKER = "[kernel]   v2.1 bring-up complete"

KERNEL_IRQ_GICV2_RE = re.compile(r"\[irq\].*?\bchip=gicv2\b")
KERNEL_SCHED_TICKS_RE = re.compile(r"\[sched\].*?\btimer_ticks=(\d+)\b.*?\bhook_ticks=(\d+)\b")
KERNEL_DINOFS_OK_RE = re.compile(r"\[dinofs\]\s+OK\b")
KERNEL_DINOFS_FAIL_RE = re.compile(r"\[dinofs\]\s+FAIL\b")
KERNEL_BOOTLOG_RE = re.compile(
    r"\[bootlog\]\s+persisted\s+/var/log/boot\.log\s+bytes=(\d+)\s+\(early=(\d+)B\s+kernel=(\d+)B\)\s+prev_rotated=(true|false)\s+fat32_mirror=(true|false)"
)
KERNEL_SMP_ONLINE_RE = re.compile(r"\[smp\]\s+cores_online=(\d+)/(\d+)")
KERNEL_INIT_LOADED_RE = re.compile(r"\[user\]\s+Loaded\s+INIT\.ELF\b")
KERNEL_RING3_USER_RE = re.compile(r"(?:\[init\]|Ring-3/EL0|Ring-3\s+init)")

TEGRA_FATAL_RE = re.compile(
    r"(?:"
    r"\bFATAL[:\s]|"
    r"\[DINOBOOT-(?:BPMP|STAGE1)\]\s+PANIC\b|"
    r"\bkernel\s+panic\b|"
    r"\bpanicked\s+at\b|"
    r"\b(?:Unhandled|Sync|SError)\s+Exception\b|"
    r"\bEL3\s+(?:crash|fault|exception|panic|trap)\b"
    r")",
    re.IGNORECASE,
)

SD_FAT32_MIN_SPC = 8  # 8 sectors/cluster = 4 KiB clusters (forces multi-block CMD18 reads)
BOOT_LOG_POISON = b"DINOBOOT-SECOND-BOOT-STALE-TAIL"
BOOT_LOG_HEADER = b"# DinoForgeOS Switch 1 persistent boot log (overwritten in-place on boot)\n"
SD_BOOT_FILES: tuple[str, ...] = (
    "KERNEL.ELF",
    "KERNEL.SIG",
    "INIT.ELF",
    "SYSCONFIG.BIN",
    "BINFS.PACK",
    "BOOT.POLICY",
    "MACHINE.TOML",
    "BOOT.LOG",
    "ROOTFS.IMG",
)

@dataclass
class SdImageInfo:
    path: Path
    size_bytes: int
    sectors_per_cluster: int
    copied_files: list[str]
    has_init_elf: bool
    has_rootfs_img: bool
    has_boot_log: bool = False


def _collect_sd_boot_files(
    esp_dir: Path | None,
    extra_esp_dirs: Sequence[Path] = (),
) -> list[tuple[str, Path]]:
    """Find all optional EFI/DINOFORGE/* artifacts across esp_dir and extra search roots."""
    search_roots: list[Path] = []
    if esp_dir is not None and esp_dir.is_dir():
        search_roots.append(esp_dir)
    for d in extra_esp_dirs:
        if d.is_dir() and d not in search_roots:
            search_roots.append(d)

    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for fname in SD_BOOT_FILES:
        if fname in seen:
            continue
        chosen: Path | None = None
        for root in search_roots:
            for cand in (
                root / "EFI" / "DINOFORGE" / fname,
                root / "efi" / "dinoforge" / fname.lower(),
            ):
                if cand.is_file():
                    chosen = cand
                    break
            if chosen is not None:
                break
        if chosen is None and fname == "ROOTFS.IMG":
            for root in search_roots:
                cand = root / "rootfs.img"
                if cand.is_file():
                    chosen = cand
                    break
        if chosen is not None:
            found.append((fname, chosen))
            seen.add(fname)
    return found


def _build_fat32_sd_image(
    sd_img_path: Path,
    stage1_path: Path,
    esp_dir: Path | None,
    extra_esp_dirs: Sequence[Path] = (),
    sectors_per_cluster: int = SD_FAT32_MIN_SPC,
) -> SdImageInfo:
    """Create a power-of-2 sparse MBR+FAT32 SD image with EFI/DINOFORGE/* files.

    FAT32 requires at least 65,525 clusters, so a 32-sector layout needs a 2 GiB image.
    QEMU requires a power-of-2 SD image size.
    """
    if sectors_per_cluster < SD_FAT32_MIN_SPC or sectors_per_cluster & (sectors_per_cluster - 1):
        raise ValueError("FAT32 sectors per cluster must be a power of two >= 8")
    mkfs = shutil.which("mkfs.vfat") or shutil.which("mkfs.fat")
    mmd = shutil.which("mmd")
    mcopy = shutil.which("mcopy")
    if not (mkfs and mmd and mcopy):
        raise FileNotFoundError(
            "FAT32 SD image tools missing (need mkfs.vfat + mmd + mcopy from dosfstools & mtools)"
        )

    extra_files = _collect_sd_boot_files(esp_dir, extra_esp_dirs)
    total_payload_bytes = stage1_path.stat().st_size + sum(
        src.stat().st_size for _, src in extra_files
    )

    # Power-of-2 SD card image size (QEMU sd-card requirement) with >= 64 MiB headroom
    # Include FAT and reserved-sector headroom beyond the FAT32 65,525-cluster boundary.
    min_needed = max(
        total_payload_bytes + (64 * 1024 * 1024),
        65_526 * sectors_per_cluster * 512 + (16 * 1024 * 1024),
    )
    size_bytes = 512 * 1024 * 1024
    while size_bytes < min_needed:
        size_bytes *= 2

    with sd_img_path.open("wb") as f:
        f.truncate(size_bytes)

    part_lba = 2048
    part_sectors = (size_bytes // 512) - part_lba
    part_img = sd_img_path.with_suffix(".part")
    mtools_env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
    copied_files: list[str] = ["STAGE1.BIN"]

    try:
        with part_img.open("wb") as pf:
            pf.truncate(part_sectors * 512)
        res = subprocess.run(
            [mkfs, "-F", "32", "-s", str(sectors_per_cluster), "-n", "DINOFORGE", str(part_img)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"{mkfs} -F 32 -s {sectors_per_cluster} failed (rc={res.returncode}): {res.stderr.strip()}"
            )

        # Verify the exact requested cluster size, not merely a multi-block layout.
        with part_img.open("rb") as pf:
            bpb = pf.read(512)
        if len(bpb) < 512 or bpb[510:512] != b"\x55\xaa":
            raise RuntimeError("FAT32 partition VBR missing 0x55AA boot signature")
        if sectors_per_cluster != bpb[0x0D]:
            raise RuntimeError(
                f"FAT32 BPB offset 0x0D sectors_per_cluster={bpb[0x0D]} "
                f"(expected {sectors_per_cluster})"
            )

        subprocess.run([mmd, "-i", str(part_img), "::/EFI"], env=mtools_env, check=True)
        subprocess.run([mmd, "-i", str(part_img), "::/EFI/DINOFORGE"], env=mtools_env, check=True)
        subprocess.run(
            [mcopy, "-i", str(part_img), str(stage1_path), "::/EFI/DINOFORGE/STAGE1.BIN"],
            env=mtools_env,
            check=True,
        )
        for fname, src in extra_files:
            subprocess.run(
                [mcopy, "-i", str(part_img), str(src), f"::/EFI/DINOFORGE/{fname}"],
                env=mtools_env,
                check=True,
            )
            copied_files.append(fname)

        # Write MBR partition table entry 0 (type 0x0C FAT32 LBA) + boot signature 0x55AA
        mbr = bytearray(512)
        struct.pack_into(
            "<BBBBBBBBII",
            mbr,
            446,
            0x00, 0x00, 0x00, 0x00,
            0x0C,
            0xFE, 0xFF, 0xFF,
            part_lba,
            part_sectors,
        )
        mbr[510] = 0x55
        mbr[511] = 0xAA

        # Sparse-aware copy into sd_img_path so 512 MiB / 2048 MiB images stay fast and light on disk.
        chunk_size = 1 << 20
        zero_chunk = bytes(chunk_size)
        with sd_img_path.open("r+b") as out_f, part_img.open("rb") as in_f:
            out_f.write(mbr)
            out_f.seek(part_lba * 512)
            while True:
                buf = in_f.read(chunk_size)
                if not buf:
                    break
                if len(buf) == chunk_size and buf == zero_chunk:
                    out_f.seek(chunk_size, os.SEEK_CUR)
                elif not any(buf):
                    out_f.seek(len(buf), os.SEEK_CUR)
                else:
                    out_f.write(buf)

        # Re-verify assembled MBR+FAT32 BPB sectors_per_cluster at LBA 2048 + 0x0D.
        with sd_img_path.open("rb") as check_f:
            check_f.seek(part_lba * 512 + 0x0D)
            final_spc_raw = check_f.read(1)
        if not final_spc_raw or final_spc_raw[0] != sectors_per_cluster:
            raise RuntimeError(
                f"assembled SD image FAT32 BPB sectors_per_cluster="
                f"{final_spc_raw[0] if final_spc_raw else 0} (expected {sectors_per_cluster})"
            )

        return SdImageInfo(
            path=sd_img_path,
            size_bytes=size_bytes,
            sectors_per_cluster=final_spc_raw[0],
            copied_files=copied_files,
            has_init_elf="INIT.ELF" in copied_files,
            has_rootfs_img="ROOTFS.IMG" in copied_files,
            has_boot_log="BOOT.LOG" in copied_files,
        )
    finally:
        part_img.unlink(missing_ok=True)


def verify_tegra_qemu_boot(
    payload_path: Path | None,
    stage1_path: Path | None,
    esp_dir: Path | None,
    tegra_qemu_bin: str,
    timeout_secs: float,
    report: VerificationReport,
    tmp_dir: Path,
    require_stage1_marker: bool = False,
    require_kernel: bool = False,
    extra_esp_dirs: Sequence[Path] = (),
    sectors_per_cluster: int = SD_FAT32_MIN_SPC,
    sd_info: SdImageInfo | None = None,
    audit_sd_deltas: bool = False,
    boot_number: int = 1,
) -> SdImageInfo | None:
    stage = "tegra_qemu"
    if not os.path.isfile(tegra_qemu_bin) or not os.access(tegra_qemu_bin, os.X_OK):
        report.add(stage, "tegra_qemu_binary", False, f"not executable: {tegra_qemu_bin}")
        return sd_info
    if payload_path is None or not payload_path.is_file():
        report.add(stage, "tegra_qemu_boot", False, "skipped: payload.bin missing")
        return sd_info
    if stage1_path is None or not stage1_path.is_file():
        report.add(stage, "tegra_qemu_boot", False, "skipped: STAGE1.BIN missing")
        return sd_info

    sd_img = tmp_dir / "switch1-tegra-sd.img"
    if sd_info is None:
        try:
            sd_info = _build_fat32_sd_image(
                sd_img,
                stage1_path,
                esp_dir,
                extra_esp_dirs=extra_esp_dirs,
                sectors_per_cluster=sectors_per_cluster,
            )
        except Exception as exc:
            report.add(stage, "tegra_sd_image", False, f"failed building multi-block FAT32 SD image: {exc}")
            return None

    baseline: bytes | None = None
    allowed = ()
    if audit_sd_deltas:
        try:
            fat = Fat32Image(sd_info.path)
            boot_log = fat.file("EFI/DINOFORGE/BOOT.LOG")
            rootfs = fat.file("EFI/DINOFORGE/ROOTFS.IMG")
            if boot_log.size != 65_536:
                raise ValueError(f"BOOT.LOG must be 65,536 bytes, got {boot_log.size}")
            with sd_info.path.open("rb") as image:
                image.seek(boot_log.extents[0].start * 512)
                if image.read(len(BOOT_LOG_HEADER)) != BOOT_LOG_HEADER:
                    raise ValueError("BOOT.LOG template header was not preserved before boot")
            allowed = boot_log.extents + rootfs.extents
            ordered = sorted(allowed)
            if any(left.end > right.start for left, right in zip(ordered, ordered[1:])):
                raise ValueError("BOOT.LOG and ROOTFS.IMG extents overlap")
            if boot_number > 1:
                poison_file_tail(sd_info.path, boot_log, BOOT_LOG_POISON)
            baseline = sector_digests(sd_info.path)
        except (OSError, ValueError) as exc:
            report.add(stage, "tegra_sd_delta_audit_setup", False, str(exc))
            return sd_info

    cmd = [
        tegra_qemu_bin,
        "-machine", "tegrax1",
        "-m", "4G",
        "-bootloader", str(payload_path),
        "-drive", f"if=sd,index=0,format=raw,file={sd_info.path}",
        "-chardev", "stdio,id=char0",
        "-serial", "chardev:char0",
        "-display", "none",
    ]

    pre_qemu_pids = _list_qemu_pids()
    start_ts = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        bufsize=0,
        start_new_session=True,
    )
    with _CLEANUP_LOCK:
        _ACTIVE_PROCS.add(proc)

    child_pid = proc.pid
    assert proc.stdout is not None
    os.set_blocking(proc.stdout.fileno(), False)

    lines: list[str] = []
    partial_buf = b""
    iram_rejected = False
    bpmp_seen = False
    stage1_seen = False
    kernel_entry_seen = False
    gicv2_seen = False
    gicv2_line = ""
    sched_seen = False
    sched_line = ""
    timer_ticks = 0
    hook_ticks = 0
    dinofs_seen = False
    dinofs_line = ""
    dinofs_fail_line = ""
    bootlog_seen = False
    bootlog_line = ""
    bootlog_bytes = 0
    bootlog_early = 0
    bootlog_kernel = 0
    bootlog_fat32_mirror = False
    smp_seen = False
    smp_line = ""
    init_loaded_seen = False
    init_loaded_line = ""
    init_ring3_seen = False
    init_ring3_line = ""
    bringup_complete_seen = False
    fatal_error_line: str | None = None
    timed_out = False

    def _process_line(text: str) -> bool:
        nonlocal iram_rejected, bpmp_seen, stage1_seen, kernel_entry_seen
        nonlocal gicv2_seen, gicv2_line, sched_seen, sched_line, timer_ticks, hook_ticks
        nonlocal dinofs_seen, dinofs_line, dinofs_fail_line
        nonlocal bootlog_seen, bootlog_line, bootlog_bytes, bootlog_early, bootlog_kernel, bootlog_fat32_mirror
        nonlocal smp_seen, smp_line, init_loaded_seen, init_loaded_line
        nonlocal init_ring3_seen, init_ring3_line, bringup_complete_seen, fatal_error_line

        lines.append(text)
        low = text.lower()
        if "iram" in low and (
            "too large" in low or "exceed" in low or "cannot load" in low or "failed" in low
        ):
            iram_rejected = True
        if BPMP_SERIAL_MARKER in text:
            bpmp_seen = True
        if STAGE1_SERIAL_MARKER in text:
            stage1_seen = True
        if KERNEL_BANNER_MARKER in text:
            kernel_entry_seen = True
        if not gicv2_seen and KERNEL_IRQ_GICV2_RE.search(text):
            gicv2_seen = True
            gicv2_line = text
        m_sched = KERNEL_SCHED_TICKS_RE.search(text)
        if m_sched:
            sched_seen = True
            sched_line = text
            timer_ticks = int(m_sched.group(1))
            hook_ticks = int(m_sched.group(2))
        if not dinofs_seen and KERNEL_DINOFS_OK_RE.search(text):
            dinofs_seen = True
            dinofs_line = text
        elif not dinofs_fail_line and KERNEL_DINOFS_FAIL_RE.search(text):
            dinofs_fail_line = text
        m_blog = KERNEL_BOOTLOG_RE.search(text)
        if m_blog:
            bootlog_seen = True
            bootlog_line = text
            bootlog_bytes = int(m_blog.group(1))
            bootlog_early = int(m_blog.group(2))
            bootlog_kernel = int(m_blog.group(3))
            bootlog_fat32_mirror = m_blog.group(5) == "true"
        if not smp_seen and KERNEL_SMP_ONLINE_RE.search(text):
            smp_seen = True
            smp_line = text
        if not init_loaded_seen and KERNEL_INIT_LOADED_RE.search(text):
            init_loaded_seen = True
            init_loaded_line = text
        if not init_ring3_seen and KERNEL_RING3_USER_RE.search(text):
            init_ring3_seen = True
            init_ring3_line = text
        if KERNEL_BRINGUP_COMPLETE_MARKER in text:
            bringup_complete_seen = True
        if fatal_error_line is None and TEGRA_FATAL_RE.search(text):
            fatal_error_line = text
            return True

        if require_kernel:
            # Never stop early at [DINOBOOT-STAGE1]; wait for full kernel + SMP + INIT chain.
            if bringup_complete_seen:
                return True
            if sd_info.has_init_elf:
                return smp_seen and (init_loaded_seen or init_ring3_seen)
            return dinofs_seen and smp_seen

        # Legacy Stage-1-only mode
        return stage1_seen

    def _watchdog() -> None:
        nonlocal timed_out
        timed_out = True
        _terminate_proc(proc)

    timer = threading.Timer(timeout_secs, _watchdog)
    timer.daemon = True
    timer.start()

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    done = False
    try:
        while not done:
            events = sel.select(timeout=0.1)
            if not events:
                if proc.poll() is not None or timed_out:
                    break
                continue
            try:
                chunk = proc.stdout.read(4096)
            except BlockingIOError:
                continue
            if not chunk:
                break
            partial_buf += chunk
            while b"\n" in partial_buf:
                raw_line, partial_buf = partial_buf.split(b"\n", 1)
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                if _process_line(text):
                    done = True
                    break
            if done:
                break
            if not bpmp_seen and BPMP_SERIAL_MARKER.encode("ascii") in partial_buf:
                bpmp_seen = True
            if not require_kernel and not stage1_seen and STAGE1_SERIAL_MARKER.encode("ascii") in partial_buf:
                tail_text = partial_buf.decode("utf-8", errors="replace").rstrip("\r")
                partial_buf = b""
                if _process_line(tail_text):
                    done = True
                    break
        if partial_buf:
            tail = partial_buf.decode("utf-8", errors="replace").rstrip("\r")
            _process_line(tail)
    finally:
        timer.cancel()
        try:
            sel.unregister(proc.stdout)
        except Exception:
            pass
        sel.close()
        _terminate_proc(proc)
        try:
            proc.stdout.close()
        except Exception:
            pass
        with _CLEANUP_LOCK:
            _ACTIVE_PROCS.discard(proc)

    elapsed_ms = int((time.monotonic() - start_ts) * 1000)
    report.tegra_uart_lines = lines
    tail_preview = " | ".join(lines[-8:]) if lines else "<none>"
    fatal_suffix = f"; fatal=`{fatal_error_line}`" if fatal_error_line else ""
    sd_desc = (
        f"spc={sd_info.sectors_per_cluster}, "
        f"{sd_info.size_bytes // (1024 * 1024)} MiB, "
        f"files=[{', '.join(sd_info.copied_files)}]"
    )

    # 1. tegra_iram_accepted
    report.add(
        stage,
        "tegra_iram_accepted",
        not iram_rejected and (bpmp_seen or proc.returncode in (None, 0, -15, -9)),
        f"tegrax1 accepted {payload_path.stat().st_size:,} B payload into IRAM "
        f"(rc={proc.returncode}, {elapsed_ms} ms; SD: {sd_desc})"
        if not iram_rejected
        else f"tegrax1 rejected payload IRAM load: {' | '.join(lines[:5])}",
    )

    # 2. tegra_bpmp_uart_banner
    report.add(
        stage,
        "tegra_bpmp_uart_banner",
        bpmp_seen,
        f"BPMP emitted `{BPMP_SERIAL_MARKER}` on Tegra X1 UART-A ({elapsed_ms} ms)"
        if bpmp_seen
        else f"missing `{BPMP_SERIAL_MARKER}` on Tegra X1 UART-A (tail: {tail_preview}{fatal_suffix})",
    )

    # 3. tegra_multiblock_fat32_stage1
    if require_kernel or require_stage1_marker or stage1_seen:
        mb_stage1_ok = sd_info.sectors_per_cluster >= SD_FAT32_MIN_SPC and stage1_seen
        report.add(
            stage,
            "tegra_multiblock_fat32_stage1",
            mb_stage1_ok,
            f"BPMP loaded STAGE1.BIN from multi-block FAT32 ({sd_desc}) & emitted `{STAGE1_SERIAL_MARKER}`"
            if mb_stage1_ok
            else f"BPMP did not reach `{STAGE1_SERIAL_MARKER}` from multi-block FAT32 ({sd_desc}) "
            f"within {timeout_secs:g}s (tail: {tail_preview}{fatal_suffix})",
        )

    # 4-8. Full kernel + GICv2 + timer IRQs + DinoFS + PSCI SMP + INIT.ELF checks
    if require_kernel or kernel_entry_seen:
        # 4. tegra_kernel_entry
        report.add(
            stage,
            "tegra_kernel_entry",
            kernel_entry_seen,
            f"higher-half KERNEL.ELF emitted `{KERNEL_BANNER_MARKER}` on 32-bit Tegra UART-A"
            if kernel_entry_seen
            else f"missing `{KERNEL_BANNER_MARKER}` after STAGE1 handoff (tail: {tail_preview}{fatal_suffix})",
        )

        # 5. tegra_kernel_gicv2
        report.add(
            stage,
            "tegra_kernel_gicv2",
            gicv2_seen,
            f"Tegra X1 GICv2 online: `{gicv2_line}`"
            if gicv2_seen
            else f"missing `[irq]` with `chip=gicv2` on UART-A (tail: {tail_preview}{fatal_suffix})",
        )

        # 6. tegra_kernel_timer_irqs (HARD GATE: zero-IRQ / zero-tick runs MUST FAIL!)
        timer_irqs_ok = sched_seen and timer_ticks > 0 and hook_ticks > 0
        if timer_irqs_ok:
            timer_detail = (
                f"live Tegra X1 timer IRQs verified: timer_ticks={timer_ticks} (>0), "
                f"hook_ticks={hook_ticks} (>0) (`{sched_line}`)"
            )
        elif sched_seen:
            timer_detail = (
                f"ZERO/missing timer IRQs on Tegra X1: timer_ticks={timer_ticks}, "
                f"hook_ticks={hook_ticks} (both MUST be > 0; `{sched_line}`)"
            )
        else:
            timer_detail = (
                f"missing `[sched]` `timer_ticks=N hook_ticks=M` line on UART-A "
                f"(tail: {tail_preview}{fatal_suffix})"
            )
        report.add(stage, "tegra_kernel_timer_irqs", timer_irqs_ok, timer_detail)

        # 7. tegra_kernel_dinofs (when ROOTFS.IMG is on the SD image, MUST mount pre_populated=true!)
        dinofs_ok = dinofs_seen and (
            not sd_info.has_rootfs_img or "pre_populated=true" in dinofs_line
        )
        if dinofs_ok:
            dinofs_detail = f"live TegraSdmmc1 DinoFS mounted: `{dinofs_line}`"
        elif dinofs_seen and sd_info.has_rootfs_img:
            dinofs_detail = (
                f"ROOTFS.IMG present on SD image but DinoFS mounted with pre_populated=false "
                f"(fell back instead of mounting live FAT32 ROOTFS.IMG): `{dinofs_line}`"
            )
        elif dinofs_fail_line:
            dinofs_detail = f"DinoFS mount failed: `{dinofs_fail_line}`"
        else:
            dinofs_detail = f"missing `[dinofs]   OK` on UART-A (tail: {tail_preview}{fatal_suffix})"
        report.add(stage, "tegra_kernel_dinofs", dinofs_ok, dinofs_detail)

        # 7b. tegra_kernel_bootlog (/var/log/boot.log + FAT32 EFI/DINOFORGE/BOOT.LOG mirror)
        bootlog_ok = (
            bootlog_seen
            and bootlog_bytes > 0
            and bootlog_early > 0
            and bootlog_kernel > 0
            and (not sd_info.has_boot_log or bootlog_fat32_mirror)
        )
        fat32_readback_note = ""
        if bootlog_ok and sd_info.has_boot_log:
            mcopy_bin = shutil.which("mcopy")
            if mcopy_bin:
                blog_out = tmp_dir / f"readback-boot-{boot_number}.log"
                mtools_env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
                part_spec = f"{sd_info.path}@@{2048 * 512}"
                res_mc = subprocess.run(
                    [mcopy_bin, "-o", "-i", part_spec, "::/EFI/DINOFORGE/BOOT.LOG", str(blog_out)],
                    env=mtools_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if res_mc.returncode == 0 and blog_out.is_file():
                    blog_bytes = blog_out.read_bytes()
                    blog_txt = blog_bytes.decode("utf-8", errors="replace")
                    need_markers = ("[DINOBOOT-BPMP]", "[DINOBOOT-STAGE1]", "DinoForgeOS v2.1", "[dinofs]")
                    missing = [m for m in need_markers if m not in blog_txt]
                    if missing:
                        bootlog_ok = False
                        fat32_readback_note = f"; FAT32 BOOT.LOG missing markers {missing}"
                    else:
                        fat32_readback_note = f"; FAT32 BOOT.LOG verified on disk ({len(blog_txt.rstrip())} B text)"
                    if not blog_bytes.startswith(BOOT_LOG_HEADER):
                        bootlog_ok = False
                        fat32_readback_note += "; BOOT.LOG template header was not preserved"
                    if BOOT_LOG_POISON.decode("ascii") in blog_txt:
                        bootlog_ok = False
                        fat32_readback_note += "; prior-boot tail sentinel was not cleared"
                else:
                    bootlog_ok = False
                    fat32_readback_note = f"; mcopy readback failed: {res_mc.stderr.strip()}"
        report.add(
            stage,
            "tegra_kernel_bootlog",
            bootlog_ok,
            f"persistent boot log verified: `{bootlog_line}`{fat32_readback_note}"
            if bootlog_ok
            else f"persistent boot log check failed (seen={bootlog_seen}, bytes={bootlog_bytes}, "
            f"early={bootlog_early}, kernel={bootlog_kernel}, fat32_mirror={bootlog_fat32_mirror}{fat32_readback_note}; "
            f"tail: {tail_preview}{fatal_suffix})",
        )

        # 8. tegra_kernel_psci_smp
        report.add(
            stage,
            "tegra_kernel_psci_smp",
            smp_seen,
            f"resident VBAR_EL3 PSCI smc #0 secondary core bringup succeeded: `{smp_line}`"
            if smp_seen
            else f"missing `[smp]      cores_online=` (EL3 PSCI SMP failed or not reached; "
            f"tail: {tail_preview}{fatal_suffix})",
        )

        # 9. tegra_kernel_init_user
        if sd_info.has_init_elf or init_loaded_seen or init_ring3_seen:
            init_ok = init_loaded_seen or init_ring3_seen
            parts: list[str] = []
            if init_loaded_seen:
                parts.append(f"`{init_loaded_line}`")
            if init_ring3_seen:
                parts.append(f"ring3=`{init_ring3_line}`")
            report.add(
                stage,
                "tegra_kernel_init_user",
                init_ok,
                "Ring-3 INIT.ELF verified: " + " ; ".join(parts)
                if init_ok
                else f"INIT.ELF present on SD image but kernel did not emit `[user]     Loaded INIT.ELF` "
                f"(tail: {tail_preview}{fatal_suffix})",
            )

    if require_kernel or fatal_error_line is not None:
        report.add(
            stage,
            "tegra_no_fatal_errors",
            fatal_error_line is None,
            "zero FATAL/PANIC/EL3-exception markers observed on UART-A"
            if fatal_error_line is None
            else f"fatal error on Tegra X1 UART-A: `{fatal_error_line}`",
        )

    if baseline is not None:
        try:
            changed, forbidden = changed_sectors(sd_info.path, baseline, allowed)
            report.add(
                stage,
                "tegra_sd_changed_sector_allowlist",
                not forbidden,
                f"boot={boot_number}, changed_sectors={changed}; only BOOT.LOG and ROOTFS.IMG "
                f"extents may differ; unexpected LBAs={forbidden}",
            )
        except (OSError, ValueError) as exc:
            report.add(stage, "tegra_sd_changed_sector_allowlist", False, str(exc))

    post_qemu_pids = _list_qemu_pids()
    stray_new = sorted(post_qemu_pids - pre_qemu_pids)
    child_alive = _pid_is_alive(child_pid) or proc.poll() is None
    report.add(
        stage,
        "tegra_qemu_no_stray_processes",
        not child_alive and not stray_new,
        f"tegra_qemu pid {child_pid} reaped cleanly in {elapsed_ms} ms; zero stray qemu-system-* processes"
        if (not child_alive and not stray_new)
        else f"stray tegra_qemu process(es): pid={child_pid} alive={child_alive} new={stray_new}",
    )
    return sd_info


# ---------------------------------------------------------------------------
# Artifact Resolution (`--forge-dir` or `--sdcard-zip`)
# ---------------------------------------------------------------------------


def _resolve_from_forge_dir(forge_dir: Path) -> tuple[Path | None, Path | None, list[str]]:
    notes: list[str] = []
    payload_candidates = [
        forge_dir / "dinoforge-nintendo-switch-1-payload.bin",
        forge_dir / "switch1-sdcard" / "payload.bin",
        forge_dir / "payload.bin",
    ]
    payload_path = next((p for p in payload_candidates if p.is_file()), None)
    if payload_path is None:
        notes.append(
            "searched payload paths: " + ", ".join(str(p) for p in payload_candidates)
        )

    stage1_candidates = [
        forge_dir / "switch1-sdcard" / "EFI" / "DINOFORGE" / "STAGE1.BIN",
        forge_dir / "esp" / "EFI" / "DINOFORGE" / "STAGE1.BIN",
        forge_dir / "EFI" / "DINOFORGE" / "STAGE1.BIN",
    ]
    stage1_path = next((p for p in stage1_candidates if p.is_file()), None)
    if stage1_path is None:
        notes.append(
            "searched STAGE1.BIN paths: " + ", ".join(str(p) for p in stage1_candidates)
        )

    return payload_path, stage1_path, notes


def _extract_from_sdcard_zip(
    zip_path: Path, tmp_dir: Path
) -> tuple[Path | None, Path | None, Path | None, list[str]]:
    notes: list[str] = []
    if not zip_path.is_file():
        raise FileNotFoundError(f"sdcard zip not found: {zip_path}")

    payload_out: Path | None = None
    stage1_out: Path | None = None
    esp_out = tmp_dir / "esp"
    dinoforge_out = esp_out / "EFI" / "DINOFORGE"
    dinoforge_out.mkdir(parents=True, exist_ok=True)
    extracted_esp_any = False

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        lower_map = {n.lower().lstrip("./"): n for n in names}

        payload_member = None
        for wanted in ("payload.bin", "dinoforge-nintendo-switch-1-payload.bin"):
            if wanted in lower_map:
                payload_member = lower_map[wanted]
                break
        if payload_member is not None:
            payload_out = tmp_dir / "payload.bin"
            with zf.open(payload_member, "r") as src_f, payload_out.open("wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f, length=1 << 20)
        else:
            notes.append(f"payload.bin not found in {zip_path.name} (entries: {len(names)})")

        # Extract ALL EFI/DINOFORGE/* files so `--sdcard-zip --tegra-qemu` tests the exact release zip.
        for member in names:
            if member.endswith("/"):
                continue
            norm = member.lstrip("./")
            norm_lower = norm.lower()
            if not norm_lower.startswith("efi/dinoforge/"):
                continue
            rel = norm[len("efi/dinoforge/"):]
            if not rel or "/" in rel or "\\" in rel or rel in (".", ".."):
                continue
            dst_path = dinoforge_out / rel.upper()
            with zf.open(member, "r") as src_f, dst_path.open("wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f, length=1 << 20)
            extracted_esp_any = True
            if rel.upper() == "STAGE1.BIN":
                stage1_out = dst_path

        if stage1_out is None:
            notes.append(
                f"EFI/DINOFORGE/STAGE1.BIN not found in {zip_path.name} (entries: {len(names)})"
            )

    return payload_out, stage1_out, (esp_out if extracted_esp_any else None), notes


# ---------------------------------------------------------------------------
# Report Rendering & CLI Entry Point
# ---------------------------------------------------------------------------


def print_report(report: VerificationReport, verbose: bool = False) -> None:
    stage_titles = {
        "stage0": "[1/4] Stage-0 BPMP payload.bin (Tegra X1 IRAM & ARMv4T Disassembly)",
        "stage1": "[2/4] Stage-1 AArch64 EFI/DINOFORGE/STAGE1.BIN (ARMd & Disassembly)",
        "qemu": "[3/4] Live QEMU Cortex-A57 Execution Smoke Test",
        "tegra_qemu": "[4/4] Live Tegra X1 Hardware-Emulated Boot (yellows8/tegra_qemu)",
    }
    print("=" * 78)
    print("DinoForgeOS Nintendo Switch 1 Bootloader Verification Report")
    print("=" * 78)
    print(f"Source      : {report.source}")
    print(f"Stage-0 bin : {report.payload_path or '<missing>'}")
    print(f"Stage-1 bin : {report.stage1_path or '<missing>'}")

    for stage_key in ("stage0", "stage1", "qemu", "tegra_qemu"):
        stage_checks = [c for c in report.checks if c.stage == stage_key]
        if not stage_checks:
            continue
        print(f"\n{stage_titles[stage_key]}")
        print("-" * 78)
        for chk in stage_checks:
            tag = "PASS" if chk.passed else "FAIL"
            print(f"  [{tag}] {chk.name}: {chk.detail}")

    if verbose and report.qemu_uart_lines:
        print("\nQEMU Cortex-A57 UART Output:")
        print("-" * 78)
        for line in report.qemu_uart_lines[:40]:
            print(f"  | {line}")

    tegra_failed = any(c.stage == "tegra_qemu" and not c.passed for c in report.checks)
    if (verbose or tegra_failed) and report.tegra_uart_lines:
        print("\nTegra X1 (tegra_qemu) UART-A Output:")
        print("-" * 78)
        for line in report.tegra_uart_lines[:120]:
            print(f"  | {line}")

    passed_count = sum(1 for c in report.checks if c.passed)
    total_count = len(report.checks)
    failed_count = total_count - passed_count
    print("\n" + "=" * 78)
    if report.all_passed:
        print(f"RESULT: PASS ({passed_count}/{total_count} checks passed)")
    else:
        print(f"RESULT: FAIL ({failed_count}/{total_count} checks failed)")
    print("=" * 78)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify Nintendo Switch 1 Stage-0 BPMP payload.bin, Stage-1 AArch64 "
            "EFI/DINOFORGE/STAGE1.BIN, and live QEMU Cortex-A57 UART boot."
        )
    )
    src_group = parser.add_mutually_exclusive_group()
    src_group.add_argument(
        "--forge-dir",
        type=Path,
        default=Path("target/forge/nintendo-switch-1"),
        help="Path to the forged Switch 1 build output directory (default: target/forge/nintendo-switch-1)",
    )
    src_group.add_argument(
        "--sdcard-zip",
        type=Path,
        default=None,
        help="Path to a packaged dinoforge-nintendo-switch-1-sdcard.zip archive",
    )
    parser.add_argument(
        "--payload",
        type=Path,
        default=None,
        help="Explicit override path to Stage-0 BPMP payload.bin",
    )
    parser.add_argument(
        "--stage1",
        type=Path,
        default=None,
        help="Explicit override path to Stage-1 AArch64 STAGE1.BIN",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Hung-VM watchdog timeout in seconds for QEMU smoke test (default: 15)",
    )
    parser.add_argument(
        "--objdump-bin",
        type=str,
        default=None,
        help="Explicit path to llvm-objdump binary",
    )
    parser.add_argument(
        "--qemu-bin",
        type=str,
        default=None,
        help="Explicit path to qemu-system-aarch64 binary",
    )
    parser.add_argument(
        "--tegra-qemu",
        type=str,
        default=None,
        help="Path to yellows8/tegra_qemu qemu-system-aarch64 binary for live Tegra X1 (-machine tegrax1) BPMP boot test",
    )
    parser.add_argument(
        "--require-tegra-stage1",
        action="store_true",
        help="Require tegra_qemu BPMP->SDMMC1->CCPLEX handoff to emit [DINOBOOT-STAGE1] (not just BPMP banner)",
    )
    parser.add_argument(
        "--require-tegra-kernel",
        action="store_true",
        help=(
            "Require full end-to-end Tegra X1 boot through multi-block FAT32 (spc>=8) -> "
            "STAGE1.BIN -> higher-half KERNEL.ELF -> GICv2 + live timer IRQs "
            "(timer_ticks>0 & hook_ticks>0) -> DinoFS mount -> EL3 PSCI SMP -> Ring-3 INIT.ELF"
        ),
    )
    parser.add_argument(
        "--sd-sectors-per-cluster",
        type=int,
        choices=(8, 32),
        default=8,
        help="FAT32 sectors per cluster in the disposable Tegra SD image (default: 8; card-matched: 32)",
    )
    parser.add_argument(
        "--repeat-tegra-boots",
        type=int,
        choices=(1, 2),
        default=1,
        help="Boot the same disposable Tegra SD image twice (default: 1)",
    )
    parser.add_argument(
        "--audit-sd-deltas",
        action="store_true",
        help="Reject sectors whose bytes changed outside BOOT.LOG and ROOTFS.IMG FAT32 extents",
    )
    parser.add_argument(
        "--skip-virt-qemu",
        action="store_true",
        help="Skip standard QEMU virt Cortex-A57 Stage-1 test (useful when only tegra_qemu is installed)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Include full MMIO hit addresses, instruction addresses, and QEMU UART output",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if (args.repeat_tegra_boots > 1 or args.audit_sd_deltas) and not args.tegra_qemu:
        parser.error("--repeat-tegra-boots and --audit-sd-deltas require --tegra-qemu")
    if args.repeat_tegra_boots > 1 and not args.audit_sd_deltas:
        parser.error("--repeat-tegra-boots 2 requires --audit-sd-deltas")

    try:
        objdump_bin: str | None = find_llvm_objdump(args.objdump_bin)
    except FileNotFoundError:
        objdump_bin = None

    try:
        qemu_bin: str | None = find_qemu_aarch64(args.qemu_bin)
    except FileNotFoundError:
        qemu_bin = None

    with tempfile.TemporaryDirectory(prefix="df_verify_switch1_") as td:
        tmp_dir = Path(td)
        extracted_esp_dir: Path | None = None
        if args.sdcard_zip is not None:
            source_desc = f"sdcard-zip: {args.sdcard_zip}"
            try:
                payload_path, stage1_path, extracted_esp_dir, _notes = _extract_from_sdcard_zip(
                    args.sdcard_zip, tmp_dir
                )
            except (FileNotFoundError, zipfile.BadZipFile) as exc:
                report = VerificationReport(source=source_desc)
                report.add("stage0", "sdcard_zip_open", False, str(exc))
                if args.json:
                    print(json.dumps(asdict(report), indent=2))
                else:
                    print_report(report, verbose=args.verbose)
                return 1
        else:
            source_desc = f"forge-dir: {args.forge_dir}"
            payload_path, stage1_path, _notes = _resolve_from_forge_dir(args.forge_dir)

        if args.payload is not None:
            payload_path = args.payload
        if args.stage1 is not None:
            stage1_path = args.stage1

        report = VerificationReport(source=source_desc)

        # Check 1: Stage-0 BPMP payload.bin
        verify_stage0_payload(payload_path, objdump_bin, report, verbose=args.verbose)

        # Check 2: Stage-1 AArch64 STAGE1.BIN
        verify_stage1_binary(stage1_path, objdump_bin, report, verbose=args.verbose)

        # Check 3: Live QEMU Cortex-A57 Execution Smoke Test
        if not args.skip_virt_qemu:
            verify_qemu_stage1_boot(stage1_path, qemu_bin, args.timeout, report)

        # Check 4: Live Tegra X1 Hardware-Emulated Boot (yellows8/tegra_qemu)
        if args.tegra_qemu:
            esp_dir: Path | None = None
            extra_esp_dirs: list[Path] = []
            if args.sdcard_zip is not None:
                esp_dir = extracted_esp_dir
            else:
                cand_esp = args.forge_dir / "esp"
                if cand_esp.is_dir():
                    esp_dir = cand_esp
                for cand_extra in (args.forge_dir / "switch1-sdcard", args.forge_dir):
                    if cand_extra.is_dir():
                        extra_esp_dirs.append(cand_extra)
            sd_info: SdImageInfo | None = None
            for boot_number in range(1, args.repeat_tegra_boots + 1):
                boot_report = report if boot_number == 1 else VerificationReport(source=source_desc)
                sd_info = verify_tegra_qemu_boot(
                    payload_path=payload_path,
                    stage1_path=stage1_path,
                    esp_dir=esp_dir,
                    tegra_qemu_bin=args.tegra_qemu,
                    timeout_secs=args.timeout,
                    report=boot_report,
                    tmp_dir=tmp_dir,
                    require_stage1_marker=args.require_tegra_stage1,
                    require_kernel=args.require_tegra_kernel,
                    extra_esp_dirs=extra_esp_dirs,
                    sectors_per_cluster=args.sd_sectors_per_cluster,
                    sd_info=sd_info,
                    audit_sd_deltas=args.audit_sd_deltas,
                    boot_number=boot_number,
                )
                if boot_number > 1:
                    for check in boot_report.checks:
                        check.name += f"_boot{boot_number}"
                        report.checks.append(check)
                    report.tegra_uart_lines.extend(boot_report.tegra_uart_lines)
                if sd_info is None or any(
                    not check.passed for check in boot_report.checks if check.stage == "tegra_qemu"
                ):
                    break

    if args.json:
        payload_json = asdict(report)
        payload_json["all_passed"] = report.all_passed
        print(json.dumps(payload_json, indent=2))
    else:
        print_report(report, verbose=args.verbose)

    return 0 if report.all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
