#!/usr/bin/env python3
"""
run_linux_baseline.py — Host (macOS Darwin ARM64) & Linux Baseline Benchmark Runner.

Builds and executes `host_baseline` and `crtp-irq-bench`, optionally executes a
Linux container/VM baseline if Docker/OrbStack is accessible from the current
environment, and saves structured JSON outputs under `target/bench-build/`.
"""
import argparse
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path


def extract_json_block(text: str, begin_marker: str, end_marker: str) -> dict:
    m = re.search(
        re.escape(begin_marker) + r"\s*(\{.*?\})\s*" + re.escape(end_marker),
        text,
        flags=re.DOTALL,
    )
    if not m:
        raise RuntimeError(f"Missing {begin_marker}..{end_marker} block in output")
    return json.loads(m.group(1))


def try_linux_docker_baseline(repo_root: Path) -> dict | None:
    """Attempts to run host_baseline.cpp inside Linux Docker if daemon is reachable."""
    try:
        chk = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        if chk.returncode != 0:
            return None
    except Exception:
        return None

    try:
        cmd = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{repo_root}:/work:ro",
            "ubuntu:24.04",
            "bash",
            "-lc",
            "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq g++ >/dev/null && "
            "g++ -std=c++20 -O2 /work/benchmarks/src/host_baseline.cpp -pthread -o /tmp/hb && "
            "/tmp/hb --iters 1000 --spawn-iters 200",
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        if res.returncode == 0 and "DINO_BENCH_JSON_BEGIN" in res.stdout:
            return extract_json_block(res.stdout, "DINO_BENCH_JSON_BEGIN", "DINO_BENCH_JSON_END")
    except Exception:
        return None
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=1000)
    ap.add_argument("--spawn-iters", type=int, default=200)
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    out_base = repo_root / "target" / "bench-build"
    out_base.mkdir(parents=True, exist_ok=True)

    if not args.skip_build:
        subprocess.run(
            [str(repo_root / "benchmarks" / "scripts" / "build_dinoforge_bench.sh"), "host"],
            cwd=repo_root,
            check=True,
        )

    host_bin = out_base / "host" / "host_baseline"
    print(f"[baseline] Running native host baseline ({platform.system()} {platform.machine()})...")
    hb_proc = subprocess.run(
        [str(host_bin), "--iters", str(args.iters), "--spawn-iters", str(args.spawn_iters)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    print(hb_proc.stdout)
    host_json = extract_json_block(hb_proc.stdout, "DINO_BENCH_JSON_BEGIN", "DINO_BENCH_JSON_END")
    (out_base / "host_baseline.json").write_text(json.dumps(host_json, indent=2), encoding="utf-8")

    crtp_bin = out_base / "crtp_target" / "release" / "crtp-irq-bench"
    print("[baseline] Running CRTP IrqWakeSink static-generic dispatch benchmark...")
    crtp_proc = subprocess.run(
        [str(crtp_bin)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    print(crtp_proc.stdout)
    for line in crtp_proc.stdout.splitlines():
        if line.startswith("CRTP_IRQ_JSON="):
            crtp_json = json.loads(line.split("=", 1)[1])
            (out_base / "crtp_irq_bench.json").write_text(
                json.dumps(crtp_json, indent=2), encoding="utf-8"
            )
            break

    linux_json = try_linux_docker_baseline(repo_root)
    if linux_json is not None:
        (out_base / "linux_baseline.json").write_text(json.dumps(linux_json, indent=2), encoding="utf-8")
        print("[baseline] Captured live Linux Docker baseline -> target/bench-build/linux_baseline.json")
    else:
        print(
            "[baseline] Note: Docker/OrbStack daemon unavailable in current environment; "
            "saved measured macOS host baseline + CRTP IRQ dispatch JSON. "
            "Linux/Windows 11 comparison tables will clearly distinguish measured vs cited baselines."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
