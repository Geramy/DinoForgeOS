#!/usr/bin/env python3
"""Starter DinoForgeOS Python 3.13 application using dinoforge.loom."""

from __future__ import annotations

import sys

try:
    from dinoforge import loom
except ImportError:
    loom = None  # type: ignore[assignment]


def main() -> int:
    print(f"[dinoforge-python-app] Python {sys.version.split()[0]}")
    if loom is None:
        print("[dinoforge-python-app] dinoforge.loom not in PYTHONPATH; running CPU-only.")
        return 0

    info = loom.accelerator_info()
    print(f"[dinoforge-python-app] Accelerator: {info}")
    a = loom.Tensor([2, 2], dtype=loom.DType.F32)
    b = loom.Tensor([2, 2], dtype=loom.DType.F32)
    out = loom.relu(loom.matmul(a, b))
    print(f"[dinoforge-python-app] Loom tensor output shape={out.shape}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
