#!/usr/bin/env bash
# Builds and caches yellows8/tegra_qemu (Tegra X1 / T210 BPMP + CCPLEX emulator)
# for Nintendo Switch 1 hardware-emulated boot testing in CI and local dev.
set -euo pipefail

TEGRA_QEMU_REPO="https://github.com/yellows8/tegra_qemu.git"
TEGRA_QEMU_COMMIT="1e835d58bbf9ad818047ceba2257f1dcbda3911b"
OUT_DIR="${1:-${HOME}/.cache/tegra-qemu}"
BIN_PATH="${OUT_DIR}/qemu-system-aarch64"
STAMP_PATH="${OUT_DIR}/.commit"

mkdir -p "${OUT_DIR}"

if [ -x "${BIN_PATH}" ] && [ -f "${STAMP_PATH}" ] && [ "$(cat "${STAMP_PATH}")" = "${TEGRA_QEMU_COMMIT}" ]; then
  if "${BIN_PATH}" -machine help 2>/dev/null | grep -q "tegrax1"; then
    echo "[tegra-qemu] Using cached ${BIN_PATH} (${TEGRA_QEMU_COMMIT:0:12})"
    exit 0
  fi
fi

WORK_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/tegra-qemu-build.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "[tegra-qemu] Cloning ${TEGRA_QEMU_REPO} @ ${TEGRA_QEMU_COMMIT}"
git init -q "${WORK_DIR}/src"
git -C "${WORK_DIR}/src" remote add origin "${TEGRA_QEMU_REPO}"
git -C "${WORK_DIR}/src" fetch --depth 1 origin "${TEGRA_QEMU_COMMIT}"
git -C "${WORK_DIR}/src" checkout -q FETCH_HEAD

mkdir -p "${WORK_DIR}/build"
cd "${WORK_DIR}/build"

echo "[tegra-qemu] Configuring aarch64-softmmu (Tegra X1 / T210 + BPMP)..."
../src/configure \
  --target-list=aarch64-softmmu \
  --enable-gcrypt \
  --disable-docs \
  --disable-werror \
  --disable-gtk \
  --disable-sdl \
  --disable-vnc \
  --disable-spice \
  --disable-capstone \
  --disable-user \
  --disable-linux-user \
  --disable-bsd-user \
  --disable-guest-agent \
  --disable-tools

JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
echo "[tegra-qemu] Compiling with -j${JOBS}..."
ninja -j"${JOBS}" qemu-system-aarch64

cp qemu-system-aarch64 "${BIN_PATH}"
chmod +x "${BIN_PATH}"
printf '%s\n' "${TEGRA_QEMU_COMMIT}" > "${STAMP_PATH}"

if ! "${BIN_PATH}" -machine help 2>/dev/null | grep -q "tegrax1"; then
  echo "::error::Built tegra-qemu binary does not advertise tegrax1 machine!" >&2
  exit 1
fi

echo "[tegra-qemu] Built and verified ${BIN_PATH} ($(du -sh "${BIN_PATH}" | awk '{print $1}'))"
