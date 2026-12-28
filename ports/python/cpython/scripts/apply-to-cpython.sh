#!/usr/bin/env bash
# apply-to-cpython.sh — Overlay DinoForgeOS CPython 3.13 patches & dinoforge.loom onto upstream CPython.
#
# Usage:
#   ./ports/python/cpython/scripts/apply-to-cpython.sh /path/to/cpython [--arch x86_64|aarch64] [--dry-run]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CPYTHON_PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PORT_ROOT="$(cd "${CPYTHON_PORT_DIR}/.." && pwd)"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <path-to-cpython-3.13> [--arch x86_64|aarch64] [--dry-run]" >&2
  exit 1
fi

CPYTHON_DIR="$1"
shift

ARCH="x86_64"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:?missing --arch value}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "${ARCH}" != "x86_64" && "${ARCH}" != "aarch64" ]]; then
  echo "Unsupported --arch '${ARCH}' (expected x86_64 or aarch64)" >&2
  exit 1
fi

if [[ ! -d "${CPYTHON_DIR}" ]]; then
  echo "CPython source directory does not exist: ${CPYTHON_DIR}" >&2
  exit 1
fi

TARGET_TRIPLE="${ARCH}-unknown-dinoforge"

echo "[dinoforge-python] Port root:    ${PORT_ROOT}"
echo "[dinoforge-python] CPython tree: ${CPYTHON_DIR}"
echo "[dinoforge-python] Target:       ${TARGET_TRIPLE}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dinoforge-python] DRY RUN — checking patches only"
  for p in "${CPYTHON_PORT_DIR}"/patches/*.patch; do
    echo "  -> checking $(basename "$p")"
    if [[ -d "${CPYTHON_DIR}/.git" ]]; then
      git -C "${CPYTHON_DIR}" apply --check "$p" || echo "     (requires CPython 3.13 upstream context alignment)"
    else
      patch -d "${CPYTHON_DIR}" -p1 --dry-run < "$p" || echo "     (requires CPython 3.13 upstream context alignment)"
    fi
  done
  exit 0
fi

# 1. Copy native Rust/C-ABI Loom compute bridge into CPython tree
mkdir -p "${CPYTHON_DIR}/Modules/_dinoforge_loom"
cp -R "${PORT_ROOT}/dinoforge-loom-py/Cargo.toml" \
      "${PORT_ROOT}/dinoforge-loom-py/include" \
      "${PORT_ROOT}/dinoforge-loom-py/src" \
      "${CPYTHON_DIR}/Modules/_dinoforge_loom/"

# 2. Install `dinoforge` stdlib package (`import dinoforge.loom`) into Lib/
mkdir -p "${CPYTHON_DIR}/Lib/dinoforge"
cp -R "${PORT_ROOT}/pypkg/dinoforge/"*.py "${CPYTHON_DIR}/Lib/dinoforge/"

# 3. Apply DinoForgeOS platform, zero-fork spawn, and df_epoll patches
for p in "${CPYTHON_PORT_DIR}"/patches/*.patch; do
  echo "[dinoforge-python] Applying $(basename "$p")..."
  if [[ -d "${CPYTHON_DIR}/.git" ]]; then
    git -C "${CPYTHON_DIR}" apply --3way "$p"
  else
    patch -d "${CPYTHON_DIR}" -p1 < "$p"
  fi
done

echo "[dinoforge-python] Overlay complete."
echo "[dinoforge-python] Next steps:"
echo "  1. cd ${CPYTHON_DIR} && autoreconf -i"
echo "  2. ./configure --host=${TARGET_TRIPLE} --build=\$(./config.guess) \\"
echo "       --with-build-python=\$(command -v python3) \\"
echo "       CC=\"clang --target=${TARGET_TRIPLE}\" \\"
echo "       LDFLAGS=\"-Wl,--pack-dyn-relocs=relr -Wl,--hash-style=gnu\""
echo "  3. make -j\$(nproc)"
