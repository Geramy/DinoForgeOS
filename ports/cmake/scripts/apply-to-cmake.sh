#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PATCH_DIR="${PORT_ROOT}/patches"
MODULES_DIR="${PORT_ROOT}/Modules"
LIBUV_DIR="${PORT_ROOT}/libuv_dinoforge"

usage() {
    cat <<EOF
Usage: $(basename "$0") <path-to-upstream-cmake-checkout> [--dry-run]

Overlays DinoForgeOS's first-class CMake platform modules, Loom shader macros,
and zero-fork libuv backend onto an upstream Kitware/CMake checkout, then
applies the kwsys + cmlibuv integration patch.

Installed files:
  Modules/Platform/DinoForge.cmake
  Modules/DinoForgeLoom.cmake
  Utilities/cmlibuv/include/uv/dinoforge.h
  Utilities/cmlibuv/src/unix/uv_dinoforge.h
  Utilities/cmlibuv/src/unix/uv_dinoforge.c
  patches/0001-platform-dinoforge.patch
EOF
}

if [[ $# -lt 1 ]]; then
    usage
    exit 1
fi

CMAKE_DIR="$1"
DRY_RUN=0
if [[ "${2:-}" == "--dry-run" ]]; then
    DRY_RUN=1
fi

if [[ ! -d "${CMAKE_DIR}" ]]; then
    echo "error: CMake checkout directory not found: ${CMAKE_DIR}" >&2
    exit 1
fi

if [[ ! -f "${CMAKE_DIR}/CMakeLists.txt" || ! -d "${CMAKE_DIR}/Modules/Platform" || ! -d "${CMAKE_DIR}/Utilities/cmlibuv" ]]; then
    echo "error: ${CMAKE_DIR} does not look like an upstream Kitware/CMake checkout" >&2
    exit 1
fi

echo "==> Validating DinoForgeOS patches against ${CMAKE_DIR}"
for patch in "${PATCH_DIR}"/*.patch; do
    echo "  [check] $(basename "${patch}")"
    git -C "${CMAKE_DIR}" apply --check "${patch}"
done

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "==> Dry-run succeeded: patches apply cleanly and overlay targets are valid."
    exit 0
fi

echo "==> Applying DinoForgeOS patches to upstream CMake"
for patch in "${PATCH_DIR}"/*.patch; do
    echo "  [apply] $(basename "${patch}")"
    git -C "${CMAKE_DIR}" apply "${patch}"
done

echo "==> Installing Modules/Platform/DinoForge.cmake and Modules/DinoForgeLoom.cmake"
mkdir -p "${CMAKE_DIR}/Modules/Platform"
cp "${MODULES_DIR}/Platform/DinoForge.cmake" "${CMAKE_DIR}/Modules/Platform/DinoForge.cmake"
cp "${MODULES_DIR}/Platform/DinoForgeOS.cmake" "${CMAKE_DIR}/Modules/Platform/DinoForgeOS.cmake"
cp "${MODULES_DIR}/DinoForgeLoom.cmake" "${CMAKE_DIR}/Modules/DinoForgeLoom.cmake"

echo "==> Installing DinoForgeOS zero-fork libuv backend into Utilities/cmlibuv/"
mkdir -p "${CMAKE_DIR}/Utilities/cmlibuv/include/uv" "${CMAKE_DIR}/Utilities/cmlibuv/src/unix"
cp "${LIBUV_DIR}/uv_dinoforge.h" "${CMAKE_DIR}/Utilities/cmlibuv/include/uv/dinoforge.h"
cp "${LIBUV_DIR}/uv_dinoforge.h" "${CMAKE_DIR}/Utilities/cmlibuv/src/unix/uv_dinoforge.h"
cp "${LIBUV_DIR}/uv_dinoforge.c" "${CMAKE_DIR}/Utilities/cmlibuv/src/unix/uv_dinoforge.c"

echo ""
echo "DinoForgeOS CMake port overlay complete!"
echo ""
echo "Next steps:"
echo "  1. Cross-compile CMake + CTest for DinoForgeOS (AArch64):"
echo "     cmake -S \"${CMAKE_DIR}\" -B build-dinoforge-aarch64 -G Ninja \\"
echo "       -DCMAKE_TOOLCHAIN_FILE=\"${PORT_ROOT}/toolchains/dinoforge-aarch64.cmake\""
echo "     cmake --build build-dinoforge-aarch64"
echo "  2. Or cross-compile for DinoForgeOS (x86_64):"
echo "     cmake -S \"${CMAKE_DIR}\" -B build-dinoforge-x86_64 -G Ninja \\"
echo "       -DCMAKE_TOOLCHAIN_FILE=\"${PORT_ROOT}/toolchains/dinoforge-x86_64.cmake\""
echo "     cmake --build build-dinoforge-x86_64"
