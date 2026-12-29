#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC="${PORT_ROOT}/sh/df_sh.c"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
OUT_BASE="${PORT_ROOT}/out"

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"

    mkdir -p "${out_dir}/bin"
    echo "[sh:${arch}] Compiling zero-fork POSIX /bin/sh..."
    DINOFORGE_ARCH="${arch}" \
    DINOFORGE_SYSROOT="${sysroot}" \
    DINOFORGE_DEPS_OUT="${out_dir}" \
    "${SCRIPT_DIR}/df-cc" -O2 -Wall -Wextra -Werror -fPIC "${SRC}" -o "${out_dir}/bin/sh"
    chmod 0755 "${out_dir}/bin/sh"
    echo "[sh:${arch}] Installed ${out_dir}/bin/sh"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
