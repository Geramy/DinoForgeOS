#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

UPSTREAM_NODE="${DINOFORGE_UPSTREAM:-${HOME}/src}/node"
OVERLAY_DIR="${PORT_ROOT}/overlay"
PATCH_FILE="${PORT_ROOT}/patches/0002-node-v8-dinoforge.patch"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${REPO_ROOT}/target/node-work/node"
DIST_BASE="${PORT_ROOT}/dist"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
AR_BIN="${LLVM_BIN}/llvm-ar"
READELF_BIN="${LLVM_BIN}/llvm-readelf"
STRIP_BIN="${LLVM_BIN}/llvm-strip"

if [[ ! -d "${UPSTREAM_NODE}/src" ]]; then
    echo "ERROR: Upstream node not found at ${UPSTREAM_NODE}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local dist_bin="${DIST_BASE}/${arch}/bin"
    local dist_lib="${DIST_BASE}/${arch}/lib"

    if [[ ! -f "${sysroot}/lib/libuv.so" ]]; then
        "${SCRIPT_DIR}/build-libuv.sh" "${arch}"
    fi

    local dest_cpu=""
    case "${arch}" in
        aarch64) dest_cpu="arm64" ;;
        x86_64)  dest_cpu="x64" ;;
        *)
            echo "Unsupported arch: ${arch}" >&2
            exit 1
            ;;
    esac

    echo "[node:${arch}] Preparing source workspace at ${work_dir}..."
    rm -rf "${work_dir}"
    mkdir -p "${work_dir}" "${dist_bin}" "${dist_lib}"
    # Copy upstream Node tree excluding .git for speed and cleanliness
    rsync -a --exclude='.git' "${UPSTREAM_NODE}/" "${work_dir}/"

    patch -d "${work_dir}" -p1 < "${PATCH_FILE}"
    cp -R "${OVERLAY_DIR}/." "${work_dir}/"

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"
    export CC="${SCRIPT_DIR}/df-cc"
    export CXX="${SCRIPT_DIR}/df-cxx"
    export LINK="${SCRIPT_DIR}/df-cxx"
    export AR="${AR_BIN}"
    export CC_host="${SCRIPT_DIR}/df-host-cc"
    export CXX_host="${SCRIPT_DIR}/df-host-cxx"
    export LINK_host="${SCRIPT_DIR}/df-host-cxx"
    export AR_host="${SCRIPT_DIR}/df-host-ar"
    export CFLAGS=""
    export CXXFLAGS=""
    export LDFLAGS=""

    local uv_inc_dir="${work_dir}/uv-inc"
    mkdir -p "${uv_inc_dir}/uv"
    cp "${sysroot}/include/uv.h" "${uv_inc_dir}/uv.h"
    cp -R "${sysroot}/include/uv/." "${uv_inc_dir}/uv/"

    echo "[node:${arch}] Configuring Node.js v22 LTS (--dest-cpu=${dest_cpu}, shared libuv, small-icu)..."
    (
        cd "${work_dir}"
        python3 ./configure.py \
            --dest-os=linux \
            --dest-cpu="${dest_cpu}" \
            --cross-compiling \
            --without-node-snapshot \
            --without-node-code-cache \
            --without-npm \
            --without-corepack \
            --with-intl=small-icu \
            --openssl-no-asm \
            --openssl-system-ca-path=/etc/ssl/certs/ca-certificates.crt \
            --shared-libuv \
            --shared-libuv-includes="${uv_inc_dir}" \
            --shared-libuv-libpath="${sysroot}/lib" \
            --shared-libuv-libname=uv
    )

    local ncpu
    ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

    echo "[node:${arch}] Building out/Release/node with -j${ncpu}..."
    make -C "${work_dir}" -j"${ncpu}" BUILDTYPE=Release

    local out_bin="${work_dir}/out/Release/node"
    if [[ ! -f "${out_bin}" ]]; then
        echo "ERROR: ${out_bin} was not produced!" >&2
        exit 1
    fi

    cp "${out_bin}" "${dist_bin}/node"
    chmod 0755 "${dist_bin}/node"
    if [[ -x "${STRIP_BIN}" ]]; then
        cp "${out_bin}" "${dist_bin}/node.unstripped"
        "${STRIP_BIN}" --strip-debug "${dist_bin}/node"
    fi

    echo "[node:${arch}] ELF & dynamic symbol audit:"
    "${READELF_BIN}" -h -l -d "${dist_bin}/node" | grep -E "Machine:|INTERP|Requesting|NEEDED|GNU_RELRO|GNU_HASH|RELR"
    "${READELF_BIN}" --dyn-syms "${dist_bin}/node" | grep -E "napi_module_register|napi_create_string_utf8" | head -n 5
    echo "[node:${arch}] Staged ${dist_bin}/node ($(ls -lh "${dist_bin}/node" | awk '{print $5}'))"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64)
        build_arch "${ARCH_ARG}"
        ;;
    all)
        build_arch aarch64
        build_arch x86_64
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|all]" >&2
        exit 1
        ;;
esac
