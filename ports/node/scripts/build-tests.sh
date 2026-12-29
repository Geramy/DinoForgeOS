#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

UPSTREAM_NODE="${DINOFORGE_UPSTREAM:-${HOME}/src}/node"
TESTS_SRC="${PORT_ROOT}/tests"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
DIST_BASE="${PORT_ROOT}/dist"
OUT_BASE="${REPO_ROOT}/target/node-tests"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
READELF_BIN="${LLVM_BIN}/llvm-readelf"

find_typescript_dir() {
    if [[ -n "${DINOFORGE_TYPESCRIPT_DIR:-}" && -f "${DINOFORGE_TYPESCRIPT_DIR}/lib/tsc.js" ]]; then
        echo "${DINOFORGE_TYPESCRIPT_DIR}"
        return 0
    fi
    local cand
    for cand in \
        "/opt/homebrew/lib/node_modules/typescript" \
        "/usr/local/lib/node_modules/typescript" \
        "${HOME}/.npm/_npx"/*/node_modules/typescript; do
        if [[ -f "${cand}/lib/tsc.js" ]] && [[ "$(wc -c < "${cand}/lib/tsc.js")" -ge 100000 ]]; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local lib="${sysroot}/lib"
    local out="${OUT_BASE}/${arch}"
    local dist_bin="${DIST_BASE}/${arch}/bin"
    local dist_lib="${DIST_BASE}/${arch}/lib"

    mkdir -p "${out}/bin" "${out}/lib" "${dist_lib}"

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"

    echo "[node-tests:${arch}] Compiling test_libuv..."
    "${SCRIPT_DIR}/df-cc" -Wall -Wextra -Werror \
        -I"${sysroot}/include" \
        "${TESTS_SRC}/test_libuv.c" \
        -L"${lib}" -luv \
        -o "${out}/bin/test_libuv"

    echo "[node-tests:${arch}] Compiling test_napi.node (N-API v8 addon)..."
    "${SCRIPT_DIR}/df-cc" -shared -Wall -Wextra -Werror \
        -DNODE_GYP_MODULE_NAME=test_napi \
        -I"${UPSTREAM_NODE}/src" \
        -Wl,-soname,test_napi.node \
        -Wl,--allow-shlib-undefined \
        "${TESTS_SRC}/test_napi.c" \
        -o "${dist_lib}/test_napi.node"
    cp "${dist_lib}/test_napi.node" "${out}/lib/test_napi.node"

    "${READELF_BIN}" -h -l -d "${out}/bin/test_libuv" | grep -E "Machine:|INTERP|NEEDED|GNU_RELRO|GNU_HASH|RELR"
    "${READELF_BIN}" -h -l -d "${dist_lib}/test_napi.node" | grep -E "Machine:|SONAME|NEEDED|GNU_RELRO|GNU_HASH|RELR"

    local rootfs="${REPO_ROOT}/target/forge/qemu-${arch}/rootfs"
    if [[ -d "${rootfs}" ]]; then
        mkdir -p "${rootfs}/bin" "${rootfs}/lib" "${rootfs}/tests" "${rootfs}/tmp" "${rootfs}/etc/ssl/certs"
        for libname in ld-dino.so libc.so libunwind.so.1 libc++abi.so.1 libc++.so.1 libuv.so; do
            if [[ -f "${lib}/${libname}" ]]; then
                cp "${lib}/${libname}" "${rootfs}/lib/${libname}"
            fi
        done
        cp "${out}/bin/test_libuv" "${rootfs}/bin/test_libuv"
        cp "${dist_lib}/test_napi.node" "${rootfs}/lib/test_napi.node"
        cp "${TESTS_SRC}/node_qemu_suite.js" "${rootfs}/tests/node_qemu_suite.js"
        if [[ -f "${dist_bin}/node" ]]; then
            cp "${dist_bin}/node" "${rootfs}/bin/node"
            chmod 0755 "${rootfs}/bin/node"
        fi
        if [[ -f "${SYSROOT_BASE}/etc/ssl/certs/ca-certificates.crt" ]]; then
            cp "${SYSROOT_BASE}/etc/ssl/certs/ca-certificates.crt" "${rootfs}/etc/ssl/certs/ca-certificates.crt"
        fi
        local ts_dir=""
        if ts_dir="$(find_typescript_dir)"; then
            mkdir -p "${rootfs}/usr/lib/node_modules/typescript/bin" "${rootfs}/usr/lib/node_modules/typescript/lib"
            cp "${ts_dir}/package.json" "${rootfs}/usr/lib/node_modules/typescript/package.json"
            cp "${ts_dir}/bin/tsc" "${rootfs}/usr/lib/node_modules/typescript/bin/tsc"
            cp "${ts_dir}/lib/tsc.js" "${rootfs}/usr/lib/node_modules/typescript/lib/tsc.js"
            echo "[node-tests:${arch}] Staged TypeScript tsc.js from ${ts_dir}"
        fi
        echo "[node-tests:${arch}] Staged binaries + addons + tests into ${rootfs}"
    fi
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
