#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

UPSTREAM_LIBUV="${DINOFORGE_UPSTREAM:-${HOME}/src}/libuv"
OVERLAY_DIR="${PORT_ROOT}/libuv/overlay"
PATCH_FILE="${PORT_ROOT}/patches/0001-libuv-dinoforge.patch"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${REPO_ROOT}/target/node-work/libuv"
DIST_BASE="${PORT_ROOT}/dist"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
CLANG_BIN="${LLVM_BIN}/clang"
AR_BIN="${LLVM_BIN}/llvm-ar"
RANLIB_BIN="${LLVM_BIN}/llvm-ranlib"
READELF_BIN="${LLVM_BIN}/llvm-readelf"
LD_LLD_BIN="${DINOFORGE_LD_LLD:-/opt/homebrew/bin/ld.lld}"
if [[ ! -x "${LD_LLD_BIN}" && -x "${LLVM_BIN}/ld.lld" ]]; then
    LD_LLD_BIN="${LLVM_BIN}/ld.lld"
fi

if [[ ! -d "${UPSTREAM_LIBUV}/src" ]]; then
    echo "ERROR: Upstream libuv not found at ${UPSTREAM_LIBUV}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local src_dir="${work_dir}/src"
    local build_dir="${work_dir}/build"
    local dist_lib="${DIST_BASE}/${arch}/lib"

    local clang_target=""
    local arch_flags=""
    case "${arch}" in
        aarch64)
            clang_target="aarch64-unknown-linux-musl"
            arch_flags="-march=armv8-a -ftls-model=initial-exec"
            ;;
        x86_64)
            clang_target="x86_64-unknown-linux-musl"
            arch_flags="-march=x86-64-v2 -ftls-model=initial-exec"
            ;;
        *)
            echo "Unsupported arch: ${arch}" >&2
            exit 1
            ;;
    esac

    echo "[libuv:${arch}] Preparing source workspace at ${src_dir}..."
    rm -rf "${work_dir}"
    mkdir -p "${src_dir}" "${build_dir}" "${dist_lib}"
    cp -R "${UPSTREAM_LIBUV}/." "${src_dir}/"

    patch -d "${src_dir}" -p1 < "${PATCH_FILE}"
    cp -R "${OVERLAY_DIR}/." "${src_dir}/"

    local res_inc
    res_inc="$("${CLANG_BIN}" -print-resource-dir)/include"
    local inc="${sysroot}/include"
    local lib="${sysroot}/lib"

    local cflags="-O2 -fPIC ${arch_flags} -D__dinoforge__ -D__DINOFORGE_OS__ -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -std=gnu11 -fno-strict-aliasing -Wall -Wextra -Wno-unused-parameter -Wno-unused-command-line-argument -nostdinc -isystem ${inc} -isystem ${res_inc} -I${src_dir}/include -I${src_dir}/src"

    local uv_sources=(
        src/fs-poll.c
        src/idna.c
        src/inet.c
        src/random.c
        src/strscpy.c
        src/strtok.c
        src/thread-common.c
        src/threadpool.c
        src/timer.c
        src/uv-common.c
        src/uv-data-getter-setters.c
        src/version.c
        src/unix/async.c
        src/unix/core.c
        src/unix/dl.c
        src/unix/fs.c
        src/unix/getaddrinfo.c
        src/unix/getnameinfo.c
        src/unix/loop-watcher.c
        src/unix/loop.c
        src/unix/pipe.c
        src/unix/poll.c
        src/unix/process.c
        src/unix/random-devurandom.c
        src/unix/signal.c
        src/unix/stream.c
        src/unix/tcp.c
        src/unix/thread.c
        src/unix/tty.c
        src/unix/udp.c
        src/unix/linux.c
        src/unix/proctitle.c
        src/unix/procfs-exepath.c
        src/unix/random-getrandom.c
        src/unix/random-sysctl-linux.c
        src/unix/dinoforge.c
    )

    echo "[libuv:${arch}] Compiling ${#uv_sources[@]} translation units..."
    local objs_static=()
    local objs_shared=()
    for rel in "${uv_sources[@]}"; do
        local obj_name
        obj_name="${rel//\//_}"
        obj_name="${obj_name%.c}.o"
        local obj_s="${build_dir}/static_${obj_name}"
        local obj_d="${build_dir}/shared_${obj_name}"

        "${CLANG_BIN}" --target="${clang_target}" ${cflags} \
            -c "${src_dir}/${rel}" -o "${obj_s}"
        "${CLANG_BIN}" --target="${clang_target}" ${cflags} -DBUILDING_UV_SHARED=1 \
            -c "${src_dir}/${rel}" -o "${obj_d}"

        objs_static+=("${obj_s}")
        objs_shared+=("${obj_d}")
    done

    echo "[libuv:${arch}] Archiving libuv.a and linking libuv.so..."
    rm -f "${build_dir}/libuv.a"
    "${AR_BIN}" rcs "${build_dir}/libuv.a" "${objs_static[@]}"
    "${RANLIB_BIN}" "${build_dir}/libuv.a"

    "${CLANG_BIN}" \
        --target="${clang_target}" \
        --ld-path="${LD_LLD_BIN}" \
        -nostdlib -shared \
        -Wl,-soname,libuv.so \
        -Wl,--hash-style=gnu \
        -Wl,--pack-dyn-relocs=relr \
        -Wl,-z,relro -Wl,-z,now -Wl,-z,defs -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
        -Wl,-rpath,/lib \
        "${lib}/crti.o" \
        "${objs_shared[@]}" \
        "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" \
        "${lib}/crtn.o" \
        -o "${build_dir}/libuv.so"

    echo "[libuv:${arch}] Installing headers + libuv.{a,so} to ${sysroot}..."
    rm -rf "${inc}/uv" "${inc}/uv.h"
    mkdir -p "${inc}/uv"
    cp "${src_dir}/include/uv.h" "${inc}/uv.h"
    cp -R "${src_dir}/include/uv/." "${inc}/uv/"

    cp "${build_dir}/libuv.a" "${lib}/libuv.a"
    cp "${build_dir}/libuv.so" "${lib}/libuv.so"
    ln -sf libuv.so "${lib}/libuv.so.1"
    cp "${build_dir}/libuv.so" "${dist_lib}/libuv.so"
    chmod 0755 "${lib}/libuv.so" "${dist_lib}/libuv.so"

    "${READELF_BIN}" -h -l -d "${lib}/libuv.so" | grep -E "Machine:|SONAME|GNU_RELRO|GNU_HASH|RELR|NEEDED"
    echo "[libuv:${arch}] Installed libuv.a ($(ls -lh "${lib}/libuv.a" | awk '{print $5}')) and libuv.so ($(ls -lh "${lib}/libuv.so" | awk '{print $5}'))"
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
