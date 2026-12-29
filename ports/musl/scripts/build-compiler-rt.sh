#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
LLVM_BUILTINS="${DINOFORGE_UPSTREAM:-${HOME}/src}/llvm-project/compiler-rt/lib/builtins"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${REPO_ROOT}/target/compiler-rt-work"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
CLANG_BIN="${LLVM_BIN}/clang"
AR_BIN="${LLVM_BIN}/llvm-ar"
RANLIB_BIN="${LLVM_BIN}/llvm-ranlib"

if [[ ! -d "${LLVM_BUILTINS}" ]]; then
    echo "ERROR: Upstream LLVM compiler-rt builtins not found at ${LLVM_BUILTINS}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local clang_target="${arch}-unknown-linux-musl"
    local work_dir="${WORK_BASE}/${arch}"
    local out_lib_dir="${SYSROOT_BASE}/${arch}/lib"
    local out_a="${out_lib_dir}/libclang_rt.builtins.a"

    rm -rf "${work_dir}"
    mkdir -p "${work_dir}" "${out_lib_dir}"

    local cflags=(
        "--target=${clang_target}"
        "-O2" "-fPIC" "-std=c11" "-ffreestanding"
        "-fno-builtin" "-fomit-frame-pointer" "-w"
        "-D__ELF__" "-DVISIBILITY_HIDDEN"
        "-I${LLVM_BUILTINS}"
    )

    local srcs=()
    local f
    for f in "${LLVM_BUILTINS}"/*.c; do
        local bn
        bn="$(basename "${f}")"
        case "${bn}" in
            apple_versioning.c|atomic*.c|clear_cache.c|cpu_model.c|crtbegin.c|crtend.c|emutls.c|enable_execute_stack.c|eprintf.c|gcc_personality_v0.c|int_util.c|os_version_check.c|trampoline_setup.c)
                continue
                ;;
            *xc3.c|*xf*.c|*xftf*.c)
                if [[ "${arch}" == "x86_64" ]]; then
                    srcs+=("${f}")
                fi
                ;;
            *tf*.c|*tc3.c|*dc3.c|*sc3.c|*df*.c|*sf*.c|*di*.c|*si*.c|*ti*.c|*bf*.c|*hf*.c)
                srcs+=("${f}")
                ;;
        esac
    done

    if [[ -f "${LLVM_BUILTINS}/${arch}/fp_mode.c" ]]; then
        srcs+=("${LLVM_BUILTINS}/${arch}/fp_mode.c")
    fi

    echo "[compiler-rt:${arch}] Compiling ${#srcs[@]} builtin units..."
    local objs=()
    for f in "${srcs[@]}"; do
        local bn
        bn="$(basename "${f}" .c)"
        local obj="${work_dir}/${bn}.o"
        "${CLANG_BIN}" "${cflags[@]}" -c "${f}" -o "${obj}"
        objs+=("${obj}")
    done

    rm -f "${out_a}"
    "${AR_BIN}" rcs "${out_a}" "${objs[@]}"
    "${RANLIB_BIN}" "${out_a}"
    echo "[compiler-rt:${arch}] Installed ${out_a}"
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
