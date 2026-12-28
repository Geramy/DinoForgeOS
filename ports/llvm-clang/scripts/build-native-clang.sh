#!/usr/bin/env bash
# build-native-clang.sh — Cross-compile LLVM, Clang, ld.lld, and C++ runtimes
# (compiler-rt, libunwind, libc++abi, libc++) to run natively inside DinoForgeOS.
#
# Usage:
#   ./ports/llvm-clang/scripts/build-native-clang.sh \
#       --arch aarch64 \
#       --llvm-src /path/to/llvm-project \
#       --stage all
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_DIR}/../.." && pwd)"

ARCH="aarch64"
LLVM_SRC=""
STAGE="all"
BUILD_DIR=""
INSTALL_PREFIX=""
JOBS=""
SKIP_PATCHES=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: build-native-clang.sh [OPTIONS]

Options:
  --arch <aarch64|x86_64>      Target DinoForgeOS CPU architecture (default: aarch64)
  --llvm-src <path>            Path to upstream llvm-project source tree (required)
  --stage <runtimes|clang|all> Build stage to execute (default: all)
  --build-dir <path>           Out-of-tree build directory (default: target/llvm-clang-<arch>)
  --install-prefix <path>      Staging install prefix (default: target/sdk-<arch>)
  --jobs <N>                   Parallel build jobs (default: host CPU count)
  --skip-patches               Skip git apply check/application on --llvm-src
  --dry-run                    Validate patches/toolchains and print commands without building
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) ARCH="$2"; shift 2 ;;
        --llvm-src) LLVM_SRC="$2"; shift 2 ;;
        --stage) STAGE="$2"; shift 2 ;;
        --build-dir) BUILD_DIR="$2"; shift 2 ;;
        --install-prefix) INSTALL_PREFIX="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        --skip-patches) SKIP_PATCHES=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$ARCH" in
    aarch64|x86_64) ;;
    *) echo "error: unsupported --arch '$ARCH' (expected aarch64 or x86_64)" >&2; exit 2 ;;
esac

case "$STAGE" in
    runtimes|clang|all) ;;
    *) echo "error: unsupported --stage '$STAGE' (expected runtimes, clang, or all)" >&2; exit 2 ;;
esac

if [[ -z "$LLVM_SRC" ]]; then
    echo "error: --llvm-src <path> is required" >&2
    usage >&2
    exit 2
fi

if [[ -z "$JOBS" ]]; then
    if command -v nproc >/dev/null 2>&1; then
        JOBS="$(nproc)"
    else
        JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
    fi
fi

TARGET_TRIPLE="${ARCH}-unknown-dinoforge"
TOOLCHAIN_FILE="${PORT_DIR}/cmake/dinoforge-${ARCH}.cmake"
PATCH_LLVM="${PORT_DIR}/patches/0001-llvm-triple-dinoforge.patch"
PATCH_CLANG="${PORT_DIR}/patches/0002-clang-toolchain-dinoforge.patch"

if [[ -z "$BUILD_DIR" ]]; then
    BUILD_DIR="${REPO_ROOT}/target/llvm-clang-${ARCH}"
fi
if [[ -z "$INSTALL_PREFIX" ]]; then
    INSTALL_PREFIX="${REPO_ROOT}/target/sdk-${ARCH}"
fi

if [[ ! -f "$TOOLCHAIN_FILE" ]]; then
    echo "error: missing CMake toolchain file: ${TOOLCHAIN_FILE}" >&2
    exit 1
fi
for patch in "$PATCH_LLVM" "$PATCH_CLANG"; do
    if [[ ! -f "$patch" ]]; then
        echo "error: missing patch file: ${patch}" >&2
        exit 1
    fi
done

run_cmd() {
    echo "+ $*"
    if [[ "$DRY_RUN" -eq 0 ]]; then
        "$@"
    fi
}

verify_and_apply_patches() {
    if [[ "$SKIP_PATCHES" -eq 1 ]]; then
        echo "[llvm-clang] Skipping patch application (--skip-patches)"
        return
    fi

    if [[ ! -d "${LLVM_SRC}/llvm" || ! -d "${LLVM_SRC}/clang" ]]; then
        echo "error: --llvm-src '${LLVM_SRC}' does not look like an llvm-project checkout" >&2
        exit 1
    fi

    for patch in "$PATCH_LLVM" "$PATCH_CLANG"; do
        local name
        name="$(basename "$patch")"
        if git -C "$LLVM_SRC" apply --reverse --check "$patch" >/dev/null 2>&1; then
            echo "[llvm-clang] Patch already applied: ${name}"
        elif git -C "$LLVM_SRC" apply --check "$patch"; then
            echo "[llvm-clang] Patch applies cleanly: ${name}"
            run_cmd git -C "$LLVM_SRC" apply "$patch"
        else
            echo "error: patch failed git apply --check: ${name}" >&2
            exit 1
        fi
    done
}

build_host_tablegen() {
    local host_dir="${BUILD_DIR}/host-tools"
    echo "[llvm-clang] Building native host TableGen tools in ${host_dir}"
    run_cmd cmake -G Ninja \
        -S "${LLVM_SRC}/llvm" \
        -B "$host_dir" \
        -DCMAKE_BUILD_TYPE=Release \
        -DLLVM_ENABLE_PROJECTS="clang" \
        -DLLVM_TARGETS_TO_BUILD="AArch64;X86;RISCV" \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLLVM_INCLUDE_BENCHMARKS=OFF \
        -DLLVM_INCLUDE_EXAMPLES=OFF
    run_cmd cmake --build "$host_dir" -j "$JOBS" --target llvm-tblgen clang-tblgen llvm-config
}

build_runtimes() {
    local rt_dir="${BUILD_DIR}/runtimes"
    echo "[llvm-clang] Cross-building compiler-rt + libunwind + libc++abi + libc++ for ${TARGET_TRIPLE}"
    export DINOFORGE_ROOT="$REPO_ROOT"
    run_cmd cmake -G Ninja \
        -S "${LLVM_SRC}/runtimes" \
        -B "$rt_dir" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN_FILE" \
        -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}/sdk" \
        -DLLVM_ENABLE_RUNTIMES="compiler-rt;libunwind;libcxxabi;libcxx" \
        -DLLVM_TARGET_TRIPLE="$TARGET_TRIPLE" \
        -DCOMPILER_RT_DEFAULT_TARGET_TRIPLE="$TARGET_TRIPLE" \
        -DCOMPILER_RT_BUILD_BUILTINS=ON \
        -DCOMPILER_RT_BUILD_SANITIZERS=OFF \
        -DCOMPILER_RT_BUILD_XRAY=OFF \
        -DCOMPILER_RT_BUILD_LIBFUZZER=OFF \
        -DCOMPILER_RT_BUILD_PROFILE=OFF \
        -DLIBUNWIND_ENABLE_SHARED=OFF \
        -DLIBUNWIND_ENABLE_STATIC=ON \
        -DLIBCXXABI_ENABLE_SHARED=OFF \
        -DLIBCXXABI_ENABLE_STATIC=ON \
        -DLIBCXXABI_USE_LLVM_UNWINDER=ON \
        -DLIBCXX_ENABLE_SHARED=OFF \
        -DLIBCXX_ENABLE_STATIC=ON \
        -DLIBCXX_ENABLE_STATIC_ABI_LIBRARY=ON \
        -DLIBCXX_HAS_PTHREAD_API=ON \
        -DLIBCXX_INCLUDE_TESTS=OFF \
        -DLIBCXXABI_INCLUDE_TESTS=OFF \
        -DLIBUNWIND_INCLUDE_TESTS=OFF
    run_cmd cmake --build "$rt_dir" -j "$JOBS" --target builtins unwind cxxabi cxx
    run_cmd cmake --install "$rt_dir"
}

build_native_clang() {
    local host_bin="${BUILD_DIR}/host-tools/bin"
    local clang_dir="${BUILD_DIR}/clang-native"
    echo "[llvm-clang] Cross-building native clang + ld.lld for ${TARGET_TRIPLE}"
    export DINOFORGE_ROOT="$REPO_ROOT"
    run_cmd cmake -G Ninja \
        -S "${LLVM_SRC}/llvm" \
        -B "$clang_dir" \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN_FILE" \
        -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}/sdk" \
        -DLLVM_HOST_TRIPLE="$TARGET_TRIPLE" \
        -DLLVM_DEFAULT_TARGET_TRIPLE="$TARGET_TRIPLE" \
        -DLLVM_TARGETS_TO_BUILD="AArch64;X86;RISCV" \
        -DLLVM_ENABLE_PROJECTS="clang;lld" \
        -DLLVM_TABLEGEN="${host_bin}/llvm-tblgen" \
        -DCLANG_TABLEGEN="${host_bin}/clang-tblgen" \
        -DLLVM_CONFIG_PATH="${host_bin}/llvm-config" \
        -DCLANG_DEFAULT_LINKER="ld.lld" \
        -DCLANG_DEFAULT_CXX_STDLIB="libc++" \
        -DCLANG_DEFAULT_RTLIB="compiler-rt" \
        -DCLANG_DEFAULT_UNWINDLIB="libunwind" \
        -DLLVM_ENABLE_PIC=OFF \
        -DLLVM_ENABLE_THREADS=ON \
        -DLLVM_ENABLE_TERMINFO=OFF \
        -DLLVM_ENABLE_ZLIB=OFF \
        -DLLVM_ENABLE_ZSTD=OFF \
        -DLLVM_ENABLE_LIBXML2=OFF \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLLVM_INCLUDE_BENCHMARKS=OFF \
        -DLLVM_INCLUDE_EXAMPLES=OFF \
        -DLLVM_INCLUDE_DOCS=OFF
    run_cmd cmake --build "$clang_dir" -j "$JOBS" --target clang lld llvm-ar llvm-ranlib llvm-objdump
    run_cmd cmake --install "$clang_dir"
}

echo "[llvm-clang] Target=${TARGET_TRIPLE} Stage=${STAGE} Jobs=${JOBS}"
echo "[llvm-clang] Toolchain=${TOOLCHAIN_FILE}"
echo "[llvm-clang] InstallPrefix=${INSTALL_PREFIX}/sdk"

verify_and_apply_patches

case "$STAGE" in
    runtimes)
        build_runtimes
        ;;
    clang)
        build_host_tablegen
        build_native_clang
        ;;
    all)
        build_host_tablegen
        build_runtimes
        build_native_clang
        ;;
esac

echo "[llvm-clang] Completed stage '${STAGE}' for ${TARGET_TRIPLE}!"
