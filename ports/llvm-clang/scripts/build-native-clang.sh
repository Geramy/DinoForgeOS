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
  --arch <aarch64|x86_64|all>  Target DinoForgeOS CPU architecture (default: aarch64)
  --llvm-src <path>            Path to upstream llvm-project source tree (required)
  --stage <runtimes|clang|native|all> Build stage to execute (default: all)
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
    aarch64|x86_64|all) ;;
    *) echo "error: unsupported --arch '$ARCH' (expected aarch64, x86_64, or all)" >&2; exit 2 ;;
esac

case "$STAGE" in
    runtimes|clang|native|all) ;;
    *) echo "error: unsupported --stage '$STAGE' (expected runtimes, clang, native, or all)" >&2; exit 2 ;;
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
PATCH_MUSL="${PORT_DIR}/patches/0003-llvm-clang-dinoforge-musl-native.patch"

if [[ -z "$BUILD_DIR" ]]; then
    BUILD_DIR="${REPO_ROOT}/target/b2u4a-work/llvm-${ARCH}"
fi
if [[ -z "$INSTALL_PREFIX" ]]; then
    INSTALL_PREFIX="${REPO_ROOT}/runtime/sdk/native-bins/${ARCH}"
fi

if [[ "$ARCH" != "all" && ! -f "$TOOLCHAIN_FILE" ]]; then
    echo "error: missing CMake toolchain file: ${TOOLCHAIN_FILE}" >&2
    exit 1
fi
for patch in "$PATCH_LLVM" "$PATCH_CLANG" "$PATCH_MUSL"; do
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

    for patch in "$PATCH_LLVM" "$PATCH_CLANG" "$PATCH_MUSL"; do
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

write_native_wrappers() {
    local arch="$1"
    local wrapper_dir="$2"
    local sysroot="${REPO_ROOT}/runtime/sdk/sysroot/${arch}"
    local llvm_bin="/opt/homebrew/opt/llvm@21/bin"
    local lld_bin="/opt/homebrew/bin/ld.lld"
    local res_inc
    res_inc="$("${llvm_bin}/clang" -print-resource-dir)/include"

    local clang_target arch_flags
    case "$arch" in
        aarch64)
            clang_target="aarch64-unknown-linux-musl"
            arch_flags="-march=armv8-a -ftls-model=initial-exec"
            ;;
        x86_64)
            clang_target="x86_64-unknown-linux-musl"
            arch_flags="-march=x86-64-v2 -ftls-model=initial-exec"
            ;;
    esac

    mkdir -p "$wrapper_dir"
    local inc="${sysroot}/include"
    local lib="${sysroot}/lib"

    cat > "${wrapper_dir}/df-cc" <<EOF
#!/usr/bin/env bash
set -euo pipefail
is_c=0; is_pp=0; is_shared=0; has_in=0; args=()
for a in "\$@"; do
  case "\$a" in
    -c) is_c=1; args+=("\$a") ;;
    -shared) is_shared=1; args+=("\$a") ;;
    -E|-M|-MM) is_pp=1; args+=("\$a") ;;
    -*) args+=("\$a") ;;
    *) has_in=1; args+=("\$a") ;;
  esac
done
CFLAGS=(--target=${clang_target} ${arch_flags} -fPIC -ffunction-sections -fdata-sections -D__dinoforge__ -D__DINOFORGE_OS__ -Wno-unused-command-line-argument -nostdinc -isystem "${inc}" -isystem "${res_inc}")
if [[ \$is_c -eq 1 || \$is_pp -eq 1 || \$has_in -eq 0 ]]; then
  exec "${llvm_bin}/clang" "\${CFLAGS[@]}" "\${args[@]}"
fi
if [[ \$is_shared -eq 1 ]]; then
  exec "${llvm_bin}/clang" "\${CFLAGS[@]}" --ld-path="${lld_bin}" -nostdlib \
    -Wl,--eh-frame-hdr -Wl,--hash-style=gnu -Wl,--pack-dyn-relocs=relr \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
    -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
    "${lib}/crti.o" "${lib}/crtbeginS.o" "\${args[@]}" \
    "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtendS.o" "${lib}/crtn.o"
fi
exec "${llvm_bin}/clang" "\${CFLAGS[@]}" --ld-path="${lld_bin}" -nostdlib -pie \
  -Wl,--dynamic-linker=/lib/ld-dino.so -Wl,--eh-frame-hdr -Wl,--hash-style=gnu \
  -Wl,--pack-dyn-relocs=relr -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
  -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
  "${lib}/crti.o" "${lib}/Scrt1.o" "${lib}/crtbeginS.o" "\${args[@]}" \
  "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtendS.o" "${lib}/crtn.o"
EOF

    cat > "${wrapper_dir}/df-cxx" <<EOF
#!/usr/bin/env bash
set -euo pipefail
is_c=0; is_pp=0; is_shared=0; has_in=0; args=()
for a in "\$@"; do
  case "\$a" in
    -c) is_c=1; args+=("\$a") ;;
    -shared) is_shared=1; args+=("\$a") ;;
    -E|-M|-MM) is_pp=1; args+=("\$a") ;;
    -*) args+=("\$a") ;;
    *) has_in=1; args+=("\$a") ;;
  esac
done
CXXFLAGS=(--target=${clang_target} ${arch_flags} -fPIC -ffunction-sections -fdata-sections -D__dinoforge__ -D__DINOFORGE_OS__ -D_LIBCPP_HAS_MUSL_LIBC -Wno-unused-command-line-argument -nostdinc++ -nostdinc -isystem "${inc}/c++/v1" -isystem "${inc}" -isystem "${res_inc}")
if [[ \$is_c -eq 1 || \$is_pp -eq 1 || \$has_in -eq 0 ]]; then
  exec "${llvm_bin}/clang++" "\${CXXFLAGS[@]}" "\${args[@]}"
fi
if [[ \$is_shared -eq 1 ]]; then
  exec "${llvm_bin}/clang++" "\${CXXFLAGS[@]}" --ld-path="${lld_bin}" -nostdlib \
    -Wl,--eh-frame-hdr -Wl,--hash-style=gnu -Wl,--pack-dyn-relocs=relr \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
    -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
    "${lib}/crti.o" "${lib}/crtbeginS.o" "\${args[@]}" \
    "${lib}/libc++.so.1" "${lib}/libc++abi.so.1" "${lib}/libunwind.so.1" \
    "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" \
    "${lib}/crtendS.o" "${lib}/crtn.o"
fi
exec "${llvm_bin}/clang++" "\${CXXFLAGS[@]}" --ld-path="${lld_bin}" -nostdlib -pie \
  -Wl,--dynamic-linker=/lib/ld-dino.so -Wl,--eh-frame-hdr -Wl,--hash-style=gnu \
  -Wl,--pack-dyn-relocs=relr -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
  -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
  "${lib}/crti.o" "${lib}/Scrt1.o" "${lib}/crtbeginS.o" "\${args[@]}" \
  "${lib}/libc++.so.1" "${lib}/libc++abi.so.1" "${lib}/libunwind.so.1" \
  "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" \
  "${lib}/crtendS.o" "${lib}/crtn.o"
EOF
    chmod +x "${wrapper_dir}/df-cc" "${wrapper_dir}/df-cxx"
}

build_native_bins_for_arch() {
    local arch="$1"
    local triple="${arch}-unknown-dinoforge"
    local work_dir="${REPO_ROOT}/target/b2u4a-work/llvm-${arch}"
    local build_dir="${work_dir}/clang-build"
    local wrapper_dir="${work_dir}/wrappers"
    local stage_dir="${REPO_ROOT}/runtime/sdk/native-bins/${arch}"
    local llvm_bin="/opt/homebrew/opt/llvm@21/bin"
    local lld_bin="/opt/homebrew/bin/ld.lld"

    echo "[llvm-clang:${arch}] Cross-compiling native clang, lld, clangd (${triple})..."
    write_native_wrappers "$arch" "$wrapper_dir"

    run_cmd cmake -G Ninja \
        -S "${LLVM_SRC}/llvm" \
        -B "$build_dir" \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DCMAKE_SYSTEM_NAME=DinoForge \
        -DCMAKE_SYSTEM_PROCESSOR="$arch" \
        -DCMAKE_CROSSCOMPILING=TRUE \
        -DCMAKE_MODULE_PATH="${REPO_ROOT}/ports/cmake/Modules" \
        -DDINOFORGE_SYSROOT="${REPO_ROOT}/runtime/sdk/sysroot/${arch}" \
        -DCMAKE_C_COMPILER="${wrapper_dir}/df-cc" \
        -DCMAKE_CXX_COMPILER="${wrapper_dir}/df-cxx" \
        -DCMAKE_ASM_COMPILER="${wrapper_dir}/df-cc" \
        -DCMAKE_AR="${llvm_bin}/llvm-ar" \
        -DCMAKE_RANLIB="${llvm_bin}/llvm-ranlib" \
        -DCMAKE_NM="${llvm_bin}/llvm-nm" \
        -DCMAKE_LINKER="${lld_bin}" \
        -DLLVM_HOST_TRIPLE="$triple" \
        -DLLVM_DEFAULT_TARGET_TRIPLE="$triple" \
        -DLLVM_TARGETS_TO_BUILD="AArch64;X86" \
        -DLLVM_ENABLE_PROJECTS="clang;lld;clang-tools-extra" \
        -DLLVM_NATIVE_TOOL_DIR="$llvm_bin" \
        -DLLVM_TABLEGEN="${llvm_bin}/llvm-tblgen" \
        -DCLANG_TABLEGEN="${llvm_bin}/clang-tblgen" \
        -DLLVM_CONFIG_PATH="${llvm_bin}/llvm-config" \
        -DCLANG_DEFAULT_LINKER="ld.lld" \
        -DCLANG_DEFAULT_CXX_STDLIB="libc++" \
        -DCLANG_DEFAULT_RTLIB="compiler-rt" \
        -DCLANG_DEFAULT_UNWINDLIB="libunwind" \
        -DCLANG_ENABLE_ARCMT=OFF \
        -DCLANG_ENABLE_STATIC_ANALYZER=OFF \
        -DCLANG_INCLUDE_TESTS=OFF \
        -DCLANGD_TIDY_CHECKS=OFF \
        -DCLANGD_ENABLE_REMOTE=OFF \
        -DCLANGD_DECISION_FOREST=OFF \
        -DCLANGD_MALLOC_TRIM=OFF \
        -DCLANGD_BUILD_XPC=OFF \
        -DLLVM_ENABLE_PIC=ON \
        -DLLVM_APPEND_VC_REV=OFF \
        -DLLVM_ENABLE_THREADS=ON \
        -DLLVM_ENABLE_TERMINFO=OFF \
        -DLLVM_ENABLE_ZLIB=OFF \
        -DLLVM_ENABLE_ZSTD=OFF \
        -DLLVM_ENABLE_LIBXML2=OFF \
        -DLLVM_ENABLE_LIBEDIT=OFF \
        -DLLVM_ENABLE_CURL=OFF \
        -DLLVM_ENABLE_HTTPLIB=OFF \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLLVM_INCLUDE_BENCHMARKS=OFF \
        -DLLVM_INCLUDE_EXAMPLES=OFF \
        -DLLVM_INCLUDE_DOCS=OFF \
        -DLLVM_INCLUDE_UTILS=OFF \
        -DCMAKE_C_FLAGS="-Os" \
        -DCMAKE_CXX_FLAGS="-Os"

    run_cmd cmake --build "$build_dir" -j "$JOBS" --target clang lld clangd

    if [[ "$DRY_RUN" -eq 0 ]]; then
        mkdir -p "${stage_dir}/bin" "${stage_dir}/lib/clang/21/include"
        local clang_src_bin
        clang_src_bin="$(readlink -f "${build_dir}/bin/clang" 2>/dev/null || echo "${build_dir}/bin/clang-21")"
        [[ -f "$clang_src_bin" ]] || clang_src_bin="${build_dir}/bin/clang"
        local lld_src_bin
        lld_src_bin="$(readlink -f "${build_dir}/bin/lld" 2>/dev/null || echo "${build_dir}/bin/lld")"
        cp "$clang_src_bin" "${stage_dir}/bin/clang"
        cp "$clang_src_bin" "${stage_dir}/bin/clang++"
        cp "$lld_src_bin" "${stage_dir}/bin/ld.lld"
        cp "${build_dir}/bin/clangd" "${stage_dir}/bin/clangd"
        "${llvm_bin}/llvm-strip" -s "${stage_dir}/bin/clang" "${stage_dir}/bin/clang++" "${stage_dir}/bin/ld.lld" "${stage_dir}/bin/clangd"
        chmod 755 "${stage_dir}/bin/clang" "${stage_dir}/bin/clang++" "${stage_dir}/bin/ld.lld" "${stage_dir}/bin/clangd"

        # Minimal required Clang builtin headers (keeps DinoFS well below 4096 inodes).
        rm -rf "${stage_dir}/lib/clang/21/include"
        mkdir -p "${stage_dir}/lib/clang/21/include"
        local hdr_src="${build_dir}/lib/clang/21/include"
        [[ -d "$hdr_src" ]] || hdr_src="${LLVM_SRC}/clang/lib/Headers"
        for h in "${hdr_src}"/__std*.h "${hdr_src}"/std*.h "${hdr_src}"/float.h \
                 "${hdr_src}"/limits.h "${hdr_src}"/iso646.h "${hdr_src}"/inttypes.h \
                 "${hdr_src}"/varargs.h; do
            [[ -f "$h" ]] && cp "$h" "${stage_dir}/lib/clang/21/include/"
        done
        echo "[llvm-clang:${arch}] Staged native binaries:"
        ls -lh "${stage_dir}/bin"
        echo "[llvm-clang:${arch}] Builtin headers count: $(ls -1 "${stage_dir}/lib/clang/21/include" | wc -l | tr -d ' ')"
    fi
}

echo "[llvm-clang] Target=${TARGET_TRIPLE} Stage=${STAGE} Jobs=${JOBS}"
echo "[llvm-clang] Toolchain=${TOOLCHAIN_FILE}"
echo "[llvm-clang] InstallPrefix=${INSTALL_PREFIX}"

verify_and_apply_patches

case "$STAGE" in
    runtimes)
        build_runtimes
        ;;
    clang)
        build_host_tablegen
        build_native_clang
        ;;
    native)
        if [[ "$ARCH" == "all" ]]; then
            build_native_bins_for_arch aarch64
            build_native_bins_for_arch x86_64
        else
            build_native_bins_for_arch "$ARCH"
        fi
        ;;
    all)
        build_host_tablegen
        build_runtimes
        build_native_clang
        ;;
esac

echo "[llvm-clang] Completed stage '${STAGE}' for ${TARGET_TRIPLE}!"
