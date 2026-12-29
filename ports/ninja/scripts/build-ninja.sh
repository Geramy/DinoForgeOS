#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

NINJA_SRC="${DINOFORGE_NINJA_SRC:-${REPO_ROOT}/target/b2u4a-work/src/ninja}"
PATCH_FILE="${PORT_ROOT}/patches/0001-dinoforge-posix-spawn.patch"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
OUT_BASE="${REPO_ROOT}/runtime/sdk/native-bins"
WORK_BASE="${REPO_ROOT}/target/b2u4a-work/ninja"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang++" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
LD_LLD_BIN="${DINOFORGE_LD_LLD:-/opt/homebrew/bin/ld.lld}"
if [[ ! -x "${LD_LLD_BIN}" && -x "${LLVM_BIN}/ld.lld" ]]; then
    LD_LLD_BIN="${LLVM_BIN}/ld.lld"
fi
STRIP_BIN="${LLVM_BIN}/llvm-strip"
READELF_BIN="${LLVM_BIN}/llvm-readelf"

JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

if [[ ! -d "${NINJA_SRC}/src" ]]; then
    echo "ERROR: Ninja source not found at ${NINJA_SRC}" >&2
    exit 1
fi

if git -C "${NINJA_SRC}" apply --reverse --check "${PATCH_FILE}" >/dev/null 2>&1; then
    echo "[ninja] Patch already applied"
else
    git -C "${NINJA_SRC}" apply "${PATCH_FILE}"
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local build_dir="${WORK_BASE}/${arch}"
    local out_bin="${OUT_BASE}/${arch}/bin"
    local wrapper_dir="${build_dir}/wrappers"
    mkdir -p "${build_dir}" "${out_bin}" "${wrapper_dir}"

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

    local res_inc
    res_inc="$("${LLVM_BIN}/clang" -print-resource-dir)/include"
    local inc="${sysroot}/include"
    local lib="${sysroot}/lib"

    cat > "${wrapper_dir}/df-cc" <<EOF
#!/usr/bin/env bash
set -euo pipefail
is_c=0; is_pp=0; has_in=0; args=()
for a in "\$@"; do
  case "\$a" in
    -c) is_c=1; args+=("\$a") ;;
    -E|-M|-MM) is_pp=1; args+=("\$a") ;;
    -*) args+=("\$a") ;;
    *) has_in=1; args+=("\$a") ;;
  esac
done
CFLAGS=(--target=${clang_target} ${arch_flags} -fPIC -ffunction-sections -fdata-sections -D__dinoforge__ -D__DINOFORGE_OS__ -Wno-unused-command-line-argument -nostdinc -isystem "${inc}" -isystem "${res_inc}")
if [[ \$is_c -eq 1 || \$is_pp -eq 1 || \$has_in -eq 0 ]]; then
  exec "${LLVM_BIN}/clang" "\${CFLAGS[@]}" "\${args[@]}"
fi
exec "${LLVM_BIN}/clang" "\${CFLAGS[@]}" --ld-path="${LD_LLD_BIN}" -nostdlib -pie \
  -Wl,--dynamic-linker=/lib/ld-dino.so -Wl,--eh-frame-hdr -Wl,--hash-style=gnu \
  -Wl,--pack-dyn-relocs=relr -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
  -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
  "${lib}/crti.o" "${lib}/Scrt1.o" "\${args[@]}" \
  "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtn.o"
EOF

    cat > "${wrapper_dir}/df-cxx" <<EOF
#!/usr/bin/env bash
set -euo pipefail
is_c=0; is_pp=0; has_in=0; args=()
for a in "\$@"; do
  case "\$a" in
    -c) is_c=1; args+=("\$a") ;;
    -E|-M|-MM) is_pp=1; args+=("\$a") ;;
    -*) args+=("\$a") ;;
    *) has_in=1; args+=("\$a") ;;
  esac
done
CXXFLAGS=(--target=${clang_target} ${arch_flags} -fPIC -ffunction-sections -fdata-sections -D__dinoforge__ -D__DINOFORGE_OS__ -D_LIBCPP_HAS_MUSL_LIBC -Wno-unused-command-line-argument -nostdinc++ -nostdinc -isystem "${inc}/c++/v1" -isystem "${inc}" -isystem "${res_inc}")
if [[ \$is_c -eq 1 || \$is_pp -eq 1 || \$has_in -eq 0 ]]; then
  exec "${LLVM_BIN}/clang++" "\${CXXFLAGS[@]}" "\${args[@]}"
fi
exec "${LLVM_BIN}/clang++" "\${CXXFLAGS[@]}" --ld-path="${LD_LLD_BIN}" -nostdlib -pie \
  -Wl,--dynamic-linker=/lib/ld-dino.so -Wl,--eh-frame-hdr -Wl,--hash-style=gnu \
  -Wl,--pack-dyn-relocs=relr -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
  -Wl,--gc-sections -Wl,-rpath,/lib -L"${lib}" \
  "${lib}/crti.o" "${lib}/Scrt1.o" "${lib}/crtbeginS.o" "\${args[@]}" \
  "${lib}/libc++.so.1" "${lib}/libc++abi.so.1" "${lib}/libunwind.so.1" \
  "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" \
  "${lib}/crtendS.o" "${lib}/crtn.o"
EOF
    chmod +x "${wrapper_dir}/df-cc" "${wrapper_dir}/df-cxx"

    echo "[ninja:${arch}] Configuring CMake..."
    cmake -G Ninja \
        -S "${NINJA_SRC}" \
        -B "${build_dir}/cmake-build" \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DCMAKE_SYSTEM_NAME=Linux \
        -DCMAKE_SYSTEM_PROCESSOR="${arch}" \
        -DDINOFORGE=ON \
        -DCMAKE_C_COMPILER="${wrapper_dir}/df-cc" \
        -DCMAKE_CXX_COMPILER="${wrapper_dir}/df-cxx" \
        -DCMAKE_AR="${LLVM_BIN}/llvm-ar" \
        -DCMAKE_RANLIB="${LLVM_BIN}/llvm-ranlib" \
        -DBUILD_TESTING=OFF \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=OFF \
        -DCMAKE_CXX_FLAGS="-Os -DUSE_PPOLL=1"

    echo "[ninja:${arch}] Building ninja..."
    cmake --build "${build_dir}/cmake-build" -j "${JOBS}" --target ninja

    cp "${build_dir}/cmake-build/ninja" "${out_bin}/ninja"
    "${STRIP_BIN}" --strip-all "${out_bin}/ninja"
    chmod 0755 "${out_bin}/ninja"

    "${READELF_BIN}" -h -l -d "${out_bin}/ninja" | grep -E "Machine:|Type:|INTERP|RELR|NEEDED"
    ls -lh "${out_bin}/ninja"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
