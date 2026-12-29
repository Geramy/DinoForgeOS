#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

CMAKE_SRC="${DINOFORGE_CMAKE_SRC:-${REPO_ROOT}/target/b2u4a-work/src/cmake}"
PATCH_FILE="${PORT_ROOT}/patches/0001-platform-dinoforge.patch"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
OUT_BASE="${REPO_ROOT}/runtime/sdk/native-bins"
WORK_BASE="${REPO_ROOT}/target/b2u4a-work/cmake"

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

if [[ ! -f "${CMAKE_SRC}/CMakeLists.txt" ]]; then
    echo "ERROR: CMake source not found at ${CMAKE_SRC}" >&2
    exit 1
fi

if git -C "${CMAKE_SRC}" apply --reverse --check "${PATCH_FILE}" >/dev/null 2>&1; then
    echo "[cmake] Patch already applied"
else
    git -C "${CMAKE_SRC}" apply "${PATCH_FILE}"
fi

mkdir -p "${CMAKE_SRC}/Modules/Platform"
cp "${PORT_ROOT}/Modules/Platform/DinoForge.cmake" "${CMAKE_SRC}/Modules/Platform/DinoForge.cmake"
cp "${PORT_ROOT}/Modules/Platform/DinoForgeOS.cmake" "${CMAKE_SRC}/Modules/Platform/DinoForgeOS.cmake"
cp "${PORT_ROOT}/Modules/DinoForgeLoom.cmake" "${CMAKE_SRC}/Modules/DinoForgeLoom.cmake"

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local build_dir="${WORK_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local out_bin="${out_dir}/bin"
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

    echo "[cmake:${arch}] Configuring CMake..."
    rm -rf "${build_dir}/cmake-build"
    cmake -G Ninja \
        -S "${CMAKE_SRC}" \
        -B "${build_dir}/cmake-build" \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DCMAKE_SYSTEM_NAME=DinoForge \
        -DCMAKE_SYSTEM_PROCESSOR="${arch}" \
        -DCMAKE_MODULE_PATH="${PORT_ROOT}/Modules" \
        -DDINOFORGE_SYSROOT="${sysroot}" \
        -DCMAKE_C_COMPILER="${wrapper_dir}/df-cc" \
        -DCMAKE_CXX_COMPILER="${wrapper_dir}/df-cxx" \
        -DCMAKE_ASM_COMPILER="${wrapper_dir}/df-cc" \
        -DCMAKE_LINKER="${LD_LLD_BIN}" \
        -DCMAKE_AR="${LLVM_BIN}/llvm-ar" \
        -DCMAKE_RANLIB="${LLVM_BIN}/llvm-ranlib" \
        -DCMAKE_FIND_ROOT_PATH="${sysroot}" \
        -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
        -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
        -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
        -DCMAKE_INSTALL_PREFIX="" \
        -DBUILD_CursesDialog=OFF \
        -DBUILD_QtDialog=OFF \
        -DBUILD_TESTING=OFF \
        -DCMake_ENABLE_DEBUGGER=OFF \
        -DCMAKE_USE_OPENSSL=OFF \
        -DENABLE_OPENSSL=OFF \
        -DENABLE_MBEDTLS=OFF \
        -DENABLE_NETTLE=OFF \
        -DENABLE_LIBB2=OFF \
        -DLIBMD_FOUND=FALSE \
        -DKWSYS_LFS_WORKS=1 \
        -DHAVE_ELF_H=1 \
        -DHAVE_POSIX_SPAWN=1 \
        -DCMAKE_C_FLAGS="-Os" \
        -DCMAKE_CXX_FLAGS="-Os"

    echo "[cmake:${arch}] Building cmake..."
    cmake --build "${build_dir}/cmake-build" -j "${JOBS}" --target cmake

    cp "${build_dir}/cmake-build/bin/cmake" "${out_bin}/cmake"
    "${STRIP_BIN}" --strip-all "${out_bin}/cmake"
    chmod 0755 "${out_bin}/cmake"

    # Stage compact CMake Modules/Templates required on-device (preserving DinoFS <4096 inode budget)
    local share_dst="${out_dir}/share/cmake-3.31"
    rm -rf "${share_dst}"
    mkdir -p "${share_dst}/Modules/Platform" "${share_dst}/Modules/Compiler" "${share_dst}/Modules/Internal" "${share_dst}/Templates"
    cp "${CMAKE_SRC}/Modules/"*.cmake "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"*.in "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"*.h "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"*.c "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"*.cpp "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"CMake*ABI.* "${share_dst}/Modules/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/"Test*.cxx "${share_dst}/Modules/" 2>/dev/null || true
    cp -R "${CMAKE_SRC}/Modules/Internal/." "${share_dst}/Modules/Internal/"
    cp "${CMAKE_SRC}/Modules/Compiler/"*-DetermineCompiler.cmake "${share_dst}/Modules/Compiler/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/Compiler/"*DetermineVersionInternal.cmake "${share_dst}/Modules/Compiler/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/Compiler/CMake"* "${share_dst}/Modules/Compiler/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/Compiler/Clang"* "${share_dst}/Modules/Compiler/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/Compiler/GNU"* "${share_dst}/Modules/Compiler/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/Platform/DinoForge.cmake" "${share_dst}/Modules/Platform/"
    cp "${CMAKE_SRC}/Modules/Platform/DinoForgeOS.cmake" "${share_dst}/Modules/Platform/"
    cp "${CMAKE_SRC}/Modules/Platform/UnixPaths.cmake" "${share_dst}/Modules/Platform/"
    cp "${CMAKE_SRC}/Modules/Platform/Linux.cmake" "${share_dst}/Modules/Platform/"
    cp "${CMAKE_SRC}/Modules/Platform/Linux-Determine-CXX.cmake" "${share_dst}/Modules/Platform/" 2>/dev/null || true
    cp "${CMAKE_SRC}/Modules/DinoForgeLoom.cmake" "${share_dst}/Modules/"
    cp -R "${CMAKE_SRC}/Templates/." "${share_dst}/Templates/"

    "${READELF_BIN}" -h -l -d "${out_bin}/cmake" | grep -E "Machine:|Type:|INTERP|RELR|NEEDED"
    ls -lh "${out_bin}/cmake"
    echo "[cmake:${arch}] Staged share/cmake-3.31 inodes: $(find "${share_dst}" | wc -l)"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
