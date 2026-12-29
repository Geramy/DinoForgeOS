#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
TESTS_SRC="${REPO_ROOT}/ports/musl/tests"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
OUT_BASE="${REPO_ROOT}/target/musl-tests"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
CLANG_BIN="${LLVM_BIN}/clang"
LD_LLD_BIN="${DINOFORGE_LD_LLD:-/opt/homebrew/bin/ld.lld}"
READELF_BIN="${LLVM_BIN}/llvm-readelf"

build_arch() {
    local arch="$1"
    local clang_target="${arch}-unknown-linux-musl"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local inc="${sysroot}/include"
    local lib="${sysroot}/lib"
    local out="${OUT_BASE}/${arch}"
    local extra_cflags="-ftls-model=initial-exec"

    rm -rf "${out}"
    mkdir -p "${out}/bin" "${out}/lib"

    local cc_common=(
        "${CLANG_BIN}"
        "--target=${clang_target}"
        "--ld-path=${LD_LLD_BIN}"
        "-O2" "-fPIC" "-Wall" "-Wextra" "-Werror"
        "-nostdinc" "-isystem" "${inc}"
        "-Wno-unused-command-line-argument"
        ${extra_cflags}
    )

    echo "[tests:${arch}] Checking uniform 16-byte EpollEvent & musl sysroot ABI..."
    "${cc_common[@]}" -c "${TESTS_SRC}/host_abi_test.c" -o "${out}/host_abi_test.o"

    echo "[tests:${arch}] Building libb.so -> liba.so -> dyn_suite + libplug.so + dyn_child + libc_core_test..."
    local dso_ldflags=(
        "-nostdlib" "-shared"
        "-Wl,--hash-style=gnu"
        "-Wl,--pack-dyn-relocs=relr"
        "-Wl,-z,relro"
        "-Wl,-z,now"
        "-Wl,-rpath,/lib"
    )

    "${cc_common[@]}" -c "${TESTS_SRC}/libb.c" -o "${out}/libb.o"
    "${cc_common[@]}" "${dso_ldflags[@]}" -Wl,-soname,libb.so \
        "${out}/libb.o" "${lib}/libc.so" "${lib}/libclang_rt.builtins.a" \
        -o "${out}/lib/libb.so"

    "${cc_common[@]}" -c "${TESTS_SRC}/liba.c" -o "${out}/liba.o"
    "${cc_common[@]}" "${dso_ldflags[@]}" -Wl,-soname,liba.so \
        "${out}/liba.o" "${out}/lib/libb.so" "${lib}/libc.so" "${lib}/libclang_rt.builtins.a" \
        -o "${out}/lib/liba.so"

    "${cc_common[@]}" -c "${TESTS_SRC}/libplug.c" -o "${out}/libplug.o"
    "${cc_common[@]}" "${dso_ldflags[@]}" -Wl,-soname,libplug.so \
        "${out}/libplug.o" "${lib}/libc.so" "${lib}/libclang_rt.builtins.a" \
        -o "${out}/lib/libplug.so"

    local exe_ldflags=(
        "-nostdlib" "-pie"
        "-Wl,--dynamic-linker=/lib/ld-dino.so"
        "-Wl,--hash-style=gnu"
        "-Wl,--pack-dyn-relocs=relr"
        "-Wl,-z,relro"
        "-Wl,-z,now"
        "-Wl,-rpath,/lib"
    )

    "${cc_common[@]}" -c "${TESTS_SRC}/dyn_child.c" -o "${out}/dyn_child.o"
    "${cc_common[@]}" "${exe_ldflags[@]}" \
        "${lib}/crti.o" "${lib}/Scrt1.o" "${out}/dyn_child.o" \
        "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtn.o" \
        -o "${out}/bin/dyn_child"

    "${cc_common[@]}" -c "${TESTS_SRC}/dyn_suite.c" -o "${out}/dyn_suite.o"
    "${cc_common[@]}" "${exe_ldflags[@]}" \
        "${lib}/crti.o" "${lib}/Scrt1.o" "${out}/dyn_suite.o" \
        "${out}/lib/liba.so" "${out}/lib/libb.so" "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtn.o" \
        -o "${out}/bin/dyn_suite"

    "${cc_common[@]}" -DDF_SMALL_RODATA -c "${TESTS_SRC}/dyn_suite.c" -o "${out}/dyn_smoke.o"
    "${cc_common[@]}" "${exe_ldflags[@]}" \
        "${lib}/crti.o" "${lib}/Scrt1.o" "${out}/dyn_smoke.o" \
        "${out}/lib/liba.so" "${out}/lib/libb.so" "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtn.o" \
        -o "${out}/bin/dyn_smoke"

    "${cc_common[@]}" -c "${TESTS_SRC}/libc_core_test.c" -o "${out}/libc_core_test.o"
    "${cc_common[@]}" "${exe_ldflags[@]}" \
        "${lib}/crti.o" "${lib}/Scrt1.o" "${out}/libc_core_test.o" \
        "${lib}/libc.so" "${lib}/ld-dino.so" "${lib}/libclang_rt.builtins.a" "${lib}/crtn.o" \
        -o "${out}/bin/libc_core_test"

    # Stage into target/forge/qemu-<arch>/rootfs/ if built
    local rootfs="${REPO_ROOT}/target/forge/qemu-${arch}/rootfs"
    if [[ -d "${rootfs}" ]]; then
        mkdir -p "${rootfs}/bin" "${rootfs}/lib"
        cp "${lib}/ld-dino.so" "${rootfs}/lib/ld-dino.so"
        cp "${lib}/libc.so" "${rootfs}/lib/libc.so"
        cp "${out}/lib/libb.so" "${rootfs}/lib/libb.so"
        cp "${out}/lib/liba.so" "${rootfs}/lib/liba.so"
        cp "${out}/lib/libplug.so" "${rootfs}/lib/libplug.so"
        cp "${out}/bin/dyn_child" "${rootfs}/bin/dyn_child"
        cp "${out}/bin/dyn_suite" "${rootfs}/bin/dyn_suite"
        cp "${out}/bin/libc_core_test" "${rootfs}/bin/libc_core_test"
        echo "[tests:${arch}] Staged dynamic binaries + DSOs into ${rootfs}"
    fi

    "${READELF_BIN}" -l -d "${out}/bin/dyn_suite" | grep -E "INTERP|Requesting|NEEDED|RELR|GNU_HASH|RELRO"
    echo "[tests:${arch}] Size of dyn_suite: $(ls -lh "${out}/bin/dyn_suite" | awk '{print $5}')"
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
