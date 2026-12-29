#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
OVERLAY_DIR="${REPO_ROOT}/ports/musl/overlay"
UPSTREAM_MUSL="${DINOFORGE_UPSTREAM:-${HOME}/src}/musl"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${REPO_ROOT}/target/musl-work"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
CLANG_BIN="${LLVM_BIN}/clang"
AR_BIN="${LLVM_BIN}/llvm-ar"
RANLIB_BIN="${LLVM_BIN}/llvm-ranlib"
LD_LLD_BIN="${DINOFORGE_LD_LLD:-/opt/homebrew/bin/ld.lld}"
if [[ ! -x "${LD_LLD_BIN}" && -x "${LLVM_BIN}/ld.lld" ]]; then
    LD_LLD_BIN="${LLVM_BIN}/ld.lld"
fi

if [[ ! -d "${UPSTREAM_MUSL}/src" ]]; then
    echo "ERROR: Upstream musl not found at ${UPSTREAM_MUSL}" >&2
    echo "Set DINOFORGE_UPSTREAM or clone musl v1.2.5 to \$HOME/src/musl" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local clang_target=""
    local extra_cflags=""
    case "${arch}" in
        aarch64)
            clang_target="aarch64-unknown-linux-musl"
            extra_cflags="-ftls-model=initial-exec"
            ;;
        x86_64)
            clang_target="x86_64-unknown-linux-musl"
            extra_cflags=""
            ;;
        *)
            echo "Unsupported arch: ${arch}" >&2
            exit 1
            ;;
    esac

    local work_dir="${WORK_BASE}/${arch}"
    local out_sysroot="${SYSROOT_BASE}/${arch}"

    echo "[musl:${arch}] Preparing source workspace at ${work_dir}"
    rm -rf "${work_dir}"
    mkdir -p "${work_dir}"
    cp -R "${UPSTREAM_MUSL}/." "${work_dir}/"

    # Apply DinoForgeOS overlay cleanly (and use portable dlsym.c instead of arch dlsym.s)
    cp -R "${OVERLAY_DIR}/." "${work_dir}/"
    rm -f "${work_dir}/src/ldso/${arch}/dlsym.s"

    # Stage /lib/ld-dino.so and libclang_rt.builtins.a first
    if [[ ! -f "${out_sysroot}/lib/ld-dino.so" ]]; then
        "${SCRIPT_DIR}/build-ld-dino.sh" "${arch}"
    fi
    if [[ ! -f "${out_sysroot}/lib/libclang_rt.builtins.a" ]]; then
        "${SCRIPT_DIR}/build-compiler-rt.sh" "${arch}"
    fi

    local cc_cmd="${CLANG_BIN} --target=${clang_target} --ld-path=${LD_LLD_BIN}"
    local cflags_val="-O2 -fPIC -Wno-unused-command-line-argument ${extra_cflags}"

    echo "[musl:${arch}] Configuring..."
    (
        cd "${work_dir}"
        CC="${cc_cmd}" \
        AR="${AR_BIN}" \
        RANLIB="${RANLIB_BIN}" \
        LIBCC="" \
        CFLAGS="${cflags_val}" \
        ./configure \
            --target="${arch}-linux-musl" \
            --prefix=/usr \
            --includedir=/include \
            --libdir=/lib \
            --syslibdir=/lib \
            --disable-wrapper \
            --enable-optimize=*

        cat >> config.mak <<EOF

# DinoForgeOS overrides: use standalone /lib/ld-dino.so rather than musl ldso
LDSO_OBJS =
LIBCC = ${out_sysroot}/lib/libclang_rt.builtins.a ${out_sysroot}/lib/ld-dino.so
LDSO_PATHNAME = /lib/ld-dino.so
\$(LOBJS): CFLAGS_ALL += -DSHARED
LDFLAGS_ALL += --ld-path=${LD_LLD_BIN} -Wl,-soname,libc.so -Wl,--hash-style=gnu -Wl,--pack-dyn-relocs=relr -Wl,-z,relro -Wl,-z,now -Wl,-e,0 -Wl,--allow-shlib-undefined
EOF
    )

    local ncpu
    ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

    echo "[musl:${arch}] Building with -j${ncpu}..."
    make -C "${work_dir}" -j"${ncpu}"

    echo "[musl:${arch}] Installing sysroot to ${out_sysroot}..."
    # Preserve existing ld-dino.so and non-musl sysroot headers (LLVM C++/unwind, linux, NSPR/NSS, libuv)
    local tmp_ld_dino=""
    if [[ -f "${out_sysroot}/lib/ld-dino.so" ]]; then
        tmp_ld_dino="$(mktemp)"
        cp "${out_sysroot}/lib/ld-dino.so" "${tmp_ld_dino}"
    fi
    local tmp_extra_inc=""
    tmp_extra_inc="$(mktemp -d)"
    local _keep_list=(c++ linux mach-o nspr nss __libunwind_config.h libunwind.h libunwind.modulemap unwind.h unwind_arm_ehabi.h unwind_itanium.h)
    for keep in "${_keep_list[@]}"; do
        if [[ -e "${out_sysroot}/include/${keep}" ]]; then
            cp -R "${out_sysroot}/include/${keep}" "${tmp_extra_inc}/"
        fi
    done
    (
        shopt -s nullglob
        for keep in "${out_sysroot}"/include/uv*; do
            cp -R "${keep}" "${tmp_extra_inc}/"
        done
    )

    rm -rf "${out_sysroot}/include"
    mkdir -p "${out_sysroot}/include" "${out_sysroot}/lib"

    make -C "${work_dir}" DESTDIR="${out_sysroot}" install-headers

    if [[ -d "${tmp_extra_inc}" ]]; then
        cp -R "${tmp_extra_inc}/." "${out_sysroot}/include/" || true
        rm -rf "${tmp_extra_inc}"
    fi

    for art in libc.a libc.so libm.a libpthread.a libdl.a librt.a \
               libcrypt.a libutil.a libxnet.a libresolv.a \
               crt1.o Scrt1.o rcrt1.o crti.o crtn.o; do
        if [[ -f "${work_dir}/lib/${art}" ]]; then
            cp "${work_dir}/lib/${art}" "${out_sysroot}/lib/${art}"
        fi
    done

    if [[ -n "${tmp_ld_dino}" && -f "${tmp_ld_dino}" ]]; then
        cp "${tmp_ld_dino}" "${out_sysroot}/lib/ld-dino.so"
        chmod 0755 "${out_sysroot}/lib/ld-dino.so"
        rm -f "${tmp_ld_dino}"
    fi
    chmod 0755 "${out_sysroot}/lib/libc.so"

    echo "[musl:${arch}] Sysroot ready at ${out_sysroot}"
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
