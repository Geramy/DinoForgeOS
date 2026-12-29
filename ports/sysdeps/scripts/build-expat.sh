#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC_ORIG="${PORT_ROOT}/expat/src"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${PORT_ROOT}/work/expat"
OUT_BASE="${PORT_ROOT}/out"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

if [[ ! -f "${SRC_ORIG}/configure" ]]; then
    echo "ERROR: expat upstream source not found at ${SRC_ORIG}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local build_dir="${work_dir}/build"
    local dest_dir="${work_dir}/dest"

    local host_triple="${arch}-unknown-linux-musl"
    local build_triple
    build_triple="$("${SRC_ORIG}/conftools/config.guess")"

    echo "[expat:${arch}] Building expat 2.6.4 for ${arch}-unknown-dinoforge..."
    rm -rf "${work_dir}"
    mkdir -p "${build_dir}" "${dest_dir}" "${out_dir}/include" "${out_dir}/lib/pkgconfig" "${out_dir}/bin"

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"
    export DINOFORGE_DEPS_OUT="${out_dir}"

    (
        cd "${build_dir}"
        CC="${SCRIPT_DIR}/df-cc" \
        LD="${SCRIPT_DIR}/df-ld" \
        AR="${SCRIPT_DIR}/df-ar" \
        RANLIB="${SCRIPT_DIR}/df-ranlib" \
        STRIP="${SCRIPT_DIR}/df-strip" \
        lt_cv_prog_gnu_ld=yes \
        ac_cv_func_arc4random_buf=no \
        ac_cv_func_getrandom=yes \
        "${SRC_ORIG}/configure" \
            --build="${build_triple}" \
            --host="${host_triple}" \
            --prefix=/usr \
            --enable-shared \
            --enable-static \
            --without-docbook \
            --without-examples \
            --without-tests
        make -j"${NCPU}"
        make DESTDIR="${dest_dir}" install
    )

    cp -L "${dest_dir}/usr/include/expat.h" "${out_dir}/include/expat.h"
    cp -L "${dest_dir}/usr/include/expat_external.h" "${out_dir}/include/expat_external.h"
    cp -L "${dest_dir}/usr/include/expat_config.h" "${out_dir}/include/expat_config.h"
    cp -L "${dest_dir}/usr/lib/libexpat.a" "${out_dir}/lib/libexpat.a"
    local expat_so
    expat_so="$(basename "$(readlink -f "${dest_dir}/usr/lib/libexpat.so")")"
    cp -L "${dest_dir}/usr/lib/${expat_so}" "${out_dir}/lib/${expat_so}"
    ln -sf "${expat_so}" "${out_dir}/lib/libexpat.so.1"
    ln -sf libexpat.so.1 "${out_dir}/lib/libexpat.so"
    chmod 0755 "${out_dir}/lib/${expat_so}"
    if [[ -f "${dest_dir}/usr/bin/xmlwf" ]]; then
        cp -L "${dest_dir}/usr/bin/xmlwf" "${out_dir}/bin/xmlwf"
        chmod 0755 "${out_dir}/bin/xmlwf"
    fi

    cat > "${out_dir}/lib/pkgconfig/expat.pc" <<'EOF'
prefix=${pcfiledir}/../..
exec_prefix=${prefix}
libdir=${prefix}/lib
includedir=${prefix}/include

Name: expat
Version: 2.6.4
Description: expat XML parser
Libs: -L${libdir} -lexpat
Cflags: -I${includedir}
EOF

    echo "[expat:${arch}] Installed libexpat.a and ${expat_so} into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
