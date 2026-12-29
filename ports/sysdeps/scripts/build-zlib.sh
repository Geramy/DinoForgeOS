#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC_ORIG="${PORT_ROOT}/zlib/src"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${PORT_ROOT}/work/zlib"
OUT_BASE="${PORT_ROOT}/out"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

if [[ ! -f "${SRC_ORIG}/zlib.h" ]]; then
    echo "ERROR: zlib upstream source not found at ${SRC_ORIG}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local src_dir="${work_dir}/src"
    local dest_dir="${work_dir}/dest"

    echo "[zlib:${arch}] Building zlib 1.3.1 for ${arch}-unknown-dinoforge..."
    rm -rf "${work_dir}"
    mkdir -p "${src_dir}" "${dest_dir}" "${out_dir}/include" "${out_dir}/lib/pkgconfig"
    cp -R "${SRC_ORIG}/." "${src_dir}/"

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"
    export DINOFORGE_DEPS_OUT="${out_dir}"

    (
        cd "${src_dir}"
        CC="${SCRIPT_DIR}/df-cc" \
        AR="${SCRIPT_DIR}/df-ar" \
        RANLIB="${SCRIPT_DIR}/df-ranlib" \
        LDSHARED="${SCRIPT_DIR}/df-cc -shared -Wl,-soname,libz.so.1" \
        CHOST="${arch}-unknown-linux-musl" \
        CFLAGS="-O2 -fPIC" \
        ./configure --prefix=/usr --libdir=/usr/lib --includedir=/usr/include
        make -j"${NCPU}"
        make DESTDIR="${dest_dir}" install
    )

    cp -L "${dest_dir}/usr/include/zlib.h" "${out_dir}/include/zlib.h"
    cp -L "${dest_dir}/usr/include/zconf.h" "${out_dir}/include/zconf.h"
    cp -L "${dest_dir}/usr/lib/libz.a" "${out_dir}/lib/libz.a"
    cp -L "${dest_dir}/usr/lib/libz.so.1.3.1" "${out_dir}/lib/libz.so.1.3.1"
    ln -sf libz.so.1.3.1 "${out_dir}/lib/libz.so.1"
    ln -sf libz.so.1 "${out_dir}/lib/libz.so"
    chmod 0755 "${out_dir}/lib/libz.so.1.3.1"

    cat > "${out_dir}/lib/pkgconfig/zlib.pc" <<'EOF'
prefix=${pcfiledir}/../..
exec_prefix=${prefix}
libdir=${prefix}/lib
sharedlibdir=${libdir}
includedir=${prefix}/include

Name: zlib
Description: zlib compression library
Version: 1.3.1

Requires:
Libs: -L${libdir} -L${sharedlibdir} -lz
Cflags: -I${includedir}
EOF

    echo "[zlib:${arch}] Installed libz.a and libz.so.1.3.1 into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
