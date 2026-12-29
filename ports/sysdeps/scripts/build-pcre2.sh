#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC_ORIG="${PORT_ROOT}/pcre2/src"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${PORT_ROOT}/work/pcre2"
OUT_BASE="${PORT_ROOT}/out"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

if [[ ! -f "${SRC_ORIG}/configure" ]]; then
    echo "ERROR: pcre2 upstream source not found at ${SRC_ORIG}" >&2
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
    build_triple="$("${SRC_ORIG}/config.guess")"

    echo "[pcre2:${arch}] Building pcre2 10.44 (W^X JIT enabled) for ${arch}-unknown-dinoforge..."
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
        CFLAGS="-O2 -fPIC -DSLJIT_WX_EXECUTABLE_ALLOCATOR=1" \
        "${SRC_ORIG}/configure" \
            --build="${build_triple}" \
            --host="${host_triple}" \
            --prefix=/usr \
            --enable-shared \
            --enable-static \
            --enable-pcre2-8 \
            --enable-pcre2-16 \
            --enable-pcre2-32 \
            --enable-unicode \
            --enable-jit \
            --disable-pcre2test-libreadline
        make -j"${NCPU}"
        make DESTDIR="${dest_dir}" install
    )

    for hdr in pcre2.h pcre2posix.h; do
        cp -L "${dest_dir}/usr/include/${hdr}" "${out_dir}/include/${hdr}"
    done
    for libbase in libpcre2-8 libpcre2-16 libpcre2-32 libpcre2-posix; do
        rm -f "${out_dir}/lib/${libbase}".*
        cp -L "${dest_dir}/usr/lib/${libbase}.a" "${out_dir}/lib/${libbase}.a"
        cp -a "${dest_dir}/usr/lib/${libbase}".so* "${out_dir}/lib/"
    done
    for bin in pcre2grep pcre2test; do
        if [[ -f "${dest_dir}/usr/bin/${bin}" ]]; then
            cp -L "${dest_dir}/usr/bin/${bin}" "${out_dir}/bin/${bin}"
            chmod 0755 "${out_dir}/bin/${bin}"
        fi
    done

    for pc in libpcre2-8.pc libpcre2-16.pc libpcre2-32.pc libpcre2-posix.pc; do
        sed -E "s|^prefix=.*|prefix=\${pcfiledir}/../..|; s|^exec_prefix=.*|exec_prefix=\${prefix}|; s|^libdir=.*|libdir=\${prefix}/lib|; s|^includedir=.*|includedir=\${prefix}/include|" \
            "${dest_dir}/usr/lib/pkgconfig/${pc}" > "${out_dir}/lib/pkgconfig/${pc}"
    done

    echo "[pcre2:${arch}] Installed libpcre2-{8,16,32,posix}.{a,so} into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
