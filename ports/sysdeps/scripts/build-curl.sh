#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC_ORIG="${PORT_ROOT}/curl/src"
PATCH_DIR="${PORT_ROOT}/curl/patches"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${PORT_ROOT}/work/curl"
OUT_BASE="${PORT_ROOT}/out"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

if [[ ! -f "${SRC_ORIG}/configure" ]]; then
    echo "ERROR: curl upstream source not found at ${SRC_ORIG}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local src_dir="${work_dir}/src"
    local build_dir="${work_dir}/build"
    local dest_dir="${work_dir}/dest"

    if [[ ! -f "${out_dir}/lib/libz.so" ]]; then
        echo "ERROR: zlib must be built before curl (${out_dir}/lib/libz.so missing)" >&2
        exit 1
    fi
    if [[ ! -f "${sysroot}/lib/libnss3.so" || ! -f "${sysroot}/lib/libssl3.so" ]]; then
        echo "ERROR: NSS/NSPR must exist in sysroot ${sysroot}/lib" >&2
        exit 1
    fi

    local host_triple="${arch}-unknown-linux-musl"
    local build_triple
    build_triple="$("${SRC_ORIG}/config.guess")"

    echo "[curl:${arch}] Preparing patched curl 7.88.1 (NSS TLS 1.3) workspace..."
    rm -rf "${work_dir}"
    mkdir -p "${src_dir}" "${build_dir}" "${dest_dir}" "${out_dir}/include" "${out_dir}/lib/pkgconfig" "${out_dir}/bin"
    cp -R "${SRC_ORIG}/." "${src_dir}/"
    for p in "${PATCH_DIR}"/*.patch; do
        if [[ -f "${p}" ]]; then
            patch -d "${src_dir}" -p1 < "${p}"
        fi
    done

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
        PKG_CONFIG="${SCRIPT_DIR}/df-pkg-config" \
        NSS_PCDIR="${sysroot}/lib/pkgconfig" \
        lt_cv_prog_gnu_ld=yes \
        check_for_ca_bundle=1 \
        ac_cv_func_fork=no \
        ac_cv_func_vfork=no \
        CFLAGS="-O2 -fPIC" \
        CPPFLAGS="-I${out_dir}/include -I${sysroot}/include/nss -I${sysroot}/include/nspr" \
        LDFLAGS="-L${out_dir}/lib -L${sysroot}/lib" \
        LIBS="-lssl3 -lsmime3 -lnss3 -lnssutil3 -lplds4 -lplc4 -lnspr4 -lz" \
        "${src_dir}/configure" \
            --build="${build_triple}" \
            --host="${host_triple}" \
            --prefix=/usr \
            --enable-shared \
            --enable-static \
            --with-nss="${sysroot}" \
            --with-nss-deprecated \
            --with-zlib="${out_dir}" \
            --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
            --without-ca-path \
            --enable-ipv6 \
            --disable-ldap \
            --disable-ldaps \
            --disable-manual \
            --without-libidn2 \
            --without-libpsl \
            --without-nghttp2 \
            --without-brotli \
            --without-zstd \
            --disable-threaded-resolver
        make -j"${NCPU}"
        make DESTDIR="${dest_dir}" install
    )

    rm -rf "${out_dir}/include/curl"
    cp -RL "${dest_dir}/usr/include/curl" "${out_dir}/include/curl"
    rm -f "${out_dir}/lib/libcurl".*
    cp -L "${dest_dir}/usr/lib/libcurl.a" "${out_dir}/lib/libcurl.a"
    cp -a "${dest_dir}/usr/lib/libcurl".so* "${out_dir}/lib/"

    cp -L "${dest_dir}/usr/bin/curl" "${out_dir}/bin/curl"
    chmod 0755 "${out_dir}/bin/curl"
    if [[ -f "${dest_dir}/usr/bin/curl-config" ]]; then
        cp -L "${dest_dir}/usr/bin/curl-config" "${out_dir}/bin/curl-config"
        chmod 0755 "${out_dir}/bin/curl-config"
    fi

    sed -E "s|^prefix=.*|prefix=\${pcfiledir}/../..|; s|^exec_prefix=.*|exec_prefix=\${prefix}|; s|^libdir=.*|libdir=\${prefix}/lib|; s|^includedir=.*|includedir=\${prefix}/include|" \
        "${dest_dir}/usr/lib/pkgconfig/libcurl.pc" > "${out_dir}/lib/pkgconfig/libcurl.pc"

    echo "[curl:${arch}] Installed libcurl.a, libcurl.so, and bin/curl into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
