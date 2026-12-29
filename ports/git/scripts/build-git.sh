#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

SRC_ORIG="${PORT_ROOT}/src"
PATCH_DIR="${PORT_ROOT}/patches"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
SYSDEPS_SCRIPTS="${REPO_ROOT}/ports/sysdeps/scripts"
SYSDEPS_OUT_BASE="${REPO_ROOT}/ports/sysdeps/out"
WORK_BASE="${PORT_ROOT}/work"
OUT_BASE="${PORT_ROOT}/out"
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

if [[ ! -f "${SRC_ORIG}/Makefile" ]]; then
    echo "ERROR: git upstream source not found at ${SRC_ORIG}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local deps_out="${SYSDEPS_OUT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local src_dir="${work_dir}/src"
    local dest_dir="${work_dir}/dest"

    for req in libz.so libexpat.so libpcre2-8.so libcurl.so; do
        if [[ ! -f "${deps_out}/lib/${req}" ]]; then
            echo "ERROR: ${deps_out}/lib/${req} missing; build ports/sysdeps first" >&2
            exit 1
        fi
    done

    echo "[git:${arch}] Preparing patched git v2.47.1 workspace (zero-fork posix_spawn)..."
    rm -rf "${work_dir}"
    mkdir -p "${src_dir}" "${dest_dir}" "${out_dir}/bin" "${out_dir}/libexec/git-core" "${out_dir}/etc"
    cp -R "${SRC_ORIG}/." "${src_dir}/"
    rm -rf "${src_dir}/.git"
    for p in "${PATCH_DIR}"/*.patch; do
        if [[ -f "${p}" ]]; then
            patch -d "${src_dir}" -p1 < "${p}"
        fi
    done

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"
    export DINOFORGE_DEPS_OUT="${deps_out}"

    local make_vars=(
        "uname_S=DinoForge"
        "uname_O=DinoForge"
        "uname_M=${arch}"
        "CC=${SYSDEPS_SCRIPTS}/df-cc"
        "AR=${SYSDEPS_SCRIPTS}/df-ar"
        "RANLIB=${SYSDEPS_SCRIPTS}/df-ranlib"
        "STRIP=${SYSDEPS_SCRIPTS}/df-strip"
        "prefix=/"
        "bindir=/bin"
        "gitexecdir=libexec/git-core"
        "sharedir=share"
        "sysconfdir=/etc"
        "SHELL_PATH=/bin/sh"
        "DEFAULT_PAGER=cat"
        "NO_GETTEXT=YesPlease"
        "NO_TCLTK=YesPlease"
        "NO_PYTHON=YesPlease"
        "NO_PERL=YesPlease"
        "NO_INSTALL_HARDLINKS=YesPlease"
        "NO_OPENSSL=YesPlease"
        "NO_NSEC=YesPlease"
        "NO_IPV6=YesPlease"
        "HAVE_DEV_TTY=YesPlease"
        "OBJECT_CREATION_USES_RENAMES=YesPlease"
        "NO_REGEX=NeedsStartEnd"
        "CSPRNG_METHOD=getrandom"
        "USE_LIBPCRE2=YesPlease"
        "LIBPCREDIR=${deps_out}"
        "ZLIB_PATH=${deps_out}"
        "EXPATDIR=${deps_out}"
        "CURLDIR=${deps_out}"
        "CURL_CONFIG=${deps_out}/bin/curl-config"
        "CURL_CFLAGS=-I${deps_out}/include"
        "CURL_LDFLAGS=-L${deps_out}/lib -lcurl -lssl3 -lsmime3 -lnss3 -lnssutil3 -lplds4 -lplc4 -lnspr4 -lz"
        "PTHREAD_LIBS="
        "CFLAGS=-O2 -fPIC -I${deps_out}/include"
        "LDFLAGS=-L${deps_out}/lib -L${sysroot}/lib"
    )

    (
        cd "${src_dir}"
        make -j"${NCPU}" "${make_vars[@]}" \
            git git-remote-http git-remote-https git-upload-pack git-receive-pack git-http-fetch git-http-push
        make "${make_vars[@]}" DESTDIR="${dest_dir}" install
    )

    # Stage primary binaries in ports/git/out/<arch>/bin and libexec/git-core
    cp -L "${dest_dir}/bin/git" "${out_dir}/bin/git"
    chmod 0755 "${out_dir}/bin/git"
    ln -sf git "${out_dir}/bin/git-upload-pack"
    ln -sf git "${out_dir}/bin/git-receive-pack"

    cp -L "${dest_dir}/libexec/git-core/git-remote-http" "${out_dir}/libexec/git-core/git-remote-http"
    chmod 0755 "${out_dir}/libexec/git-core/git-remote-http"
    ln -sf git-remote-http "${out_dir}/libexec/git-core/git-remote-https"
    ln -sf git-remote-http "${out_dir}/libexec/git-core/git-remote-ftp"
    ln -sf git-remote-http "${out_dir}/libexec/git-core/git-remote-ftps"
    ln -sf ../libexec/git-core/git-remote-https "${out_dir}/bin/git-remote-https"

    for helper in git-http-fetch git-http-push; do
        if [[ -f "${dest_dir}/libexec/git-core/${helper}" ]]; then
            cp -L "${dest_dir}/libexec/git-core/${helper}" "${out_dir}/libexec/git-core/${helper}"
            chmod 0755 "${out_dir}/libexec/git-core/${helper}"
        fi
    done

    ln -sf ../../bin/git "${out_dir}/libexec/git-core/git"
    ln -sf ../../bin/git "${out_dir}/libexec/git-core/git-upload-pack"
    ln -sf ../../bin/git "${out_dir}/libexec/git-core/git-receive-pack"

    cat > "${out_dir}/etc/gitconfig" <<'EOF'
[core]
	filemode = false
	symlinks = false
[http]
	sslCAInfo = /etc/ssl/certs/ca-certificates.crt
	sslVerify = true
[init]
	defaultBranch = main
EOF
    chmod 0644 "${out_dir}/etc/gitconfig"

    echo "[git:${arch}] Installed git, git-remote-https, git-upload-pack, git-receive-pack into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
