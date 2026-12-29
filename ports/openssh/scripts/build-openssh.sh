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

if [[ ! -f "${SRC_ORIG}/configure" ]]; then
    echo "ERROR: OpenSSH upstream source not found at ${SRC_ORIG}" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local deps_out="${SYSDEPS_OUT_BASE}/${arch}"
    local out_dir="${OUT_BASE}/${arch}"
    local work_dir="${WORK_BASE}/${arch}"
    local src_dir="${work_dir}/src"
    local build_dir="${work_dir}/build"

    if [[ ! -f "${deps_out}/lib/libz.so" || ! -f "${deps_out}/include/zlib.h" ]]; then
        echo "ERROR: zlib must be built in ${deps_out} before building OpenSSH" >&2
        exit 1
    fi

    local host_triple="${arch}-unknown-linux-musl"
    local build_triple
    build_triple="$("${SRC_ORIG}/config.guess")"

    echo "[openssh:${arch}] Preparing patched OpenSSH 9.9p2 workspace (Class-A FBE vault + zero-fork sshd/sftp-server)..."
    rm -rf "${work_dir}"
    mkdir -p "${src_dir}" "${build_dir}" "${out_dir}/bin" "${out_dir}/sbin" "${out_dir}/libexec" "${out_dir}/etc/ssh"
    cp -R "${SRC_ORIG}/." "${src_dir}/"
    touch "${src_dir}/configure"
    for p in "${PATCH_DIR}"/*.patch; do
        if [[ -f "${p}" ]]; then
            echo "[openssh:${arch}] Applying $(basename "${p}")..."
            patch -d "${src_dir}" -p1 < "${p}"
        fi
    done

    export DINOFORGE_ARCH="${arch}"
    export DINOFORGE_SYSROOT="${sysroot}"
    export DINOFORGE_DEPS_OUT="${deps_out}"

    (
        cd "${build_dir}"
        CC="${SYSDEPS_SCRIPTS}/df-cc" \
        LD="${SYSDEPS_SCRIPTS}/df-cc" \
        AR="${SYSDEPS_SCRIPTS}/df-ar" \
        RANLIB="${SYSDEPS_SCRIPTS}/df-ranlib" \
        STRIP="${SYSDEPS_SCRIPTS}/df-strip" \
        ac_cv_func_getrandom=yes \
        ac_cv_func_getentropy=yes \
        ac_cv_func_arc4random=no \
        ac_cv_func_arc4random_buf=no \
        ac_cv_func_arc4random_uniform=no \
        ac_cv_header_sys_cdefs_h=no \
        ac_cv_have_decl_O_NONBLOCK=yes \
        ac_cv_func_strerror_r=yes \
        ac_cv_func_strlcpy=yes \
        ac_cv_func_strlcat=yes \
        ac_cv_func_explicit_bzero=yes \
        ac_cv_func_getpgrp_void=yes \
        ac_cv_search_getrrsetbyname=no \
        openssh_cv_zlib_version_check=yes \
        CFLAGS="-O2 -fPIC" \
        CPPFLAGS="-I${deps_out}/include" \
        LDFLAGS="-L${deps_out}/lib" \
        "${src_dir}/configure" \
            --build="${build_triple}" \
            --host="${host_triple}" \
            --prefix=/ \
            --bindir=/bin \
            --sbindir=/sbin \
            --libexecdir=/libexec \
            --sysconfdir=/etc/ssh \
            --with-pid-dir=/run \
            --with-zlib="${deps_out}" \
            --without-openssl \
            --without-pam \
            --without-selinux \
            --without-audit \
            --without-kerberos5 \
            --without-libedit \
            --without-security-key-builtin \
            --disable-lastlog \
            --disable-utmp \
            --disable-utmpx \
            --disable-wtmp \
            --disable-wtmpx \
            --disable-strip \
            --without-pie \
            --without-sandbox \
            --with-default-path=/bin:/usr/bin \
            --with-privsep-path=/var/empty \
            --with-privsep-user=nobody
        make -j"${NCPU}" ssh ssh-keygen ssh-agent sshd sshd-session sftp-server
    )

    for bin in ssh ssh-keygen ssh-agent; do
        cp -L "${build_dir}/${bin}" "${out_dir}/bin/${bin}"
        chmod 0755 "${out_dir}/bin/${bin}"
    done
    cp -L "${build_dir}/sshd" "${out_dir}/sbin/sshd"
    chmod 0755 "${out_dir}/sbin/sshd"
    cp -L "${build_dir}/sshd-session" "${out_dir}/libexec/sshd-session"
    chmod 0755 "${out_dir}/libexec/sshd-session"
    cp -L "${build_dir}/sftp-server" "${out_dir}/libexec/sftp-server"
    chmod 0755 "${out_dir}/libexec/sftp-server"

    cat > "${out_dir}/etc/ssh/ssh_config" <<'EOF'
# DinoForgeOS OpenSSH client defaults (Class-A FBE vault for keys)
Host *
    IdentityFile ~/vault/.ssh/id_ed25519
    UserKnownHostsFile ~/vault/.ssh/known_hosts
    StrictHostKeyChecking ask
EOF
    chmod 0644 "${out_dir}/etc/ssh/ssh_config"

    cat > "${out_dir}/etc/ssh/sshd_config" <<'EOF'
# DinoForgeOS OpenSSH daemon defaults
Port 22
AddressFamily any
ListenAddress 0.0.0.0
HostKey /users/admin/vault/ssh/ssh_host_ed25519_key
PidFile /run/sshd.pid
PermitRootLogin no
PubkeyAuthentication yes
AuthorizedKeysFile vault/.ssh/authorized_keys .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PrintMotd no
Subsystem sftp /libexec/sftp-server
EOF
    chmod 0644 "${out_dir}/etc/ssh/sshd_config"

    echo "[openssh:${arch}] Installed client + server (sshd, sshd-session, sftp-server) into ${out_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) build_arch "${ARCH_ARG}" ;;
    all) build_arch aarch64; build_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac
