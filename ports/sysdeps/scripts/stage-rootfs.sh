#!/usr/bin/env bash
set -euo pipefail

# Staging manifest & idempotent rootfs/sysroot packer for DinoForgeOS sysdeps + OpenSSH.
# Usage:
#   ./ports/sysdeps/scripts/stage-rootfs.sh <arch> <rootfs_dir> [sysroot_dir]
# Example:
#   ./ports/sysdeps/scripts/stage-rootfs.sh aarch64 target/forge/qemu-aarch64/rootfs

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <aarch64|x86_64> <rootfs_dir> [sysroot_dir]" >&2
    exit 1
fi

ARCH="$1"
ROOTFS_DIR="$2"
SYSROOT_DST="${3:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYSDEPS_OUT="$(cd "${SCRIPT_DIR}/../out/${ARCH}" && pwd)"
OPENSSH_OUT="$(cd "${SCRIPT_DIR}/../../openssh/out/${ARCH}" && pwd)"

mkdir -p "${ROOTFS_DIR}/bin" "${ROOTFS_DIR}/lib" "${ROOTFS_DIR}/etc/ssh"

# 1. Stage runtime shared libraries into /lib
cp -a "${SYSDEPS_OUT}/lib/"libz.so* "${ROOTFS_DIR}/lib/"
cp -a "${SYSDEPS_OUT}/lib/"libexpat.so* "${ROOTFS_DIR}/lib/"
cp -a "${SYSDEPS_OUT}/lib/"libpcre2-*.so* "${ROOTFS_DIR}/lib/"
cp -a "${SYSDEPS_OUT}/lib/"libcurl.so* "${ROOTFS_DIR}/lib/"

# 2. Stage CLI binaries into /bin
for bin in curl xmlwf pcre2grep sh; do
    if [[ -f "${SYSDEPS_OUT}/bin/${bin}" ]]; then
        cp -L "${SYSDEPS_OUT}/bin/${bin}" "${ROOTFS_DIR}/bin/${bin}"
        chmod 0755 "${ROOTFS_DIR}/bin/${bin}"
    fi
done

for bin in ssh ssh-keygen ssh-agent; do
    cp -L "${OPENSSH_OUT}/bin/${bin}" "${ROOTFS_DIR}/bin/${bin}"
    chmod 0755 "${ROOTFS_DIR}/bin/${bin}"
done

# 3. Stage OpenSSH client + server binaries and defaults
mkdir -p "${ROOTFS_DIR}/sbin" "${ROOTFS_DIR}/libexec" "${ROOTFS_DIR}/etc/ssh" "${ROOTFS_DIR}/var/empty" "${ROOTFS_DIR}/run"
if [[ -f "${OPENSSH_OUT}/sbin/sshd" ]]; then
    cp -L "${OPENSSH_OUT}/sbin/sshd" "${ROOTFS_DIR}/sbin/sshd"
    chmod 0755 "${ROOTFS_DIR}/sbin/sshd"
fi
if [[ -f "${OPENSSH_OUT}/libexec/sshd-session" ]]; then
    cp -L "${OPENSSH_OUT}/libexec/sshd-session" "${ROOTFS_DIR}/libexec/sshd-session"
    chmod 0755 "${ROOTFS_DIR}/libexec/sshd-session"
fi
if [[ -f "${OPENSSH_OUT}/libexec/sftp-server" ]]; then
    cp -L "${OPENSSH_OUT}/libexec/sftp-server" "${ROOTFS_DIR}/libexec/sftp-server"
    chmod 0755 "${ROOTFS_DIR}/libexec/sftp-server"
fi
cp -L "${OPENSSH_OUT}/etc/ssh/ssh_config" "${ROOTFS_DIR}/etc/ssh/ssh_config"
chmod 0644 "${ROOTFS_DIR}/etc/ssh/ssh_config"
if [[ -f "${OPENSSH_OUT}/etc/ssh/sshd_config" ]]; then
    cp -L "${OPENSSH_OUT}/etc/ssh/sshd_config" "${ROOTFS_DIR}/etc/ssh/sshd_config"
    chmod 0644 "${ROOTFS_DIR}/etc/ssh/sshd_config"
fi

# 4. Optionally stage Git binaries + helpers if ports/git/out/<arch> exists
GIT_OUT="${SCRIPT_DIR}/../../git/out/${ARCH}"
if [[ -d "${GIT_OUT}/bin" ]]; then
    mkdir -p "${ROOTFS_DIR}/libexec/git-core" "${ROOTFS_DIR}/etc"
    cp -a "${GIT_OUT}/bin/." "${ROOTFS_DIR}/bin/"
    cp -a "${GIT_OUT}/libexec/git-core/." "${ROOTFS_DIR}/libexec/git-core/"
    if [[ -f "${GIT_OUT}/etc/gitconfig" ]]; then
        cp -L "${GIT_OUT}/etc/gitconfig" "${ROOTFS_DIR}/etc/gitconfig"
        chmod 0644 "${ROOTFS_DIR}/etc/gitconfig"
    fi
fi

# 5. Optionally merge SDK headers/libs/pkgconfig into a target sysroot
if [[ -n "${SYSROOT_DST}" ]]; then
    mkdir -p "${SYSROOT_DST}/include" "${SYSROOT_DST}/lib/pkgconfig" "${SYSROOT_DST}/bin"
    cp -RL "${SYSDEPS_OUT}/include/." "${SYSROOT_DST}/include/"
    cp -a "${SYSDEPS_OUT}/lib/." "${SYSROOT_DST}/lib/"
    cp -RL "${SYSDEPS_OUT}/bin/." "${SYSROOT_DST}/bin/"
fi

echo "[stage-rootfs:${ARCH}] Staged sysdeps + OpenSSH into ${ROOTFS_DIR}"
