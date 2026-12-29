#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"
OPENSSH_OUT="${REPO_ROOT}/ports/openssh/out"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/llvm-readelf" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
READELF="${LLVM_BIN}/llvm-readelf"
NM="${LLVM_BIN}/llvm-nm"
STRINGS="${LLVM_BIN}/llvm-strings"

failures=0

check_elf() {
    local arch="$1"
    local kind="$2"   # "bin" or "lib"
    local path="$3"
    local expected_mach=""
    case "${arch}" in
        aarch64) expected_mach="AArch64" ;;
        x86_64)  expected_mach="Advanced Micro Devices X86-64" ;;
    esac

    if [[ ! -f "${path}" ]]; then
        echo "FAIL [${arch}] Missing artifact: ${path}" >&2
        failures=$((failures + 1))
        return
    fi

    local file_out
    file_out="$(file -b "${path}")"
    local hdr
    hdr="$("${READELF}" -h -l -d "${path}")"

    if ! grep -q "Machine:.*${expected_mach}" <<<"${hdr}"; then
        echo "FAIL [${arch}] Wrong ELF Machine in ${path}" >&2
        failures=$((failures + 1))
    fi
    if ! grep -q "GNU_RELRO" <<<"${hdr}"; then
        echo "FAIL [${arch}] Missing GNU_RELRO in ${path}" >&2
        failures=$((failures + 1))
    fi
    if ! grep -q "GNU_HASH" <<<"${hdr}"; then
        echo "FAIL [${arch}] Missing GNU_HASH in ${path}" >&2
        failures=$((failures + 1))
    fi
    if ! grep -q "RELR" <<<"${hdr}"; then
        echo "FAIL [${arch}] Missing DT_RELR in ${path}" >&2
        failures=$((failures + 1))
    fi
    if [[ "${kind}" == "bin" ]]; then
        if ! grep -q "/lib/ld-dino.so" <<<"${hdr}"; then
            echo "FAIL [${arch}] Missing PT_INTERP /lib/ld-dino.so in ${path}" >&2
            failures=$((failures + 1))
        fi
    fi

    echo "OK [${arch}] ${path}: ${file_out}"
    grep -E "INTERP|SONAME|NEEDED|GNU_RELRO|GNU_HASH|RELR" <<<"${hdr}" | sed 's/^/    /'
}

verify_arch() {
    local arch="$1"
    local out="${PORT_ROOT}/out/${arch}"
    local ssh_out="${OPENSSH_OUT}/${arch}"

    echo "=== Verifying ${arch} sysdeps & OpenSSH ELF64 artifacts ==="
    check_elf "${arch}" lib "${out}/lib/libz.so.1.3.1"
    check_elf "${arch}" lib "${out}/lib/libexpat.so.1.10.0"
    check_elf "${arch}" lib "${out}/lib/libpcre2-8.so.0.13.0"
    check_elf "${arch}" lib "${out}/lib/libpcre2-16.so.0.13.0"
    check_elf "${arch}" lib "${out}/lib/libpcre2-32.so.0.13.0"
    check_elf "${arch}" lib "${out}/lib/libpcre2-posix.so.3.0.5"
    check_elf "${arch}" lib "${out}/lib/libcurl.so.4.8.0"

    check_elf "${arch}" bin "${out}/bin/xmlwf"
    check_elf "${arch}" bin "${out}/bin/pcre2grep"
    check_elf "${arch}" bin "${out}/bin/pcre2test"
    check_elf "${arch}" bin "${out}/bin/curl"
    check_elf "${arch}" bin "${out}/bin/sh"

    check_elf "${arch}" bin "${ssh_out}/bin/ssh"
    check_elf "${arch}" bin "${ssh_out}/bin/ssh-keygen"
    check_elf "${arch}" bin "${ssh_out}/bin/ssh-agent"
    check_elf "${arch}" bin "${ssh_out}/sbin/sshd"
    check_elf "${arch}" bin "${ssh_out}/libexec/sshd-session"
    check_elf "${arch}" bin "${ssh_out}/libexec/sftp-server"

    # Verify static archives exist
    for ar in libz.a libexpat.a libpcre2-8.a libpcre2-16.a libpcre2-32.a libpcre2-posix.a libcurl.a; do
        if [[ ! -s "${out}/lib/${ar}" ]]; then
            echo "FAIL [${arch}] Missing static archive: ${out}/lib/${ar}" >&2
            failures=$((failures + 1))
        fi
    done

    # Verify libcurl TLS 1.3 + NSS + CA bundle integration
    local curl_dyn
    curl_dyn="$("${NM}" -D "${out}/lib/libcurl.so.4.8.0")"
    for sym in SSL_VersionRangeSet CERT_NewTempCertificate CERT_ChangeCertTrust ATOB_ConvertAsciiToItem curl_easy_init; do
        if ! grep -q "${sym}" <<<"${curl_dyn}"; then
            echo "FAIL [${arch}] libcurl.so missing NSS/TLS symbol ${sym}" >&2
            failures=$((failures + 1))
        fi
    done
    if ! grep -a -q -F "/etc/ssl/certs/ca-certificates.crt" "${out}/lib/libcurl.so.4.8.0"; then
        echo "FAIL [${arch}] libcurl.so missing default CA bundle /etc/ssl/certs/ca-certificates.crt" >&2
        failures=$((failures + 1))
    fi

    # Verify OpenSSH Class-A FBE vault directory ("vault/.ssh") and sshd server contracts
    for b in ssh ssh-keygen; do
        if ! grep -a -q -F "vault/.ssh" "${ssh_out}/bin/${b}"; then
            echo "FAIL [${arch}] ${b} missing Class-A FBE vault path 'vault/.ssh'" >&2
            failures=$((failures + 1))
        fi
    done
    for sb in "${out}/bin/sh" "${ssh_out}/bin/ssh-agent" "${ssh_out}/sbin/sshd" "${ssh_out}/libexec/sshd-session" "${ssh_out}/libexec/sftp-server"; do
        if "${NM}" -u "${sb}" | grep -q -E '[[:space:]]U fork$'; then
            echo "FAIL [${arch}] ${sb} imports forbidden fork()" >&2
            failures=$((failures + 1))
        fi
    done
    for sb in "${out}/bin/sh" "${ssh_out}/bin/ssh-agent" "${ssh_out}/sbin/sshd" "${ssh_out}/libexec/sshd-session"; do
        if ! "${NM}" -u "${sb}" | grep -q -E '[[:space:]]U posix_spawnp?$'; then
            echo "FAIL [${arch}] ${sb} missing posix_spawn/posix_spawnp import" >&2
            failures=$((failures + 1))
        fi
    done
    for s in "/users/admin/vault/ssh/ssh_host_ed25519_key" "/run/ssh_host_ed25519.fp" "/libexec/sshd-session"; do
        if ! grep -a -q -F "${s}" "${ssh_out}/sbin/sshd"; then
            echo "FAIL [${arch}] sshd missing expected path ${s}" >&2
            failures=$((failures + 1))
        fi
    done
    for s in "/run/userd.sock" "CHECK_GRANT %s ssh_server_remote_access" "vault/.ssh" "/libexec/sftp-server"; do
        if ! grep -a -q -F "${s}" "${ssh_out}/libexec/sshd-session"; then
            echo "FAIL [${arch}] sshd-session missing expected contract string ${s}" >&2
            failures=$((failures + 1))
        fi
    done

    # Verify host-side compile test against staged headers/libs (compile+link check)
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    cat > "${tmp_dir}/check_deps.c" <<'EOF'
#include <zlib.h>
#include <expat.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <curl/curl.h>
int main(void) {
    zlibVersion();
    XML_ExpatVersion();
    pcre2_config(PCRE2_CONFIG_VERSION, NULL);
    curl_version_info(CURLVERSION_NOW);
    return 0;
}
EOF
    DINOFORGE_ARCH="${arch}" \
    DINOFORGE_SYSROOT="${REPO_ROOT}/runtime/sdk/sysroot/${arch}" \
    DINOFORGE_DEPS_OUT="${out}" \
    "${SCRIPT_DIR}/df-cc" "${tmp_dir}/check_deps.c" -lcurl -lpcre2-8 -lexpat -lz -lssl3 -lsmime3 -lnss3 -lnssutil3 -lplds4 -lplc4 -lnspr4 -o "${tmp_dir}/check_deps"
    check_elf "${arch}" bin "${tmp_dir}/check_deps"
    rm -rf "${tmp_dir}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64) verify_arch "${ARCH_ARG}" ;;
    all) verify_arch aarch64; verify_arch x86_64 ;;
    *) echo "Usage: $0 [aarch64|x86_64|all]" >&2; exit 1 ;;
esac

if [[ "${failures}" -ne 0 ]]; then
    echo "FAILED with ${failures} error(s)" >&2
    exit 1
fi
echo "ALL ELF64, TLS 1.3 NSS, CA bundle, and FBE vault checks PASSED!"
