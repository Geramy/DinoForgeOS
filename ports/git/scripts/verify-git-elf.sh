#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/llvm-readelf" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
READELF="${LLVM_BIN}/llvm-readelf"
NM="${LLVM_BIN}/llvm-nm"

failures=0

check_bin() {
    local arch="$1"
    local path="$2"
    local expected_mach=""
    case "${arch}" in
        aarch64) expected_mach="AArch64" ;;
        x86_64)  expected_mach="Advanced Micro Devices X86-64" ;;
    esac

    if [[ ! -f "${path}" ]]; then
        echo "FAIL [${arch}] Missing binary: ${path}" >&2
        failures=$((failures + 1))
        return
    fi

    local file_out hdr
    file_out="$(file -b "${path}")"
    hdr="$("${READELF}" -h -l -d "${path}")"

    for pat in "Machine:.*${expected_mach}" "/lib/ld-dino.so" "GNU_RELRO" "GNU_HASH" "RELR"; do
        if ! grep -q "${pat}" <<<"${hdr}"; then
            echo "FAIL [${arch}] ${path} missing '${pat}'" >&2
            failures=$((failures + 1))
        fi
    done

    echo "OK [${arch}] ${path}: ${file_out}"
    grep -E "INTERP|NEEDED|GNU_RELRO|GNU_HASH|RELR" <<<"${hdr}" | sed 's/^/    /'
}

verify_arch() {
    local arch="$1"
    local out="${PORT_ROOT}/out/${arch}"

    echo "=== Verifying ${arch} Git v2.47.1 ELF64 artifacts ==="
    check_bin "${arch}" "${out}/bin/git"
    check_bin "${arch}" "${out}/bin/git-upload-pack"
    check_bin "${arch}" "${out}/bin/git-receive-pack"
    check_bin "${arch}" "${out}/libexec/git-core/git-remote-http"
    check_bin "${arch}" "${out}/bin/git-remote-https"
    check_bin "${arch}" "${out}/libexec/git-core/git-http-fetch"
    check_bin "${arch}" "${out}/libexec/git-core/git-http-push"

    # Confirm zero-fork posix_spawn wiring & no undefined fork() call in git
    local git_syms
    git_syms="$("${NM}" -u "${out}/bin/git")"
    if ! grep -q "posix_spawn" <<<"${git_syms}"; then
        echo "FAIL [${arch}] git missing posix_spawn symbol" >&2
        failures=$((failures + 1))
    fi
    if grep -qE "\bfork\b" <<<"${git_syms}"; then
        echo "FAIL [${arch}] git still imports fork()" >&2
        failures=$((failures + 1))
    fi

    # Confirm libpcre2-8 and libz linkage in git, and libcurl + libexpat in remote-https/http-push
    local git_dyn remote_dyn push_dyn
    git_dyn="$("${READELF}" -d "${out}/bin/git")"
    remote_dyn="$("${READELF}" -d "${out}/libexec/git-core/git-remote-http")"
    push_dyn="$("${READELF}" -d "${out}/libexec/git-core/git-http-push")"

    for need in libpcre2-8.so.0 libz.so.1 libc.so ld-dino.so; do
        if ! grep -q "${need}" <<<"${git_dyn}"; then
            echo "FAIL [${arch}] git missing NEEDED ${need}" >&2
            failures=$((failures + 1))
        fi
    done
    for need in libcurl.so.4 libexpat.so.1 libz.so.1; do
        if ! grep -q "${need}" <<<"${remote_dyn}"; then
            echo "FAIL [${arch}] git-remote-http missing NEEDED ${need}" >&2
            failures=$((failures + 1))
        fi
    done
    if ! grep -q "libexpat.so.1" <<<"${push_dyn}"; then
        echo "FAIL [${arch}] git-http-push missing NEEDED libexpat.so.1" >&2
        failures=$((failures + 1))
    fi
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
echo "ALL Git v2.47.1 ELF64, zero-fork posix_spawn, and sysdeps linkage checks PASSED!"
