#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

HOST_SYSROOT="$(rustc --print sysroot)"
SRC_LIB="${HOST_SYSROOT}/lib/rustlib/src/rust/library"
OUT_SYSROOT="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
OUT_LIB="${OUT_SYSROOT}/lib/rustlib/src/rust/library"
OUT_LIBC="${REPO_ROOT}/target/rust-dinoforge-libc"

if [[ ! -d "${SRC_LIB}" ]]; then
    echo "ERROR: rust-src component not found at ${SRC_LIB}" >&2
    echo "Install with: rustup component add rust-src" >&2
    exit 1
fi

HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"

echo "[prepare-sysroot] Materializing non-destructive Rust sysroot at ${OUT_SYSROOT}"
rm -rf "${OUT_SYSROOT}"
mkdir -p "${OUT_SYSROOT}/lib/rustlib/src/rust"
ln -s "${HOST_SYSROOT}/bin" "${OUT_SYSROOT}/bin"
if [[ -d "${HOST_SYSROOT}/lib/rustlib/${HOST_TRIPLE}" ]]; then
    ln -s "${HOST_SYSROOT}/lib/rustlib/${HOST_TRIPLE}" "${OUT_SYSROOT}/lib/rustlib/${HOST_TRIPLE}"
fi
for d in "${HOST_SYSROOT}/lib/"*; do
    base="$(basename "$d")"
    if [[ "${base}" != "rustlib" ]]; then
        ln -s "$d" "${OUT_SYSROOT}/lib/${base}"
    fi
done

cp -R "${SRC_LIB}" "${OUT_LIB}"
python3 "${SCRIPT_DIR}/apply_overlay.py" "${OUT_LIB}" "${PORT_ROOT}/overlay/library"

# Also expose patched libc crate for [patch.crates-io] consumers
rm -rf "${OUT_LIBC}"
LIBC_SRC="$(find "${OUT_LIB}/vendor" -maxdepth 1 -type d -name 'libc-0.2.*' | sort | tail -n 1)"
cp -R "${LIBC_SRC}" "${OUT_LIBC}"

echo "[prepare-sysroot] Ready:"
echo "  DINOFORGE_RUST_SYSROOT=${OUT_SYSROOT}"
echo "  [patch.crates-io] libc=${OUT_LIBC}"
