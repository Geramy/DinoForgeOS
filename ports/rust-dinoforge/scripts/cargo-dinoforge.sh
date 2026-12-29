#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

DINO_RUST_SYSROOT="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
if [[ ! -d "${DINO_RUST_SYSROOT}/lib/rustlib/src/rust/library/std/src/sys/pal/dinoforge" ]]; then
    "${SCRIPT_DIR}/prepare-sysroot.sh"
fi

export RUSTC="${PORT_ROOT}/bin/dinoforge-rustc"
export RUST_TARGET_PATH="${PORT_ROOT}/targets"
export CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64"
export CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64"

exec cargo -Z json-target-spec "$@"
