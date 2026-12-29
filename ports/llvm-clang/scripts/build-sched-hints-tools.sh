#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

OUT_DIR="${DINOFORGE_SCHED_OUT_DIR:-${REPO_ROOT}/target/36u5-work}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        *)
            echo "Usage: $0 [--out-dir <dir>]" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${OUT_DIR}/plugins" "${OUT_DIR}/bin"

PASS_SRC="${PORT_ROOT}/passes/DinoForgeSchedHints.cpp"
FINALIZE_SRC="${PORT_ROOT}/tools/dinoforge-sched-finalize.cpp"

HOST_CXX="${CXX:-clang++}"
"${HOST_CXX}" -std=c++20 -O2 -Wall -Wextra -Werror \
    "${FINALIZE_SRC}" -o "${OUT_DIR}/bin/dinoforge-sched-finalize"

LLVM21_BIN="${DINOFORGE_LLVM21_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ -x "${LLVM21_BIN}/clang++" && -x "${LLVM21_BIN}/llvm-config" ]]; then
    "${LLVM21_BIN}/clang++" -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -Werror \
        -DDF_BUILD_PASS_PLUGIN -fPIC -shared \
        $("${LLVM21_BIN}/llvm-config" --cxxflags) \
        "${PASS_SRC}" -Wl,-undefined,dynamic_lookup \
        -o "${OUT_DIR}/plugins/libDinoForgeSchedHints-llvm21.dylib"
fi

LLVM23_BIN="${DINOFORGE_LLVM23_BIN:-/opt/homebrew/opt/llvm@23/bin}"
if [[ -x "${LLVM23_BIN}/clang++" && -x "${LLVM23_BIN}/llvm-config" ]]; then
    "${LLVM23_BIN}/clang++" -std=c++17 -O2 -fno-rtti -Wall -Wextra -Wno-unused-parameter -Werror \
        -DDF_BUILD_PASS_PLUGIN -fPIC -shared \
        $("${LLVM23_BIN}/llvm-config" --cxxflags) \
        "${PASS_SRC}" -Wl,-undefined,dynamic_lookup \
        -o "${OUT_DIR}/plugins/libDinoForgeSchedHints-llvm23.dylib"
fi

echo "[sched-hints-tools] Built into ${OUT_DIR}:"
ls -lh "${OUT_DIR}/bin/dinoforge-sched-finalize" "${OUT_DIR}/plugins/"
