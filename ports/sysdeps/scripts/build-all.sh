#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH_ARG="${1:-all}"

"${SCRIPT_DIR}/build-zlib.sh" "${ARCH_ARG}"
"${SCRIPT_DIR}/build-expat.sh" "${ARCH_ARG}"
"${SCRIPT_DIR}/build-pcre2.sh" "${ARCH_ARG}"
"${SCRIPT_DIR}/build-curl.sh" "${ARCH_ARG}"
