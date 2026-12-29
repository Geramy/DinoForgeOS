#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
GO_BIN="${PORT_DIR}/go/bin/go"
READELF="${DF_READELF:-/opt/homebrew/opt/llvm/bin/llvm-readelf}"

if [[ ! -x "${GO_BIN}" ]]; then
  echo "Missing ${GO_BIN}; run build-toolchain.sh first." >&2
  exit 1
fi

unset GOROOT || true
mkdir -p "${PORT_DIR}/out/aarch64" "${PORT_DIR}/out/x86_64"

echo "==> Building pure-Go smoke binaries (CGO_ENABLED=0)..."
(
  cd "${PORT_DIR}/tests/go_smoke"
  GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=0 "${GO_BIN}" build -o "${PORT_DIR}/out/aarch64/go-smoke" .
  GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=0 "${GO_BIN}" build -o "${PORT_DIR}/out/x86_64/go-smoke" .
)

echo "==> Building cgo smoke binaries (CGO_ENABLED=1)..."
(
  cd "${PORT_DIR}/tests/go_cgo_smoke"
  GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=1 CC="${SCRIPT_DIR}/df-go-cc-aarch64" "${GO_BIN}" build -o "${PORT_DIR}/out/aarch64/go-cgo-smoke" .
  GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=1 CC="${SCRIPT_DIR}/df-go-cc-x86_64" "${GO_BIN}" build -o "${PORT_DIR}/out/x86_64/go-cgo-smoke" .
)

echo "==> Verifying ELF64 headers, segments & dynamic linking via llvm-readelf..."
for bin in \
  "${PORT_DIR}/out/aarch64/go-smoke" \
  "${PORT_DIR}/out/x86_64/go-smoke" \
  "${PORT_DIR}/out/aarch64/go-cgo-smoke" \
  "${PORT_DIR}/out/x86_64/go-cgo-smoke"; do
  echo "--- ${bin} ---"
  "${READELF}" -h -l "${bin}" | grep -E "Class:|Machine:|Type:|Entry point|INTERP|LOAD|Requesting program interpreter"
  if [[ "${bin}" == *cgo-smoke ]]; then
    "${READELF}" -d "${bin}" | grep -E "NEEDED|RELR|GNU_HASH|FLAGS"
  fi
done
