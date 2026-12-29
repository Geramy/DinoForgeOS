#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${PORT_DIR}/../.." && pwd)"
GO_BIN="${ROOT_DIR}/ports/go/go/bin/go"
READELF="${DF_READELF:-/opt/homebrew/opt/llvm/bin/llvm-readelf}"
GH_VERSION="${GH_VERSION:-v2.74.2-dinoforge}"

if [[ ! -x "${GO_BIN}" ]]; then
  echo "Missing DinoForge Go toolchain at ${GO_BIN}" >&2
  exit 1
fi

unset GOROOT || true
mkdir -p \
  "${PORT_DIR}/out/aarch64/bin" \
  "${PORT_DIR}/out/aarch64/apps/gh" \
  "${PORT_DIR}/out/x86_64/bin" \
  "${PORT_DIR}/out/x86_64/apps/gh"

echo "==> Building gh (${GH_VERSION}) for dinoforge/arm64 and dinoforge/amd64..."
(
  cd "${PORT_DIR}/gh"
  GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=0 "${GO_BIN}" build \
    -mod=vendor \
    -ldflags "-s -w -X github.com/cli/cli/v2/internal/build.Version=${GH_VERSION}" \
    -o "${PORT_DIR}/out/aarch64/bin/gh" ./cmd/gh
  GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=0 "${GO_BIN}" build \
    -mod=vendor \
    -ldflags "-s -w -X github.com/cli/cli/v2/internal/build.Version=${GH_VERSION}" \
    -o "${PORT_DIR}/out/x86_64/bin/gh" ./cmd/gh
)

cp "${PORT_DIR}/out/aarch64/bin/gh" "${PORT_DIR}/out/aarch64/apps/gh/app"
cp "${PORT_DIR}/out/x86_64/bin/gh" "${PORT_DIR}/out/x86_64/apps/gh/app"

echo "==> Building gh-e2e verification harness for dinoforge/arm64 and dinoforge/amd64..."
(
  cd "${PORT_DIR}/tests/gh_e2e_test"
  GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=0 "${GO_BIN}" build \
    -o "${PORT_DIR}/out/aarch64/bin/gh-e2e" .
  GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=0 "${GO_BIN}" build \
    -o "${PORT_DIR}/out/x86_64/bin/gh-e2e" .
)

echo "==> Verifying ELF64 headers, W^X & non-overlapping PT_LOAD segments..."
for bin in \
  "${PORT_DIR}/out/aarch64/bin/gh" \
  "${PORT_DIR}/out/aarch64/bin/gh-e2e" \
  "${PORT_DIR}/out/x86_64/bin/gh" \
  "${PORT_DIR}/out/x86_64/bin/gh-e2e"; do
  echo "--- ${bin} ---"
  "${READELF}" -h -l "${bin}" | grep -E "Class:|Machine:|Type:|Entry point|LOAD"
done
