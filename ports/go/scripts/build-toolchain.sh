#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${PORT_DIR}/../.." && pwd)"
GO_DIR="${PORT_DIR}/go"
BOOTSTRAP="${GOROOT_BOOTSTRAP:-${ROOT_DIR}/target/3fu3-work/go-bootstrap}"

if [[ ! -x "${BOOTSTRAP}/bin/go" ]]; then
  echo "Missing Go bootstrap toolchain at ${BOOTSTRAP}/bin/go" >&2
  exit 1
fi

chmod +x "${SCRIPT_DIR}/df-go-cc-aarch64" "${SCRIPT_DIR}/df-go-cc-x86_64"

export GOROOT_BOOTSTRAP="${BOOTSTRAP}"
unset GOROOT || true

echo "==> Building DinoForgeOS Go toolchain (cmd/compile, cmd/link, cmd/go, ...)..."
(
  cd "${GO_DIR}/src"
  ./make.bash
)

GO_BIN="${GO_DIR}/bin/go"
echo "==> Verifying host Go toolchain: $(${GO_BIN} version)"

echo "==> Prebuilding pure-Go stdlib for dinoforge/arm64 and dinoforge/amd64..."
GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=0 "${GO_BIN}" install std
GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=0 "${GO_BIN}" install std

echo "==> Prebuilding cgo stdlib for dinoforge/arm64 and dinoforge/amd64..."
GOOS=dinoforge GOARCH=arm64 CGO_ENABLED=1 CC="${SCRIPT_DIR}/df-go-cc-aarch64" "${GO_BIN}" install std
GOOS=dinoforge GOARCH=amd64 CGO_ENABLED=1 CC="${SCRIPT_DIR}/df-go-cc-x86_64" "${GO_BIN}" install std

echo "==> DinoForgeOS Go toolchain build complete!"
