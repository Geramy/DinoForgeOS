#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
SYSROOT_DIR="${REPO_ROOT}/runtime/sdk/sysroot"
LD_SCRIPT="${REPO_ROOT}/runtime/ld-dino/ld-dino.ld"
MANIFEST="${REPO_ROOT}/runtime/ld-dino/Cargo.toml"

build_arch() {
    local arch="$1"
    local rust_target="${arch}-unknown-none"
    local out_dir="${SYSROOT_DIR}/${arch}/lib"
    local out_so="${out_dir}/ld-dino.so"

    mkdir -p "${out_dir}"

    echo "[ld-dino] Building ${rust_target} -> ${out_so}"
    RUSTFLAGS="-C relocation-model=pic \
-C link-arg=--no-pie \
-C link-arg=-T${LD_SCRIPT} \
-C link-arg=-shared \
-C link-arg=-Bsymbolic \
-C link-arg=--export-dynamic \
-C link-arg=--pack-dyn-relocs=relr \
-C link-arg=--hash-style=gnu \
-C link-arg=-zrelro \
-C link-arg=-znow \
-C link-arg=-zmax-page-size=4096 \
-C link-arg=-soname=ld-dino.so" \
    cargo +nightly build \
        --manifest-path "${MANIFEST}" \
        --target-dir "${REPO_ROOT}/target/ld-dino" \
        --bin ld-dino \
        --release \
        --target "${rust_target}" \
        -Z build-std=core,alloc \
        -Z build-std-features=compiler-builtins-mem

    cp "${REPO_ROOT}/target/ld-dino/${rust_target}/release/ld-dino" "${out_so}"
    chmod 0755 "${out_so}"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64)
        build_arch "${ARCH_ARG}"
        ;;
    all)
        build_arch aarch64
        build_arch x86_64
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|all]" >&2
        exit 1
        ;;
esac
