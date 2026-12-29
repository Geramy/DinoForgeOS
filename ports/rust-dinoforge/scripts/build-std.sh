#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <aarch64|x86_64|all> [panic_abort|panic_unwind]" >&2
    exit 1
fi

ARCH_ARG="$1"
PANIC_CRATE="${2:-panic_abort}"

"${SCRIPT_DIR}/prepare-sysroot.sh"

build_one() {
    local arch="$1"
    local target="${arch}-unknown-dinoforge"
    local target_json="${PORT_ROOT}/targets/${target}.json"
    local work_dir="${REPO_ROOT}/target/rust-std-build/${arch}-${PANIC_CRATE}"
    local dino_sysroot="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
    local vendor_dir="${dino_sysroot}/lib/rustlib/src/rust/library/vendor"

    rm -rf "${work_dir}"
    mkdir -p "${work_dir}/src" "${work_dir}/.cargo"
    cat > "${work_dir}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${vendor_dir}"
EOF
    cat > "${work_dir}/Cargo.toml" <<EOF
[package]
name = "dinoforge-std-probe"
version = "0.1.0"
edition = "2024"

[lib]
path = "src/lib.rs"
crate-type = ["rlib"]

[workspace]
EOF
    cat > "${work_dir}/src/lib.rs" <<EOF
pub fn probe_std_linked() -> usize {
    let v = vec![1usize, 2, 3];
    v.iter().sum()
}
EOF

    local panic_flag="-Cpanic=abort"
    local std_feat_args=()
    if [[ "${PANIC_CRATE}" == "panic_unwind" ]]; then
        panic_flag="-Cpanic=unwind"
        std_feat_args=(-Z "build-std-features=panic-unwind")
    fi

    echo "[build-std] Building -Z build-std=std,${PANIC_CRATE} for ${target}..."
    (
        cd "${work_dir}"
        RUSTC="${PORT_ROOT}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings ${panic_flag}" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z "build-std=std,${PANIC_CRATE}" \
            "${std_feat_args[@]}" \
            --release
    )
    echo "[build-std] Built ${target} (${PANIC_CRATE}) cleanly!"
}

case "${ARCH_ARG}" in
    aarch64|x86_64)
        build_one "${ARCH_ARG}"
        ;;
    all)
        build_one aarch64
        build_one x86_64
        ;;
    *)
        echo "Unsupported arch: ${ARCH_ARG}" >&2
        exit 1
        ;;
esac
