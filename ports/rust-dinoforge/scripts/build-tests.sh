#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"
TESTS_DIR="${PORT_ROOT}/tests"
OUT_BASE="${REPO_ROOT}/target/rust-dinoforge-tests"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang++" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
CLANGXX_BIN="${LLVM_BIN}/clang++"
READELF_BIN="${LLVM_BIN}/llvm-readelf"
LD_LLD_BIN="${DINOFORGE_LD_LLD:-/opt/homebrew/bin/ld.lld}"

"${SCRIPT_DIR}/prepare-sysroot.sh"

DINO_SYSROOT="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
VENDOR_DIR="${DINO_SYSROOT}/lib/rustlib/src/rust/library/vendor"

build_arch() {
    local arch="$1"
    local target="${arch}-unknown-dinoforge"
    local target_json="${PORT_ROOT}/targets/${target}.json"
    local c_sysroot="${REPO_ROOT}/runtime/sdk/sysroot/${arch}"
    local c_inc="${c_sysroot}/include"
    local c_lib="${c_sysroot}/lib"
    local out_dir="${OUT_BASE}/${arch}"

    rm -rf "${out_dir}"
    mkdir -p "${out_dir}/bin"

    # 1. Build rust_std_smoke (panic=unwind) via -Z build-std=std,panic_unwind
    local smoke_work="${out_dir}/smoke_work"
    mkdir -p "${smoke_work}/.cargo"
    cp -R "${TESTS_DIR}/std_smoke/." "${smoke_work}/"
    cat > "${smoke_work}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${VENDOR_DIR}"
EOF

    echo "[rust-tests:${arch}] Building rust_std_smoke (-Z build-std=std,panic_unwind)..."
    (
        cd "${smoke_work}"
        RUSTC="${PORT_ROOT}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=unwind" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=std,panic_unwind \
            -Z build-std-features=panic-unwind \
            --release
    )
    cp "${smoke_work}/target/${target}/release/rust_std_smoke" "${out_dir}/bin/rust_std_smoke"

    # Also verify panic=abort builds cleanly
    echo "[rust-tests:${arch}] Building rust_std_smoke (-Z build-std=std,panic_abort)..."
    local smoke_abort_work="${out_dir}/smoke_abort_work"
    mkdir -p "${smoke_abort_work}/.cargo"
    cp -R "${TESTS_DIR}/std_smoke/." "${smoke_abort_work}/"
    cp "${smoke_work}/.cargo/config.toml" "${smoke_abort_work}/.cargo/config.toml"
    (
        cd "${smoke_abort_work}"
        RUSTC="${PORT_ROOT}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=abort" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=std,panic_abort \
            --release
    )
    cp "${smoke_abort_work}/target/${target}/release/rust_std_smoke" "${out_dir}/bin/rust_std_smoke_abort"

    # 2. Verify libc epoll_event uniform 16-byte layout via patched libc crate
    local libc_check="${out_dir}/libc_abi_check"
    mkdir -p "${libc_check}/src" "${libc_check}/.cargo"
    cp "${smoke_work}/.cargo/config.toml" "${libc_check}/.cargo/config.toml"
    cat > "${libc_check}/Cargo.toml" <<EOF
[package]
name = "libc_abi_check"
version = "0.1.0"
edition = "2024"

[dependencies]
libc = { path = "${REPO_ROOT}/target/rust-dinoforge-libc" }

[workspace]
EOF
    cat > "${libc_check}/src/main.rs" <<'EOF'
const _: () = {
    assert!(core::mem::size_of::<libc::epoll_event>() == 16);
    assert!(core::mem::offset_of!(libc::epoll_event, events) == 0);
    assert!(core::mem::offset_of!(libc::epoll_event, u64) == 8);
};
fn main() {
    let mut ev: libc::epoll_event = unsafe { core::mem::zeroed() };
    ev.events = libc::EPOLLIN as u32;
    ev.u64 = 0x1122_3344_5566_7788;
    assert_eq!(ev.events, 1);
    assert_eq!(ev.u64, 0x1122_3344_5566_7788);
}
EOF
    (
        cd "${libc_check}"
        RUSTC="${PORT_ROOT}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=abort" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=std,panic_abort \
            --release
    )

    # 3. Build Rust std staticlib + link with C++23 clang++ object
    local ffi_work="${out_dir}/ffi_work"
    mkdir -p "${ffi_work}/.cargo"
    cp -R "${TESTS_DIR}/ffi_cpp_staticlib/." "${ffi_work}/"
    cp "${smoke_work}/.cargo/config.toml" "${ffi_work}/.cargo/config.toml"
    echo "[rust-tests:${arch}] Building Rust std staticlib + C++23 clang++ link..."
    (
        cd "${ffi_work}"
        RUSTC="${PORT_ROOT}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=abort" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${PORT_ROOT}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=std,panic_abort \
            --release
    )

    local clang_target="${arch}-unknown-linux-musl"
    "${CLANGXX_BIN}" \
        "--target=${clang_target}" \
        -std=c++23 -O2 -fPIC -ftls-model=initial-exec -Wall -Wextra -Werror \
        -nostdinc++ -nostdinc \
        -isystem "${c_inc}/c++/v1" \
        -isystem "${c_inc}" \
        -D_LIBCPP_HAS_MUSL_LIBC \
        -c "${ffi_work}/cpp_main.cpp" \
        -o "${ffi_work}/cpp_main.o"

    "${CLANGXX_BIN}" \
        "--target=${clang_target}" \
        "--ld-path=${LD_LLD_BIN}" \
        -nostdlib -pie \
        -Wl,--dynamic-linker=/lib/ld-dino.so \
        -Wl,--hash-style=gnu \
        -Wl,--pack-dyn-relocs=relr \
        -Wl,--eh-frame-hdr \
        -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 \
        -Wl,-rpath,/lib \
        "${c_lib}/crti.o" "${c_lib}/Scrt1.o" "${c_lib}/crtbeginS.o" \
        "${ffi_work}/cpp_main.o" \
        "${ffi_work}/target/${target}/release/libffi_cpp_staticlib.a" \
        "${c_lib}/libc++.so.1" "${c_lib}/libc++abi.so.1" "${c_lib}/libunwind.so.1" \
        "${c_lib}/libc.so" "${c_lib}/ld-dino.so" "${c_lib}/libclang_rt.builtins.a" \
        "${c_lib}/crtendS.o" "${c_lib}/crtn.o" \
        -o "${out_dir}/bin/rust_cpp_ffi"

    "${READELF_BIN}" -l -d "${out_dir}/bin/rust_std_smoke" | grep -E "INTERP|Requesting|NEEDED|RELR|GNU_HASH|RELRO"
    "${READELF_BIN}" -l -d "${out_dir}/bin/rust_cpp_ffi" | grep -E "INTERP|Requesting|NEEDED|RELR|GNU_HASH|RELRO"

    # Stage into target/forge/qemu-<arch>/rootfs/ if built
    local rootfs="${REPO_ROOT}/target/forge/qemu-${arch}/rootfs"
    if [[ -d "${rootfs}" ]]; then
        mkdir -p "${rootfs}/bin" "${rootfs}/lib"
        for libname in ld-dino.so libc.so libunwind.so.1 libc++abi.so.1 libc++.so.1; do
            if [[ -f "${c_lib}/${libname}" ]]; then
                cp "${c_lib}/${libname}" "${rootfs}/lib/${libname}"
            fi
        done
        cp "${out_dir}/bin/rust_std_smoke" "${rootfs}/bin/rust_std_smoke"
        cp "${out_dir}/bin/rust_std_smoke_abort" "${rootfs}/bin/rust_std_smoke_abort"
        cp "${out_dir}/bin/rust_cpp_ffi" "${rootfs}/bin/rust_cpp_ffi"
        echo "[rust-tests:${arch}] Staged binaries into ${rootfs}/bin/"
    fi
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
