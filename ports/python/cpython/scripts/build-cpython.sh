#!/usr/bin/env bash
set -euo pipefail

# Cross-compile CPython 3.13 + dinoforge.loom native bridge + C++20 FFI test
# for DinoForgeOS (aarch64-unknown-dinoforge and x86_64-unknown-dinoforge).
#
# Usage:
#   ./ports/python/cpython/scripts/build-cpython.sh [aarch64|x86_64|all]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CPYTHON_PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PORT_ROOT="$(cd "${CPYTHON_PORT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PORT_ROOT}/../.." && pwd)"

UPSTREAM_CPYTHON="${DINOFORGE_UPSTREAM:-${HOME}/src}/cpython"
SYSROOT_BASE="${REPO_ROOT}/runtime/sdk/sysroot"
WORK_BASE="${REPO_ROOT}/target/b2u4b-work"
OUT_BASE="${PORT_ROOT}/out"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
AR_BIN="${LLVM_BIN}/llvm-ar"
RANLIB_BIN="${LLVM_BIN}/llvm-ranlib"
READELF_BIN="${LLVM_BIN}/llvm-readelf"
STRIP_BIN="${LLVM_BIN}/llvm-strip"

BUILD_PYTHON="${DINOFORGE_BUILD_PYTHON:-/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13}"
if [[ ! -x "${BUILD_PYTHON}" ]]; then
    BUILD_PYTHON="$(command -v python3.13 || command -v python3)"
fi

if [[ ! -d "${UPSTREAM_CPYTHON}/Python" ]]; then
    echo "ERROR: Upstream CPython 3.13 checkout not found at ${UPSTREAM_CPYTHON}" >&2
    exit 1
fi

NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

build_loom_py() {
    local arch="$1"
    local out_lib="${OUT_BASE}/${arch}/lib"
    local out_bin="${OUT_BASE}/${arch}/bin"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local loom_work="${WORK_BASE}/loom-py"
    local target_json="${REPO_ROOT}/ports/rust-dinoforge/targets/${arch}-unknown-dinoforge.json"
    local target_name="${arch}-unknown-dinoforge"

    mkdir -p "${loom_work}/.cargo" "${out_lib}" "${out_bin}"
    rsync -a --delete --exclude='target' --exclude='.cargo' "${PORT_ROOT}/dinoforge-loom-py/" "${loom_work}/"

    local dino_rust_sysroot="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
    if [[ ! -d "${dino_rust_sysroot}/lib/rustlib/src/rust/library/std/src/sys/pal/dinoforge" ]]; then
        "${REPO_ROOT}/ports/rust-dinoforge/scripts/prepare-sysroot.sh"
    fi
    local vendor_dir="${dino_rust_sysroot}/lib/rustlib/src/rust/library/vendor"
    cat > "${loom_work}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${vendor_dir}"
EOF

    echo "[python:${arch}] Cross-compiling dinoforge-loom-py (staticlib + cdylib)..."
    (
        cd "${loom_work}"
        DINOFORGE_ARCH="${arch}" \
        DINOFORGE_C_SYSROOT="${sysroot}" \
        RUSTC="${REPO_ROOT}/ports/rust-dinoforge/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=abort -C link-arg=-soname -C link-arg=libdinoforge_loom_py.so" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${REPO_ROOT}/ports/rust-dinoforge/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${REPO_ROOT}/ports/rust-dinoforge/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --no-default-features \
            --features libc-runtime \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=core,alloc \
            -Z build-std-features=compiler-builtins-mem \
            --release \
            --target-dir "${WORK_BASE}/loom-py-target"
    )

    local rel_dir="${WORK_BASE}/loom-py-target/${target_name}/release"
    cp "${rel_dir}/libdinoforge_loom_py.a" "${out_lib}/libdinoforge_loom_py.a"
    cp "${rel_dir}/libdinoforge_loom_py.so" "${out_lib}/libdinoforge_loom_py.so"
    chmod 0755 "${out_lib}/libdinoforge_loom_py.so"

    echo "[python:${arch}] Compiling C++20 test_python_ffi against libdinoforge_loom_py.a..."
    DINOFORGE_ARCH="${arch}" DINOFORGE_SYSROOT="${sysroot}" \
    "${SCRIPT_DIR}/df-cxx" -std=c++20 -Wall -Wextra -Werror \
        -I"${PORT_ROOT}/dinoforge-loom-py/include" \
        "${PORT_ROOT}/tests/test_python_ffi.cpp" \
        "${out_lib}/libdinoforge_loom_py.a" \
        -o "${out_bin}/test_python_ffi"
    chmod 0755 "${out_bin}/test_python_ffi"
}

package_stdlib_zip() {
    local stage_lib="$1"
    local zip_out="$2"
    local work_zip="${WORK_BASE}/zip-staging-$(basename "$(dirname "${zip_out}")")"

    rm -rf "${work_zip}"
    mkdir -p "${work_zip}"
    rsync -a \
        --exclude='__pycache__' \
        --exclude='test' \
        --exclude='tests' \
        --exclude='idlelib' \
        --exclude='tkinter' \
        --exclude='turtledemo' \
        --exclude='ensurepip' \
        --exclude='pydoc_data' \
        --exclude='lib-dynload' \
        --exclude='config-3.13*' \
        --exclude='*.a' \
        --exclude='*.so' \
        --exclude='site-packages' \
        "${stage_lib}/python3.13/" "${work_zip}/"

    # Ensure dinoforge package is present from ports/python/pypkg
    mkdir -p "${work_zip}/dinoforge"
    cp "${PORT_ROOT}/pypkg/dinoforge/"*.py "${work_zip}/dinoforge/"

    # Sanitize build-host paths from _sysconfigdata before compiling .pyc
    "${BUILD_PYTHON}" - "${work_zip}" "${REPO_ROOT}" "${HOME}" <<'PYEOF'
import glob
import os
import sys

work_dir, repo_root, home_dir = sys.argv[1], sys.argv[2], sys.argv[3]
for path in glob.glob(os.path.join(work_dir, "_sysconfigdata*.py")):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    text = text.replace(repo_root, "/sdk")
    if home_dir:
        text = text.replace(home_dir, "/users/admin")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
PYEOF

    # Compile .py -> .pyc with build python 3.13 and pack ZIP_STORED (zero zlib needed!)
    "${BUILD_PYTHON}" - "${work_zip}" "${zip_out}" <<'PYEOF'
import compileall
import os
import sys
import zipfile

src_dir = sys.argv[1]
zip_path = sys.argv[2]

compileall.compile_dir(src_dir, ddir="/lib/python3.13", quiet=1, force=True, legacy=True)

with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zf:
    for root, _dirs, files in os.walk(src_dir):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src_dir)
            if name.endswith(".pyc"):
                zf.write(full, rel)
            elif name.startswith("_sysconfigdata") and name.endswith(".py"):
                zf.write(full, rel)
PYEOF
}

build_cpython_arch() {
    local arch="$1"
    local target_triple="${arch}-unknown-dinoforge"
    local sysroot="${SYSROOT_BASE}/${arch}"
    local src_dir="${WORK_BASE}/cpython-src-${arch}"
    local bld_dir="${WORK_BASE}/cpython-build-${arch}"
    local stage_dir="${WORK_BASE}/cpython-stage-${arch}"
    local out_arch="${OUT_BASE}/${arch}"
    local out_bin="${out_arch}/bin"
    local out_lib="${out_arch}/lib"
    local out_dynload="${out_lib}/python3.13/lib-dynload"

    build_loom_py "${arch}"

    echo "[python:${arch}] Preparing isolated CPython 3.13 source at ${src_dir}..."
    rm -rf "${src_dir}" "${bld_dir}" "${stage_dir}"
    mkdir -p "${src_dir}" "${bld_dir}" "${stage_dir}" "${out_bin}" "${out_dynload}"
    rsync -a --exclude='.git' "${UPSTREAM_CPYTHON}/" "${src_dir}/"

    "${SCRIPT_DIR}/apply-to-cpython.sh" "${src_dir}" --arch "${arch}"
    (
        cd "${src_dir}"
        autoconf -f
    )

    local build_triple
    build_triple="$("${src_dir}/config.guess")"

    echo "[python:${arch}] Configuring CPython 3.13 (--host=${target_triple}, --build=${build_triple})..."
    (
        cd "${bld_dir}"
        export DINOFORGE_ARCH="${arch}"
        export DINOFORGE_SYSROOT="${sysroot}"
        export CONFIG_SITE="${SCRIPT_DIR}/config.site-dinoforge"
        export CC="${SCRIPT_DIR}/df-cc"
        export CXX="${SCRIPT_DIR}/df-cxx"
        export AR="${AR_BIN}"
        export RANLIB="${RANLIB_BIN}"
        export READELF="${READELF_BIN}"
        export PKG_CONFIG="/usr/bin/false"
        export PKG_CONFIG_LIBDIR="${sysroot}/lib/pkgconfig"
        export PKG_CONFIG_PATH=""
        "${src_dir}/configure" \
            --host="${target_triple}" \
            --build="${build_triple}" \
            --prefix=/ \
            --with-platlibdir=lib \
            --with-build-python="${BUILD_PYTHON}" \
            --without-ensurepip \
            --disable-test-modules
    )

    echo "[python:${arch}] Building CPython 3.13 (-j${NCPU})..."
    (
        cd "${bld_dir}"
        export DINOFORGE_ARCH="${arch}"
        export DINOFORGE_SYSROOT="${sysroot}"
        make -j"${NCPU}"
        make install DESTDIR="${stage_dir}"
    )

    local ext_suffix
    ext_suffix="$(grep -E '^EXT_SUFFIX=' "${bld_dir}/Makefile" | head -n1 | cut -d= -f2- | tr -d '[:space:]')"
    if [[ -z "${ext_suffix}" ]]; then
        ext_suffix=".cpython-313-${arch}-dinoforge.so"
    fi
    echo "[python:${arch}] Building native C-extension _dinoforge_loom${ext_suffix}..."
    DINOFORGE_ARCH="${arch}" DINOFORGE_SYSROOT="${sysroot}" \
    "${SCRIPT_DIR}/df-cc" -shared -Wall -Wextra -Werror \
        -I"${bld_dir}" \
        -I"${src_dir}/Include" \
        -I"${PORT_ROOT}/dinoforge-loom-py/include" \
        -Wl,-soname,"_dinoforge_loom${ext_suffix}" \
        "${CPYTHON_PORT_DIR}/modules/_dinoforge_loom.c" \
        "${out_lib}/libdinoforge_loom_py.so" \
        -o "${out_dynload}/_dinoforge_loom${ext_suffix}"

    # Stage python3 binary and compiled extension .so modules
    cp "${stage_dir}/bin/python3.13" "${out_bin}/python3"
    chmod 0755 "${out_bin}/python3"
    if [[ -x "${STRIP_BIN}" ]]; then
        "${STRIP_BIN}" --strip-debug "${out_bin}/python3"
    fi

    if [[ -d "${stage_dir}/lib/python3.13/lib-dynload" ]]; then
        cp "${stage_dir}/lib/python3.13/lib-dynload/"*.so "${out_dynload}/" 2>/dev/null || true
    fi

    echo "[python:${arch}] Packaging compact ZIP_STORED stdlib -> ${out_lib}/python313.zip..."
    package_stdlib_zip "${stage_dir}/lib" "${out_lib}/python313.zip"

    echo "[python:${arch}] ELF & dynamic audit:"
    "${READELF_BIN}" -h -l -d "${out_bin}/python3" | grep -E "Machine:|INTERP|Requesting|NEEDED|GNU_RELRO|GNU_HASH|RELR"
    "${READELF_BIN}" -h -l -d "${out_dynload}/_dinoforge_loom${ext_suffix}" | grep -E "Machine:|SONAME|NEEDED|GNU_RELRO|GNU_HASH|RELR"
    echo "[python:${arch}] Done! Outputs staged in ${out_arch}"
    ls -lh "${out_bin}/python3" "${out_bin}/test_python_ffi" "${out_lib}/libdinoforge_loom_py.so" "${out_lib}/python313.zip"
}

ARCH_ARG="${1:-all}"
case "${ARCH_ARG}" in
    aarch64|x86_64)
        build_cpython_arch "${ARCH_ARG}"
        ;;
    all)
        build_cpython_arch aarch64
        build_cpython_arch x86_64
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|all]" >&2
        exit 1
        ;;
esac
