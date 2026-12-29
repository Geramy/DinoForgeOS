#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BENCH_DIR="${REPO_ROOT}/benchmarks"
OUT_BASE="${REPO_ROOT}/target/bench-build"

LLVM_BIN="${DINOFORGE_LLVM_BIN:-/opt/homebrew/opt/llvm@21/bin}"
if [[ ! -x "${LLVM_BIN}/clang++" ]]; then
    LLVM_BIN="/opt/homebrew/opt/llvm/bin"
fi
READELF_BIN="${LLVM_BIN}/llvm-readelf"
CXX_DRIVER_AARCH64="${REPO_ROOT}/ports/firefox/scripts/dinoforge-cxx-aarch64"
CXX_DRIVER_X86_64="${REPO_ROOT}/ports/firefox/scripts/dinoforge-cxx-x86_64"

build_dinoforge_cpp() {
    local arch="$1"
    local driver=""
    local extra_flags=""
    case "${arch}" in
        aarch64)
            driver="${CXX_DRIVER_AARCH64}"
            extra_flags="-ftls-model=initial-exec"
            ;;
        x86_64)
            driver="${CXX_DRIVER_X86_64}"
            extra_flags=""
            ;;
        *)
            echo "Unsupported arch: ${arch}" >&2
            exit 1
            ;;
    esac

    local out_dir="${OUT_BASE}/${arch}/bin"
    mkdir -p "${out_dir}"
    local out_bin="${out_dir}/dino_bench"

    echo "[bench:${arch}] Cross-compiling C++20 /bin/dino_bench -> ${out_bin}"
    "${driver}" \
        -std=c++20 -O2 -Wall -Wextra -Werror \
        -I"${BENCH_DIR}/src" \
        -isystem "${REPO_ROOT}/runtime/sdk/cpp/include" \
        ${extra_flags} \
        "${BENCH_DIR}/src/dino_bench.cpp" \
        -o "${out_bin}"

    echo "[bench:${arch}] ELF verification (${out_bin}):"
    "${READELF_BIN}" -h -l -d "${out_bin}" | grep -E "Machine:|INTERP|Requesting|NEEDED|RELR|GNU_HASH|RELRO"
    ls -lh "${out_bin}"

    local sched_bin="${out_dir}/dino_sched_bench"
    local sched_clang="${REPO_ROOT}/target/36u5-work/host-llvm-build/bin/clang++"
    local sched_lld="${REPO_ROOT}/target/36u5-work/host-llvm-build/bin/ld.lld"
    local sysroot="${REPO_ROOT}/runtime/sdk/sysroot/${arch}"
    local obj_dir="${OUT_BASE}/${arch}/sched_objs"
    mkdir -p "${obj_dir}"

    if [[ -x "${sched_clang}" && -x "${sched_lld}" ]]; then
        local sched_res
        sched_res="$("${sched_clang}" -print-resource-dir)"
        local common_flags=(
            "--target=${arch}-unknown-linux-musl"
            -U__linux__ -U__linux -Ulinux
            -D__dinoforge__ -D__DINOFORGE_OS__
            -fPIC
            -std=c++23 -O2 -Wall -Wextra -Werror
            -nostdinc -nostdinc++
            -isystem "${sysroot}/include/c++/v1"
            -isystem "${sched_res}/include"
            -isystem "${sysroot}/include"
            -I"${BENCH_DIR}/src"
            -isystem "${REPO_ROOT}/runtime/sdk/cpp/include"
        )
        echo "[bench:${arch}] Cross-compiling C++23 /bin/dino_sched_bench (-fdinoforge-sched-hints + isolated adversarial TU)..."
        "${sched_clang}" "${common_flags[@]}" -c "${BENCH_DIR}/src/sched_adversarial.cpp" -o "${obj_dir}/sched_adversarial.o"
        "${sched_clang}" "${common_flags[@]}" -fdinoforge-sched-hints -DDF_HAS_SCHED_HINTS=1 -ftls-model=initial-exec -c "${BENCH_DIR}/src/dino_sched_bench.cpp" -o "${obj_dir}/dino_sched_bench.o"
        "${sched_clang}" \
            "--target=${arch}-unknown-linux-musl" \
            --sysroot="${sysroot}" \
            -nostdlib \
            -pie \
            "--ld-path=${sched_lld}" \
            -Wl,--dynamic-linker=/lib/ld-dino.so \
            -Wl,--hash-style=gnu \
            -Wl,--pack-dyn-relocs=relr \
            -Wl,-z,relro \
            -Wl,-z,now \
            -Wl,-z,noexecstack \
            -Wl,-z,max-page-size=4096 \
            -Wl,-rpath,/apps/firefox:/lib \
            -L"${sysroot}/lib" \
            "${sysroot}/lib/crti.o" \
            "${sysroot}/lib/crtbeginS.o" \
            "${sysroot}/lib/Scrt1.o" \
            "${obj_dir}/sched_adversarial.o" \
            "${obj_dir}/dino_sched_bench.o" \
            -lc++ -lc++abi -lunwind \
            "${sysroot}/lib/libc.so" \
            "${sysroot}/lib/ld-dino.so" \
            "${sysroot}/lib/libclang_rt.builtins.a" \
            "${sysroot}/lib/crtendS.o" \
            "${sysroot}/lib/crtn.o" \
            -o "${sched_bin}"
    else
        echo "[bench:${arch}] Patched 36u.5 clang++ not found; compiling /bin/dino_sched_bench via ${driver}..."
        "${driver}" \
            -std=c++23 -O2 -Wall -Wextra -Werror \
            -I"${BENCH_DIR}/src" \
            -isystem "${REPO_ROOT}/runtime/sdk/cpp/include" \
            ${extra_flags} \
            "${BENCH_DIR}/src/sched_adversarial.cpp" \
            "${BENCH_DIR}/src/dino_sched_bench.cpp" \
            -o "${sched_bin}"
    fi
    echo "[bench:${arch}] ELF & .dinoforge.sched verification (${sched_bin}):"
    "${READELF_BIN}" -h -S "${sched_bin}" | grep -E "Machine:|dinoforge\.sched" || true
    ls -lh "${sched_bin}"
}

build_dinoforge_rust() {
    local arch="$1"
    local rust_port="${REPO_ROOT}/ports/rust-dinoforge"
    local rust_sysroot="${DINOFORGE_RUST_SYSROOT:-${REPO_ROOT}/target/rust-dinoforge-sysroot}"
    local vendor_dir="${rust_sysroot}/lib/rustlib/src/rust/library/vendor"
    local target_json="${rust_port}/targets/${arch}-unknown-dinoforge.json"

    if [[ ! -d "${vendor_dir}" || ! -f "${target_json}" ]]; then
        echo "[bench:${arch}] Skipping Rust std dino_bench_rs (rust-dinoforge-sysroot not staged)"
        return 0
    fi

    local work_dir="${OUT_BASE}/${arch}/rust_work"
    local out_dir="${OUT_BASE}/${arch}/bin"
    mkdir -p "${work_dir}/.cargo" "${out_dir}"
    cp -R "${BENCH_DIR}/rust_bench/." "${work_dir}/"
    cat > "${work_dir}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${vendor_dir}"
EOF

    echo "[bench:${arch}] Cross-compiling Rust std /bin/dino_bench_rs..."
    (
        cd "${work_dir}"
        RUSTC="${rust_port}/bin/dinoforge-rustc" \
        RUSTFLAGS="-D warnings -Cpanic=unwind" \
        CARGO_TARGET_AARCH64_UNKNOWN_DINOFORGE_LINKER="${rust_port}/bin/dinoforge-lld-aarch64" \
        CARGO_TARGET_X86_64_UNKNOWN_DINOFORGE_LINKER="${rust_port}/bin/dinoforge-lld-x86_64" \
            cargo build \
            --offline \
            --target "${target_json}" \
            -Z json-target-spec \
            -Z build-std=std,panic_unwind \
            -Z build-std-features=panic-unwind \
            --release
    )
    cp "${work_dir}/target/${arch}-unknown-dinoforge/release/dino-bench-rs" "${out_dir}/dino_bench_rs"
    ls -lh "${out_dir}/dino_bench_rs"
}

build_host_baseline() {
    local host_dir="${OUT_BASE}/host"
    mkdir -p "${host_dir}"
    echo "[bench:host] Compiling C++20 host_baseline -> ${host_dir}/host_baseline"
    /usr/bin/clang++ \
        -std=c++20 -O2 -Wall -Wextra -Werror \
        -I"${BENCH_DIR}/src" \
        "${BENCH_DIR}/src/host_baseline.cpp" \
        -pthread \
        -o "${host_dir}/host_baseline"
    ls -lh "${host_dir}/host_baseline"

    echo "[bench:host] Compiling C++23 host_sched_baseline -> ${host_dir}/host_sched_baseline"
    /usr/bin/clang++ \
        -std=c++23 -O2 -Wall -Wextra -Werror \
        -I"${BENCH_DIR}/src" \
        "${BENCH_DIR}/src/sched_adversarial.cpp" \
        "${BENCH_DIR}/src/dino_sched_bench.cpp" \
        -pthread \
        -o "${host_dir}/host_sched_baseline"
    ls -lh "${host_dir}/host_sched_baseline"
}

build_crtp_irq_bench() {
    echo "[bench:crtp] Building crtp-irq-bench (RUSTFLAGS=-D warnings)..."
    (
        cd "${BENCH_DIR}/crtp_irq_bench"
        RUSTFLAGS="-D warnings" cargo build --release --target-dir "${OUT_BASE}/crtp_target"
    )
}

TARGET_ARG="${1:-all}"
case "${TARGET_ARG}" in
    aarch64)
        build_dinoforge_cpp aarch64
        build_dinoforge_rust aarch64
        ;;
    x86_64)
        build_dinoforge_cpp x86_64
        build_dinoforge_rust x86_64
        ;;
    host)
        build_host_baseline
        build_crtp_irq_bench
        ;;
    sched)
        build_dinoforge_cpp aarch64
        build_dinoforge_cpp x86_64
        build_host_baseline
        ;;
    all)
        build_dinoforge_cpp aarch64
        build_dinoforge_cpp x86_64
        build_dinoforge_rust aarch64
        build_dinoforge_rust x86_64
        build_host_baseline
        build_crtp_irq_bench
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|host|sched|all]" >&2
        exit 1
        ;;
esac
