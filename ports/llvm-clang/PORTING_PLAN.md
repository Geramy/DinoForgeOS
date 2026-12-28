# LLVM / Clang / LLD Native Toolchain Porting Plan for DinoForgeOS

Porting upstream **LLVM, Clang (`clang` / `clang++`), `ld.lld`, `compiler-rt`, `libunwind`, `libc++abi`, and `libc++`** onto DinoForgeOS enables zero-flag native compilation (`clang++ hello.cpp -o hello`) and full self-hosting across `aarch64-unknown-dinoforge`, `x86_64-unknown-dinoforge`, and `riscv64-unknown-dinoforge`.

| Stage | Subsystem | DinoForgeOS Implementation | Status |
| :--- | :--- | :--- | :--- |
| **Stage 1** | **LLVM Target Triple & Non-Forking Support** | `ports/llvm-clang/patches/0001-llvm-triple-dinoforge.patch` (`Triple::DinoForge`, `isOSDinoForge()`, `Program.inc` via `TaskSpawnEx` + `TaskWait`, `Memory.inc` via `VmoMapFile`/`df_mmap` + W^X `df_mprotect`) | **Implemented & Verified** |
| **Stage 2** | **Clang `DinoForge` Driver & TargetInfo** | `ports/llvm-clang/patches/0002-clang-toolchain-dinoforge.patch` (`toolchains::DinoForge` defaulting to `ld.lld`, `libc++`, `compiler-rt`, `libunwind`, `/sdk/lib/crt0.o`, `-ldino`, `-T/sdk/targets/user-linker.ld`) | **Implemented & Verified** |
| **Stage 3** | **Cross-Compiled Runtimes (`compiler-rt`, `libunwind`, `libc++abi`, `libc++`)** | `ports/llvm-clang/cmake/dinoforge-{aarch64,x86_64}.cmake` + `scripts/build-native-clang.sh --stage runtimes` | **Ready to Build** |
| **Stage 4** | **Native `clang` + `ld.lld` ELF64 & Self-Hosting** | `scripts/build-native-clang.sh --stage all` -> Stage-2 native compilation inside DinoForgeOS | **Ready for Bootstrap** |

---

## 1. DinoForge-Optimal (Non-Forking) POSIX Subset for LLVM & Clang

DinoForgeOS is a capability microkernel that **intentionally omits `fork()`** to avoid copy-on-write page-table cloning hazards and preserve strict capability isolation. Upstream LLVM/Clang only needs a compact, deterministic POSIX subset:

| LLVM / Clang Requirement | DinoForgeOS Primitive | Patch / Sysroot Hook |
| :--- | :--- | :--- |
| Subprocess launch (`clang` driver -> `clang -cc1`, `ld.lld`) | `TaskSpawnEx` (`df_task_spawn_ex`) + `posix_spawn` + `posix_spawn_file_actions_t` | `llvm/lib/Support/Unix/Program.inc` (zero `fork()` calls) |
| Subprocess reaping & resource timing | `TaskWait` (`df_task_wait` with blocking, non-blocking, and nanosecond timeout modes) | `llvm/lib/Support/Unix/Program.inc` (`llvm::sys::Wait`) |
| Anonymous heap & JIT memory allocation | `VmoCreate` + `VmoMap` via `df_mmap` / `df_munmap` | `llvm/lib/Support/Unix/Memory.inc` (`allocateMappedMemory`, `releaseMappedMemory`) |
| JIT / MCJIT / ORC code protection | `df_mprotect` enforcing strict **W^X** (`RW` -> `RX` flip; `RWX` rejected with `EPERM`) + `InvalidateInstructionCache` | `llvm/lib/Support/Unix/Memory.inc` (`protectMappedMemory`) |
| Large source, PCH, and `.o` / `.a` read-only file mapping | `VmoMapFile` demand-paged read-only file mappings via `df_mmap` (`PROT_READ`, `MAP_PRIVATE`) | `llvm/lib/Support/Unix/Memory.inc` + `MappedFileRegion` |
| Parallel codegen & ThinLTO worker pools | Futex-backed `pthread_mutex`, `pthread_cond`, `pthread_once`, TLS keys (`runtime/sdk/libdino/src/firefox_posix.c`) | `libc++` (`LIBCXX_HAS_PTHREAD_API=ON`) + `llvm::ThreadPool` |
| File I/O, diagnostics, temp files | DinoFS `DF_SYS_FS_OPEN`/`READ`/`WRITE`/`CLOSE`/`STAT`/`RENAME`/`UNLINK` | `runtime/sdk/libdino` + `runtime/sdk/sysroot` |

---

## 2. Demand-Paged ELF64 + `VmoMapFile` Memory Map

Native DinoForgeOS executables (including native `clang` and `ld.lld` binaries themselves, plus every binary produced by `clang++`) follow the static ELF64 layout in `user/init/linker.ld` (installed in-guest at `/sdk/targets/user-linker.ld`):

```text
0x0000_0000_0040_0000  +---------------------------------------------+
                       | .text   (PT_LOAD, PF_R | PF_X, 4 KiB align) |  <- Demand-paged via VmoMapFile
                       +---------------------------------------------+
                       | .rodata (PT_LOAD, PF_R,        4 KiB align) |  <- Shared read-only VMO pages
                       +---------------------------------------------+
                       | .data   (PT_LOAD, PF_R | PF_W, 4 KiB align) |  <- Private writable VMO
                       | .bss    (zero-filled tail of data segment)  |
                       +---------------------------------------------+
                       | Dynamic VMO arenas (malloc / df_mmap)       |  <- W^X enforced (never RWX)
                       +---------------------------------------------+
                       | VmoMapFile read-only views (.cpp, .pcm, .o) |  <- Zero-copy DinoFS page cache
                       +---------------------------------------------+
                       | Non-executable thread stacks (-z noexecstack)|
                       +---------------------------------------------+
```

Key ELF64 invariants enforced by `clang::driver::toolchains::DinoForge` and our CMake toolchain files:
- **`-static --gc-sections`**: Produces self-contained static ELF64 images with unused LLVM/libc++ sections stripped.
- **`-z noexecstack -z max-page-size=4096`**: Guarantees 4 KiB segment separation between `text` (`R|X`), `rodata` (`R`), and `data` (`R|W`) so the DinoForgeOS kernel loader maps every page with exact W^X permissions.
- **`VmoMapFile` demand paging**: Because `clang` + `ld.lld` binaries are tens of megabytes of cold target tables and diagnostics, mapping `.text`/`.rodata` via `VmoMapFile` ensures only actively executed pages consume physical RAM, and reading multi-megabyte headers or `.a` archives avoids redundant copies into userspace heap.

---

## 3. In-Guest `/sdk` Sysroot Layout

The `DinoForge` Clang driver resolves all default headers, startup objects, libraries, and linker scripts under `/sdk` (or `<--sysroot>/sdk` during cross-compilation):

```text
/sdk/
  bin/
    clang               # Native ELF64 Clang driver + cc1
    clang++             # Symlink/hardlink to clang
    ld.lld              # Native ELF64 LLD linker
    llvm-ar             # Static archiver
    llvm-ranlib
  include/
    c++/v1/             # libc++ C++20/23 headers
    dinoforge/          # C++ SDK & kernel ABI headers (abi.h, core.hpp, fs.hpp, accel.hpp)
    libdino.h           # libdino C11/POSIX header
  sysroot/
    include/            # POSIX/C11 sysroot headers
    lib/                # Sysroot archives
  lib/
    crt0.o              # _start -> DF_SYS_PROC_GET_ARGS -> main() -> DF_SYS_TASK_EXIT
    libdino.a           # libdino + non-forking POSIX runtime
    libc++.a            # LLVM libc++ static library
    libc++abi.a         # LLVM libc++abi static library
    libunwind.a         # LLVM libunwind static library
    libclang_rt.builtins-<arch>.a
  targets/
    user-linker.ld      # Installed copy of user/init/linker.ld
```

With this layout installed, running inside DinoForgeOS:
```sh
clang++ hello.cpp -o hello
```
automatically supplies `-isystem /sdk/include/c++/v1`, `-isystem /sdk/sysroot/include`, `-isystem /sdk/include`, invokes `ld.lld -static --gc-sections -z noexecstack -z max-page-size=4096 -T/sdk/targets/user-linker.ld /sdk/lib/crt0.o ... -lc++ -lc++abi -lunwind --start-group -ldino /sdk/lib/libclang_rt.builtins-<arch>.a --end-group` with **zero extra flags**.

---

## 4. Step-by-Step Native `clang` + `lld` Cross-Build Instructions

1. **Clone upstream `llvm-project` (LLVM 19/20 release branch):**
   ```bash
   git clone --depth 1 --branch release/19.x https://github.com/llvm/llvm-project.git ~/src/llvm-project
   ```

2. **Dry-run verification (checks both patches and CMake toolchain without building):**
   ```bash
   ./ports/llvm-clang/scripts/build-native-clang.sh \
       --arch aarch64 \
       --llvm-src ~/src/llvm-project \
       --stage all \
       --dry-run
   ```

3. **Build Stage 1–3 runtimes (`compiler-rt`, `libunwind`, `libc++abi`, `libc++`) for AArch64 or x86_64:**
   ```bash
   ./ports/llvm-clang/scripts/build-native-clang.sh \
       --arch aarch64 \
       --llvm-src ~/src/llvm-project \
       --stage runtimes
   ```

4. **Build native `clang` + `ld.lld` ELF64 binaries targeting DinoForgeOS:**
   ```bash
   ./ports/llvm-clang/scripts/build-native-clang.sh \
       --arch aarch64 \
       --llvm-src ~/src/llvm-project \
       --stage all
   ```
   Replace `--arch aarch64` with `--arch x86_64` for x86_64 Desktop/QEMU images. The resulting `/sdk` tree is staged under `target/sdk-<arch>/sdk`.

---

## 5. Running the Local Host Verification Suite

Verify `Triple::DinoForge` parsing, `DinoForgeToolChain` zero-flag driver argument generation, unified diff patch integrity, and CMake toolchain structure on the host:

```bash
clang++ -std=c++20 -Wall -Wextra -Werror \
    ports/llvm-clang/tests/test_dinoforge_driver.cpp \
    -o /tmp/test_dinoforge_driver && /tmp/test_dinoforge_driver
```

---

## 6. Self-Hosting Verification Checklist

Before declaring a DinoForgeOS image self-hosting for an architecture (`aarch64` or `x86_64`):

- [ ] **Zero-Flag Smoke Compile:** Run `clang++ hello.cpp -o hello` inside DinoForgeOS with no extra `-I`, `-L`, `-T`, or `-fuse-ld` flags and execute `./hello`.
- [ ] **ELF64 W^X Segment Audit:** Inspect `llvm-readelf -l hello` and verify three distinct `PT_LOAD` segments (`R|X`, `R`, `R|W`) starting at `0x400000` with `PF_X` absent on `GNU_STACK` and `.data`.
- [ ] **Non-Forking Subprocess Chain:** Verify `clang++ -v hello.cpp -o hello` spawns `clang -cc1` and `ld.lld` exclusively via `TaskSpawnEx` + `TaskWait` with zero `ENOSYS` `fork()` traps in kernel logs.
- [ ] **C++20 STL & Exceptions:** Compile and run a test exercising `std::vector`, `std::string`, `std::thread` / `std::mutex` (futex-backed), and `try`/`catch` stack unwinding via `libc++abi` + `libunwind`.
- [ ] **Multi-TU Archive Link:** Compile multiple `.cpp` files with `clang++ -c`, pack with `llvm-ar rcs`, and link via `clang++ main.o libfoo.a -o app`.
- [ ] **Stage-3 Self-Host Check:** Compile a standalone C++ compiler/tool target (e.g., `libdino` + `dinoforge` sample tools) natively inside DinoForgeOS and compare `.text` hashes against the host cross-compiled binary.
