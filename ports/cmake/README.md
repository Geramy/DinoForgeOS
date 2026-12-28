# CMake + Ninja for DinoForgeOS (`ports/cmake`)

First-class **CMake + Ninja** support for **DinoForgeOS**, engineered to outperform Linux (`fork()` copy-on-write page-table storms during parallel builds) and Windows (`CreateProcess` + MSBuild overhead) by mapping `libuv` directly onto DinoForgeOS's zero-fork capability syscalls:

- **Zero-fork process launch (`uv_spawn`)**: `TaskSpawnEx` (syscall `27`) + `TaskWait` (syscall `14`) — launches hundreds of parallel `clang++` and `loomc` workers with zero address-space duplication.
- **Zero-copy IPC pipes (`uv_pipe_t`)**: `PipeCreate` (syscall `38`) backed by a 64 KiB page-aligned circular ring buffer — streams compiler diagnostics and Ninja job output straight into `read_cb` without double-buffering.
- **Native event multiplexing (`uv_loop_t` / `uv_async_t`)**: `df_epoll_create1` / `df_epoll_ctl` / `df_epoll_wait` + `df_eventfd` — interrupt-driven wakeups with zero busy-spin polling.
- **Compact `ld-dino` ELF64 linking**: defaults to `clang`/`clang++`/`ld.lld`, `-fPIC`, `-Wl,--pack-dyn-relocs=relr` (`DT_RELR`), and `-Wl,-z,relro,-z,now`.
- **Zero-config VS Code `clangd`**: `CMAKE_EXPORT_COMPILE_COMMANDS ON` is enabled automatically so `compile_commands.json` stays synchronized with `/sdk/sysroot/include`.
- **First-class Loom shaders & app packaging**: `add_loom_shader(...)` and `dinoforge_add_app(...)` in `Modules/DinoForgeLoom.cmake`.

## Build & Execution Flow

```mermaid
flowchart LR
    CM["CMakeLists.txt (C++23 + add_loom_shader + dinoforge_add_app)"]
    PLAT["Platform/DinoForge.cmake (Clang + LLD + DT_RELR + compile_commands.json)"]
    NINJA["Ninja Build Graph + uv_dinoforge (df_epoll + df_eventfd)"]
    SPAWN["Zero-Fork TaskSpawnEx (27) + PipeCreate (38) Zero-Copy Ring"]
    CLANG["clang++ / ld.lld (ELF64 + .dinoforge.app + DT_RELR)"]
    LOOMC["/bin/loomc (gfx1151, apple-m5-max-gpu, adreno_810/830, gm20b)"]
    OUT["App Binary + manifest.toml + *.lbin Shaders + compile_commands.json"]
    VSC["VS Code clangd IntelliSense"]

    CM --> PLAT
    PLAT --> NINJA
    PLAT --> VSC
    NINJA --> SPAWN
    SPAWN --> CLANG
    SPAWN --> LOOMC
    CLANG --> OUT
    LOOMC --> OUT
    OUT --> VSC
```

## Directory Layout

```text
ports/cmake/
├── Modules/
│   ├── Platform/DinoForge.cmake      # CMAKE_SYSTEM_NAME="DinoForge" platform definition
│   └── DinoForgeLoom.cmake           # add_loom_shader(...) & dinoforge_add_app(...)
├── toolchains/
│   ├── dinoforge-aarch64.cmake       # aarch64-unknown-dinoforge (Clang + LLD + Ninja)
│   └── dinoforge-x86_64.cmake        # x86_64-unknown-dinoforge (Clang + LLD + Ninja)
├── libuv_dinoforge/
│   ├── uv_dinoforge.h                # libuv C11 platform header
│   └── uv_dinoforge.c                # df_epoll + df_eventfd + PipeCreate + TaskSpawnEx backend
├── patches/
│   └── 0001-platform-dinoforge.patch # Upstream CMake kwsys & cmlibuv integration
├── scripts/
│   └── apply-to-cmake.sh             # Overlay modules + libuv + apply patch to upstream CMake
└── tests/
    └── test_cmake_port.cpp           # C++20 verification suite (-DDF_HOST_TEST)
```

## Example `CMakeLists.txt` (C++23 + `add_loom_shader` + VS Code `clangd`)

```cmake
cmake_minimum_required(VERSION 3.28)
project(dino_studio LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Platform/DinoForge.cmake automatically sets CMAKE_EXPORT_COMPILE_COMMANDS=ON
# so VS Code clangd picks up build/compile_commands.json with zero configuration.
include(DinoForgeLoom)

# Compile .loom GPU shaders into .lbin bundles across all DinoForgeOS GPU families
# with full Ninja incremental dependency tracking.
add_loom_shader(
  TARGET studio_shaders
  SOURCES
    shaders/glass_blur.loom
    shaders/tonemap.loom
  TARGET_ISAS
    gfx1151
    apple-m5-max-gpu
    adreno_810
    adreno_830
    gm20b
  INSPECT
)

add_executable(dino_studio
  src/main.cpp
  src/renderer.cpp
)

# Link compiled shader outputs to the app build graph
target_link_loom_shaders(dino_studio studio_shaders)

# Embed the 232-byte `.dinoforge.app` ELF metadata section (`DFAP` v1)
# and generate `manifest.toml` for `runtime/app-registry`.
dinoforge_add_app(
  TARGET dino_studio
  APP_ID "org.dinoforge.studio"
  DISPLAY_NAME "Dino Studio"
  CATEGORY "graphics"
  PIN_DOCK
  PERMISSIONS
    fs.workspace
    gpu.loom
    ipc.window
    input
  ALLOW_PATHS "/workspace" "/tmp"
  ALLOW_DEVICES "gpu0"
  MAX_VMO_MIB 512
)
```

Configure & build with Ninja:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=ports/cmake/toolchains/dinoforge-aarch64.cmake
cmake --build build
```

VS Code (`clangd`) automatically discovers `build/compile_commands.json` with `--target=aarch64-unknown-dinoforge`, `-isystem /sdk/sysroot/include`, and `-std=c++23`.

## Applying to an Upstream CMake Checkout

```bash
git clone https://gitlab.kitware.com/cmake/cmake.git ../cmake-upstream
./ports/cmake/scripts/apply-to-cmake.sh ../cmake-upstream --dry-run
./ports/cmake/scripts/apply-to-cmake.sh ../cmake-upstream
```

## Host Verification (`-Wall -Wextra -Werror -DDF_HOST_TEST`)

```bash
clang -std=c11 -Wall -Wextra -Werror -DDF_HOST_TEST \
  -Iruntime/sdk/libdino/include -c ports/cmake/libuv_dinoforge/uv_dinoforge.c -o /tmp/uv_dinoforge.o
clang -std=c11 -Wall -Wextra -Werror -DDF_HOST_TEST \
  -Iruntime/sdk/libdino/include -c runtime/sdk/libdino/src/firefox_posix.c -o /tmp/firefox_posix.o
clang++ -std=c++20 -Wall -Wextra -Werror -DDF_HOST_TEST \
  -Iruntime/sdk/libdino/include ports/cmake/tests/test_cmake_port.cpp \
  /tmp/uv_dinoforge.o /tmp/firefox_posix.o -pthread -o /tmp/test_cmake_port
/tmp/test_cmake_port
```
