# =============================================================================
# CMake Toolchain File — DinoForgeOS AArch64 (`aarch64-unknown-dinoforge`)
#
# Supports both native builds inside DinoForgeOS (`/sdk/sysroot`) and host
# cross-compilation using Clang/Clang++/LLD + Ninja + automatic clangd export.
# =============================================================================
set(CMAKE_SYSTEM_NAME DinoForge)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(DINOFORGE_TARGET_TRIPLE "aarch64-unknown-dinoforge")

# Make Platform/DinoForge.cmake and DinoForgeLoom.cmake discoverable automatically.
get_filename_component(_DINOFORGE_CMAKE_MODULES "${CMAKE_CURRENT_LIST_DIR}/../Modules" ABSOLUTE)
list(PREPEND CMAKE_MODULE_PATH "${_DINOFORGE_CMAKE_MODULES}")

# Default to Ninja + compile_commands.json for zero-fork builds & VS Code clangd.
if(NOT DEFINED CMAKE_GENERATOR)
  set(CMAKE_GENERATOR "Ninja" CACHE STRING "Default build generator for DinoForgeOS")
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL "Export compile_commands.json for clangd" FORCE)

# Sysroot resolution (defaults to on-device /sdk/sysroot; overridable for host cross-builds).
if(NOT DEFINED DINOFORGE_SYSROOT OR "${DINOFORGE_SYSROOT}" STREQUAL "")
  if(DEFINED ENV{DINOFORGE_SYSROOT} AND NOT "$ENV{DINOFORGE_SYSROOT}" STREQUAL "")
    set(DINOFORGE_SYSROOT "$ENV{DINOFORGE_SYSROOT}")
  else()
    set(DINOFORGE_SYSROOT "/sdk/sysroot")
  endif()
endif()

set(CMAKE_SYSROOT "${DINOFORGE_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH "${DINOFORGE_SYSROOT}")

# Clang / Clang++ / LLD toolchain targeting aarch64-unknown-dinoforge.
set(CMAKE_C_COMPILER clang)
set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_ASM_COMPILER clang)
set(CMAKE_LINKER ld.lld)
set(CMAKE_AR llvm-ar CACHE FILEPATH "LLVM archiver")
set(CMAKE_RANLIB llvm-ranlib CACHE FILEPATH "LLVM ranlib")
set(CMAKE_NM llvm-nm CACHE FILEPATH "LLVM nm")
set(CMAKE_STRIP llvm-strip CACHE FILEPATH "LLVM strip")

set(CMAKE_C_COMPILER_TARGET "${DINOFORGE_TARGET_TRIPLE}")
set(CMAKE_CXX_COMPILER_TARGET "${DINOFORGE_TARGET_TRIPLE}")
set(CMAKE_ASM_COMPILER_TARGET "${DINOFORGE_TARGET_TRIPLE}")

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(_DF_AARCH64_FLAGS
  "--target=${DINOFORGE_TARGET_TRIPLE}"
  "-march=armv8-a+simd"
  "-fPIC"
  "-ftls-model=initial-exec"
  "-D__dinoforge__"
  "-D__DINOFORGE_OS__"
  "-D_LIBCPP_HAS_MUSL_LIBC"
  "-ffunction-sections"
  "-fdata-sections"
  "-isystem" "${DINOFORGE_SYSROOT}/include"
)
string(JOIN " " _DF_AARCH64_FLAGS_STR ${_DF_AARCH64_FLAGS})

set(CMAKE_C_FLAGS_INIT "${_DF_AARCH64_FLAGS_STR}")
set(CMAKE_CXX_FLAGS_INIT "${_DF_AARCH64_FLAGS_STR} -stdlib=libc++ -isystem ${DINOFORGE_SYSROOT}/include/c++/v1")
set(CMAKE_ASM_FLAGS_INIT "--target=${DINOFORGE_TARGET_TRIPLE} -march=armv8-a+simd -fPIC")

set(_DF_AARCH64_LD_FLAGS
  "-fuse-ld=lld"
  "-Wl,--pack-dyn-relocs=relr"
  "-Wl,-z,relro,-z,now"
  "-Wl,-z,noexecstack"
  "-Wl,--gc-sections"
  "-Wl,-rpath,/lib"
  "-L${DINOFORGE_SYSROOT}/lib"
)
string(JOIN " " _DF_AARCH64_LD_FLAGS_STR ${_DF_AARCH64_LD_FLAGS})

if(EXISTS "${DINOFORGE_SYSROOT}/lib/libdino.a" OR EXISTS "/sdk/lib/libdino.a")
  set(CMAKE_EXE_LINKER_FLAGS_INIT "${_DF_AARCH64_LD_FLAGS_STR} -ldino")
else()
  set(CMAKE_EXE_LINKER_FLAGS_INIT "${_DF_AARCH64_LD_FLAGS_STR}")
endif()
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${_DF_AARCH64_LD_FLAGS_STR}")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "${_DF_AARCH64_LD_FLAGS_STR}")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
