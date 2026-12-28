# CMake Cross-Compilation Toolchain File for DinoForgeOS (AArch64)
# Drives LLVM/Clang/LLD + runtimes (compiler-rt;libunwind;libcxxabi;libcxx)
# targeting `aarch64-unknown-dinoforge` static ELF64 binaries.

set(CMAKE_SYSTEM_NAME DinoForge)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

if(DEFINED ENV{DINOFORGE_ROOT} AND NOT "$ENV{DINOFORGE_ROOT}" STREQUAL "")
  set(DINOFORGE_ROOT "$ENV{DINOFORGE_ROOT}")
else()
  get_filename_component(DINOFORGE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
endif()

set(DINOFORGE_TARGET_TRIPLE "aarch64-unknown-dinoforge")
set(DINOFORGE_SYSROOT "${DINOFORGE_ROOT}/runtime/sdk/sysroot")
set(DINOFORGE_LIBDINO_DIR "${DINOFORGE_ROOT}/runtime/sdk/libdino")
set(DINOFORGE_CPP_SDK_DIR "${DINOFORGE_ROOT}/runtime/sdk/cpp")

if(EXISTS "${DINOFORGE_SYSROOT}/targets/user-linker.ld")
  set(DINOFORGE_LINKER_SCRIPT "${DINOFORGE_SYSROOT}/targets/user-linker.ld")
else()
  set(DINOFORGE_LINKER_SCRIPT "${DINOFORGE_ROOT}/user/init/linker.ld")
endif()

set(CMAKE_SYSROOT "${DINOFORGE_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH
  "${DINOFORGE_SYSROOT}"
  "${DINOFORGE_LIBDINO_DIR}"
)

# Host Clang + LLVM binutils cross-compiling to aarch64-unknown-dinoforge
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

# Required when bootstrapping runtimes before libc++/compiler-rt exist in sysroot
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(_DINOFORGE_COMMON_FLAGS
  "--target=${DINOFORGE_TARGET_TRIPLE}"
  "-march=armv8-a+simd"
  "-D__dinoforge__"
  "-D__DINOFORGE_OS__"
  "-ffunction-sections"
  "-fdata-sections"
  "-fno-pic"
  "-fno-pie"
  "-I${DINOFORGE_SYSROOT}/include"
  "-I${DINOFORGE_LIBDINO_DIR}/include"
  "-I${DINOFORGE_CPP_SDK_DIR}/include"
)
string(JOIN " " _DINOFORGE_COMMON_FLAGS_STR ${_DINOFORGE_COMMON_FLAGS})

set(CMAKE_C_FLAGS_INIT "${_DINOFORGE_COMMON_FLAGS_STR}")
set(CMAKE_CXX_FLAGS_INIT "${_DINOFORGE_COMMON_FLAGS_STR} -stdlib=libc++")
set(CMAKE_ASM_FLAGS_INIT "--target=${DINOFORGE_TARGET_TRIPLE} -march=armv8-a+simd")

set(CMAKE_EXE_LINKER_FLAGS "-fuse-ld=lld -static -Wl,--gc-sections -Wl,-z,noexecstack -Wl,-z,max-page-size=4096 -Wl,-T,${DINOFORGE_LINKER_SCRIPT}" CACHE STRING "DinoForgeOS ELF64 linker flags")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=lld -Wl,-z,noexecstack -Wl,-z,max-page-size=4096")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=lld -Wl,-z,noexecstack -Wl,-z,max-page-size=4096")

# Default LLVM runtime build policy for DinoForgeOS (static ELF64, libc++, libunwind, compiler-rt)
set(LLVM_DEFAULT_TARGET_TRIPLE "${DINOFORGE_TARGET_TRIPLE}" CACHE STRING "")
set(CLANG_DEFAULT_LINKER "ld.lld" CACHE STRING "")
set(CLANG_DEFAULT_CXX_STDLIB "libc++" CACHE STRING "")
set(CLANG_DEFAULT_RTLIB "compiler-rt" CACHE STRING "")
set(CLANG_DEFAULT_UNWINDLIB "libunwind" CACHE STRING "")

set(LIBUNWIND_ENABLE_SHARED OFF CACHE BOOL "")
set(LIBUNWIND_ENABLE_STATIC ON CACHE BOOL "")
set(LIBCXXABI_ENABLE_SHARED OFF CACHE BOOL "")
set(LIBCXXABI_ENABLE_STATIC ON CACHE BOOL "")
set(LIBCXXABI_USE_LLVM_UNWINDER ON CACHE BOOL "")
set(LIBCXX_ENABLE_SHARED OFF CACHE BOOL "")
set(LIBCXX_ENABLE_STATIC ON CACHE BOOL "")
set(LIBCXX_ENABLE_STATIC_ABI_LIBRARY ON CACHE BOOL "")
set(LIBCXX_HAS_PTHREAD_API ON CACHE BOOL "")
set(COMPILER_RT_BUILD_BUILTINS ON CACHE BOOL "")
set(COMPILER_RT_BUILD_SANITIZERS OFF CACHE BOOL "")
set(COMPILER_RT_BUILD_XRAY OFF CACHE BOOL "")
set(COMPILER_RT_BUILD_LIBFUZZER OFF CACHE BOOL "")
set(COMPILER_RT_BUILD_PROFILE OFF CACHE BOOL "")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
