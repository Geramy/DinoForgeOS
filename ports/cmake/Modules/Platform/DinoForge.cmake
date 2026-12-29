# =============================================================================
# Platform/DinoForge.cmake — First-Class CMake Platform Definition for DinoForgeOS
#
# Activates automatically when CMAKE_SYSTEM_NAME is set to "DinoForge".
# Configures:
#   - Clang / Clang++ / LLD (ld.lld) as the native toolchain
#   - Position-independent code (-fPIC) and compact DT_RELR dynamic relocations
#     (-Wl,--pack-dyn-relocs=relr) consumed natively by DinoForgeOS `ld-dino`
#   - Hardened ELF64 defaults (-Wl,-z,relro,-z,now, -Wl,-z,noexecstack)
#   - Automatic compile_commands.json emission (CMAKE_EXPORT_COMPILE_COMMANDS ON)
#     for zero-config VS Code `clangd` C/C++23 IntelliSense
#   - Standard ELF .so / .a library conventions and /sdk/sysroot + libdino linkage
# =============================================================================
include_guard(GLOBAL)

set(DINOFORGE 1)
set(UNIX 1)

if(NOT DEFINED CMAKE_SYSTEM_NAME OR "${CMAKE_SYSTEM_NAME}" STREQUAL "")
  set(CMAKE_SYSTEM_NAME "DinoForge")
endif()

# Enable compile_commands.json by default for instant VS Code clangd zero-config.
# Note: CMakeGenericSystem.cmake pre-populates the cache entry as "" when unset.
if("${CMAKE_EXPORT_COMPILE_COMMANDS}" STREQUAL "")
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
    "Export compile_commands.json by default for DinoForgeOS VS Code clangd" FORCE)
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

# Resolve DinoForgeOS sysroot (native on-device default: /sdk/sysroot).
if(NOT DEFINED DINOFORGE_SYSROOT OR "${DINOFORGE_SYSROOT}" STREQUAL "")
  if(DEFINED ENV{DINOFORGE_SYSROOT} AND NOT "$ENV{DINOFORGE_SYSROOT}" STREQUAL "")
    set(DINOFORGE_SYSROOT "$ENV{DINOFORGE_SYSROOT}")
  else()
    set(DINOFORGE_SYSROOT "/sdk/sysroot")
  endif()
endif()

# Native toolchain defaults (Clang + LLD + LLVM binutils).
if(NOT DEFINED CMAKE_C_COMPILER)
  set(CMAKE_C_COMPILER "clang" CACHE FILEPATH "DinoForgeOS C compiler")
endif()
if(NOT DEFINED CMAKE_CXX_COMPILER)
  set(CMAKE_CXX_COMPILER "clang++" CACHE FILEPATH "DinoForgeOS C++ compiler")
endif()
if(NOT DEFINED CMAKE_ASM_COMPILER)
  set(CMAKE_ASM_COMPILER "clang" CACHE FILEPATH "DinoForgeOS assembler")
endif()
if(NOT DEFINED CMAKE_LINKER)
  set(CMAKE_LINKER "ld.lld" CACHE FILEPATH "DinoForgeOS ELF64 linker")
endif()
if(NOT DEFINED CMAKE_AR)
  set(CMAKE_AR "llvm-ar" CACHE FILEPATH "DinoForgeOS LLVM archiver")
endif()
if(NOT DEFINED CMAKE_RANLIB)
  set(CMAKE_RANLIB "llvm-ranlib" CACHE FILEPATH "DinoForgeOS LLVM ranlib")
endif()

# ELF64 shared/static library and executable naming conventions.
set(CMAKE_EXECUTABLE_SUFFIX "")
set(CMAKE_STATIC_LIBRARY_PREFIX "lib")
set(CMAKE_STATIC_LIBRARY_SUFFIX ".a")
set(CMAKE_SHARED_LIBRARY_PREFIX "lib")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".so")
set(CMAKE_SHARED_MODULE_PREFIX "lib")
set(CMAKE_SHARED_MODULE_SUFFIX ".so")

set(CMAKE_FIND_LIBRARY_PREFIXES "lib")
set(CMAKE_FIND_LIBRARY_SUFFIXES ".so" ".a")

# Dynamic loader (`dlopen`/`dlsym`) is built directly into libdino / ld-dino.
set(CMAKE_DL_LIBS "")

# Position-independent code & shared library flags.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_COMPILE_OPTIONS_PIC "-fPIC")
set(CMAKE_CXX_COMPILE_OPTIONS_PIC "-fPIC")
set(CMAKE_ASM_COMPILE_OPTIONS_PIC "-fPIC")
set(CMAKE_C_COMPILE_OPTIONS_PIE "-fPIE")
set(CMAKE_CXX_COMPILE_OPTIONS_PIE "-fPIE")

set(CMAKE_SHARED_LIBRARY_C_FLAGS "-fPIC")
set(CMAKE_SHARED_LIBRARY_CXX_FLAGS "-fPIC")
set(CMAKE_SHARED_LIBRARY_CREATE_C_FLAGS "-shared")
set(CMAKE_SHARED_LIBRARY_CREATE_CXX_FLAGS "-shared")
set(CMAKE_SHARED_LIBRARY_SONAME_C_FLAG "-Wl,-soname,")
set(CMAKE_SHARED_LIBRARY_SONAME_CXX_FLAG "-Wl,-soname,")
set(CMAKE_SHARED_LIBRARY_RUNTIME_C_FLAG "-Wl,-rpath,")
set(CMAKE_SHARED_LIBRARY_RUNTIME_CXX_FLAG "-Wl,-rpath,")
set(CMAKE_SHARED_LIBRARY_RUNTIME_C_FLAG_SEP ":")
set(CMAKE_SHARED_LIBRARY_RUNTIME_CXX_FLAG_SEP ":")
set(CMAKE_SHARED_LIBRARY_RPATH_LINK_C_FLAG "-Wl,-rpath-link,")
set(CMAKE_SHARED_LIBRARY_RPATH_LINK_CXX_FLAG "-Wl,-rpath-link,")
set(CMAKE_SHARED_LIBRARY_LINK_C_FLAGS "-rdynamic")
set(CMAKE_SHARED_LIBRARY_LINK_CXX_FLAGS "-rdynamic")

set(CMAKE_SHARED_MODULE_C_FLAGS "-fPIC")
set(CMAKE_SHARED_MODULE_CXX_FLAGS "-fPIC")
set(CMAKE_SHARED_MODULE_CREATE_C_FLAGS "-shared")
set(CMAKE_SHARED_MODULE_CREATE_CXX_FLAGS "-shared")

# DinoForgeOS sysroot search paths (/sdk/sysroot/include, /sdk/sysroot/lib, libdino).
set(DINOFORGE_INCLUDE_DIRS
  "${DINOFORGE_SYSROOT}/include"
  "/sdk/sysroot/include"
  "/sdk/libdino/include"
  "/sdk/cpp/include"
)
list(REMOVE_DUPLICATES DINOFORGE_INCLUDE_DIRS)

set(DINOFORGE_LIBRARY_DIRS
  "${DINOFORGE_SYSROOT}/lib"
  "/sdk/sysroot/lib"
  "/sdk/libdino/lib"
)
list(REMOVE_DUPLICATES DINOFORGE_LIBRARY_DIRS)

list(APPEND CMAKE_SYSTEM_PREFIX_PATH
  "${DINOFORGE_SYSROOT}"
  "/sdk/sysroot"
  "/sdk"
  "/usr"
  "/"
)
list(APPEND CMAKE_SYSTEM_INCLUDE_PATH ${DINOFORGE_INCLUDE_DIRS})
list(APPEND CMAKE_SYSTEM_LIBRARY_PATH ${DINOFORGE_LIBRARY_DIRS})
list(APPEND CMAKE_SYSTEM_PROGRAM_PATH "/bin" "/sdk/bin" "/usr/bin")

# Compiler & linker flags:
# - -fPIC for PIE/DSO compatibility with ld-dino ASLR
# - -ftls-model=initial-exec for ld-dino static TLS layout
# - -Wl,--pack-dyn-relocs=relr for compact DT_RELR tables loaded by ld-dino
# - -Wl,-z,relro,-z,now for Full RELRO + -Wl,-z,noexecstack for strict W^X
# - /sdk/sysroot/include and optional libdino linkage
set(_DINOFORGE_PLATFORM_COMPILE_FLAGS
  "-fPIC -ftls-model=initial-exec -D__dinoforge__ -D__DINOFORGE_OS__ -isystem ${DINOFORGE_SYSROOT}/include"
)
if(EXISTS "/sdk/libdino/include")
  string(APPEND _DINOFORGE_PLATFORM_COMPILE_FLAGS " -isystem /sdk/libdino/include")
endif()
if(EXISTS "/sdk/cpp/include")
  string(APPEND _DINOFORGE_PLATFORM_COMPILE_FLAGS " -isystem /sdk/cpp/include")
endif()

set(_DINOFORGE_PLATFORM_LINK_FLAGS
  "-fuse-ld=lld -Wl,--pack-dyn-relocs=relr -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--gc-sections -Wl,-rpath,/lib -L${DINOFORGE_SYSROOT}/lib"
)
if(EXISTS "/lib/libc.so")
  string(APPEND _DINOFORGE_PLATFORM_LINK_FLAGS " -L/lib")
endif()

string(APPEND CMAKE_C_FLAGS_INIT " ${_DINOFORGE_PLATFORM_COMPILE_FLAGS}")
string(APPEND CMAKE_CXX_FLAGS_INIT " -stdlib=libc++ -D_LIBCPP_HAS_MUSL_LIBC -isystem ${DINOFORGE_SYSROOT}/include/c++/v1 -isystem /lib/clang/21/include ${_DINOFORGE_PLATFORM_COMPILE_FLAGS}")
string(APPEND CMAKE_EXE_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS} -Wl,--as-needed")
string(APPEND CMAKE_SHARED_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS}")
string(APPEND CMAKE_MODULE_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS}")

# Link libdino if present (alongside libc++ stack for C++) on DinoForgeOS targets.
if(EXISTS "${DINOFORGE_SYSROOT}/lib/libdino.a" OR EXISTS "/sdk/lib/libdino.a")
  set(CMAKE_C_STANDARD_LIBRARIES_INIT "-ldino")
  set(CMAKE_CXX_STANDARD_LIBRARIES_INIT "-lc++ -lc++abi -lunwind -ldino")
else()
  set(CMAKE_C_STANDARD_LIBRARIES_INIT "")
  set(CMAKE_CXX_STANDARD_LIBRARIES_INIT "-lc++ -lc++abi -lunwind")
endif()

# Shared library support & RPATH capability declarations (only in project mode).
if(NOT DEFINED CMAKE_SCRIPT_MODE_FILE)
  set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS TRUE)
  if(NOT DEFINED CMAKE_CXX_SCAN_FOR_MODULES AND NOT EXISTS "/bin/clang-scan-deps")
    set(CMAKE_CXX_SCAN_FOR_MODULES OFF CACHE BOOL "Disable C++ module scanning without clang-scan-deps")
  endif()
  include(Platform/UnixPaths OPTIONAL)
endif()
