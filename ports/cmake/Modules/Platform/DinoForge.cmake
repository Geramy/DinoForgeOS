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
if(NOT DEFINED CMAKE_EXPORT_COMPILE_COMMANDS)
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
    "Export compile_commands.json by default for DinoForgeOS VS Code clangd" FORCE)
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
set(CMAKE_IMPORT_LIBRARY_PREFIX "lib")
set(CMAKE_IMPORT_LIBRARY_SUFFIX ".so")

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
# - -Wl,--pack-dyn-relocs=relr for compact DT_RELR tables loaded by ld-dino
# - -Wl,-z,relro,-z,now for Full RELRO + -Wl,-z,noexecstack for strict W^X
# - /sdk/sysroot/include and -ldino for DinoForgeOS runtime & syscalls
set(_DINOFORGE_PLATFORM_COMPILE_FLAGS
  "-fPIC -D__dinoforge__ -D__DINOFORGE_OS__ -isystem ${DINOFORGE_SYSROOT}/include -isystem /sdk/libdino/include -isystem /sdk/cpp/include"
)

set(_DINOFORGE_PLATFORM_LINK_FLAGS
  "-fuse-ld=lld -Wl,--pack-dyn-relocs=relr -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--gc-sections -L${DINOFORGE_SYSROOT}/lib"
)

string(APPEND CMAKE_C_FLAGS_INIT " ${_DINOFORGE_PLATFORM_COMPILE_FLAGS}")
string(APPEND CMAKE_CXX_FLAGS_INIT " ${_DINOFORGE_PLATFORM_COMPILE_FLAGS} -stdlib=libc++")
string(APPEND CMAKE_EXE_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS} -Wl,--as-needed")
string(APPEND CMAKE_SHARED_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS}")
string(APPEND CMAKE_MODULE_LINKER_FLAGS_INIT " ${_DINOFORGE_PLATFORM_LINK_FLAGS}")

# Link libdino (and libc++ stack for C++) automatically on DinoForgeOS targets.
set(CMAKE_C_STANDARD_LIBRARIES_INIT "-ldino")
set(CMAKE_CXX_STANDARD_LIBRARIES_INIT "-lc++ -lc++abi -lunwind -ldino")

# Shared library support & RPATH capability declarations (only in project mode).
if(NOT DEFINED CMAKE_SCRIPT_MODE_FILE)
  set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS TRUE)
  include(Platform/UnixPaths OPTIONAL)
endif()
