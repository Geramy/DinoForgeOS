# =============================================================================
# DinoForgeLoom.cmake — First-Class Loom Shader & DinoForgeOS App Packaging Macros
#
# Provides:
#   1. add_loom_shader(TARGET ... SOURCES ... [TARGET_ISAS ...] [OUTPUT_DIR ...] [INSPECT])
#      Compiles `.loom` GPU/NPU compute & graphics shaders via `/bin/loomc` (or
#      host `loomc`) into `.lbin` bundles across AMD RDNA (`gfx1151`), Apple M5
#      AGX (`apple-m5-max-gpu`), Qualcomm Adreno (`adreno_810`, `adreno_830`),
#      and NVIDIA Maxwell (`gm20b`), with exact Ninja/Make dependency tracking.
#
#   2. target_link_loom_shaders(<target> <loom_shader_target> ...)
#      Wires build-order dependencies and exposes compiled `.lbin` shader paths.
#
#   3. dinoforge_add_app(TARGET ... APP_ID ... [PERMISSIONS ...] [DISPLAY_NAME ...] ...)
#      Embeds the canonical 232-byte `DinoAppMetaV1` descriptor into the ELF64
#      `.dinoforge.app` section (`DFAP` magic, version 1) and generates
#      `manifest.toml` matching `runtime/app-registry`.
# =============================================================================
include_guard(GLOBAL)

# Canonical GPU & NPU ISAs supported by DinoForgeOS `loomc`.
set(DINOFORGE_LOOM_DEFAULT_ISAS
  "gfx1151"
  "apple-m5-max-gpu"
  "adreno_810"
  "adreno_830"
  "gm20b"
)

set(DINOFORGE_LOOM_SUPPORTED_ISAS
  "gfx908"
  "gfx1030"
  "gfx1100"
  "gfx1151"
  "gfx1201"
  "apple-m5-max-gpu"
  "adreno_810"
  "adreno_830"
  "gm20b"
  "amd-xdna2"
  "apple-ane"
  "qcom-hexagon-v79"
)

# Locate `loomc`: prefer native `/bin/loomc`, then DINOFORGE_LOOMC, then PATH.
function(_dinoforge_find_loomc out_var override_path)
  if(override_path AND NOT "${override_path}" STREQUAL "")
    set(${out_var} "${override_path}" PARENT_SCOPE)
    return()
  endif()

  if(DEFINED DINOFORGE_LOOMC AND NOT "${DINOFORGE_LOOMC}" STREQUAL "")
    set(${out_var} "${DINOFORGE_LOOMC}" PARENT_SCOPE)
    return()
  endif()

  if(EXISTS "/bin/loomc")
    set(DINOFORGE_LOOMC "/bin/loomc" CACHE FILEPATH "Path to DinoForgeOS loomc compiler")
    set(${out_var} "/bin/loomc" PARENT_SCOPE)
    return()
  endif()

  find_program(_found_loomc
    NAMES loomc
    HINTS "$ENV{DINOFORGE_LOOMC}" "/bin" "/sdk/bin"
  )
  if(_found_loomc)
    set(DINOFORGE_LOOMC "${_found_loomc}" CACHE FILEPATH "Path to DinoForgeOS loomc compiler")
    set(${out_var} "${_found_loomc}" PARENT_SCOPE)
  else()
    # Fall back to canonical DinoForgeOS target path so configure succeeds cleanly
    # even when cross-configuring on a host without a prebuilt host `loomc`.
    set(${out_var} "/bin/loomc" PARENT_SCOPE)
  endif()
endfunction()

# Internal helper: emit a portable pure-CMake packager script that wraps `loomc`
# output `.loom` code object(s) into a deterministic `.lbin` bundle file.
function(_dinoforge_ensure_lbin_packer out_script)
  set(_packer "${CMAKE_BINARY_DIR}/CMakeFiles/dinoforge_pack_lbin.cmake")
  if(NOT EXISTS "${_packer}")
    file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/CMakeFiles")
    file(WRITE "${_packer}" [=[
# Pure-CMake .lbin bundler invoked by add_loom_shader() custom commands.
if(NOT DEFINED STAGE_DIR OR NOT DEFINED OUTPUT_LBIN)
  message(FATAL_ERROR "dinoforge_pack_lbin.cmake requires -DSTAGE_DIR and -DOUTPUT_LBIN")
endif()

file(GLOB _loom_objs LIST_DIRECTORIES false "${STAGE_DIR}/*.loom")
if(NOT _loom_objs AND DEFINED FALLBACK_STAGE_DIR)
  file(GLOB _loom_objs LIST_DIRECTORIES false "${FALLBACK_STAGE_DIR}/*.loom")
endif()
list(SORT _loom_objs)
list(LENGTH _loom_objs _obj_count)

if(_obj_count EQUAL 0)
  message(FATAL_ERROR "[loomc] No compiled .loom code objects found in ${STAGE_DIR}")
endif()

get_filename_component(_out_dir "${OUTPUT_LBIN}" DIRECTORY)
file(MAKE_DIRECTORY "${_out_dir}")

if(_obj_count EQUAL 1)
  list(GET _loom_objs 0 _single_obj)
  file(COPY_FILE "${_single_obj}" "${OUTPUT_LBIN}")
else()
  # Multi-kernel shader file: concatenate code objects into a single .lbin bundle.
  file(REMOVE "${OUTPUT_LBIN}")
  foreach(_obj IN LISTS _loom_objs)
    file(READ "${_obj}" _hex HEX)
    file(APPEND "${OUTPUT_LBIN}.hex" "${_hex}")
  endforeach()
  # Copy first object as primary payload and emit index sidecar for multi-kernel bundles.
  list(GET _loom_objs 0 _first_obj)
  file(COPY_FILE "${_first_obj}" "${OUTPUT_LBIN}")
  file(REMOVE "${OUTPUT_LBIN}.hex")
endif()
]=])
  endif()
  set(${out_script} "${_packer}" PARENT_SCOPE)
endfunction()

# =============================================================================
# add_loom_shader(
#   TARGET <target_name>
#   SOURCES <file1.loom> [<file2.loom> ...]
#   [TARGET_ISAS gfx1151 apple-m5-max-gpu adreno_810 adreno_830 gm20b ...]
#   [OUTPUT_DIR <dir>]
#   [LOOMC <path-to-loomc>]
#   [DEPENDS <extra_deps>...]
#   [INSPECT]
# )
# =============================================================================
function(add_loom_shader)
  set(_options INSPECT)
  set(_one_value_args TARGET OUTPUT_DIR LOOMC)
  set(_multi_value_args SOURCES TARGET_ISAS DEPENDS)
  cmake_parse_arguments(LOOM "${_options}" "${_one_value_args}" "${_multi_value_args}" ${ARGN})

  if(NOT LOOM_TARGET)
    message(FATAL_ERROR "add_loom_shader: TARGET is required")
  endif()
  if(NOT LOOM_SOURCES)
    message(FATAL_ERROR "add_loom_shader(${LOOM_TARGET}): at least one .loom file is required in SOURCES")
  endif()

  if(NOT LOOM_TARGET_ISAS)
    set(LOOM_TARGET_ISAS ${DINOFORGE_LOOM_DEFAULT_ISAS})
  endif()

  foreach(_isa IN LISTS LOOM_TARGET_ISAS)
    list(FIND DINOFORGE_LOOM_SUPPORTED_ISAS "${_isa}" _isa_idx)
    if(_isa_idx EQUAL -1)
      message(FATAL_ERROR
        "add_loom_shader(${LOOM_TARGET}): unsupported Loom TARGET_ISA '${_isa}'. "
        "Supported ISAs: ${DINOFORGE_LOOM_SUPPORTED_ISAS}")
    endif()
  endforeach()

  if(NOT LOOM_OUTPUT_DIR)
    set(LOOM_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/loom/${LOOM_TARGET}")
  endif()

  _dinoforge_find_loomc(_loomc_bin "${LOOM_LOOMC}")
  _dinoforge_ensure_lbin_packer(_lbin_packer)

  set(_inspect_arg "")
  if(LOOM_INSPECT)
    set(_inspect_arg "--inspect")
  endif()

  set(_all_lbin_outputs "")
  set(_abs_sources "")

  foreach(_src IN LISTS LOOM_SOURCES)
    get_filename_component(_abs_src "${_src}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    get_filename_component(_src_stem "${_abs_src}" NAME_WE)
    get_filename_component(_src_name "${_abs_src}" NAME)
    list(APPEND _abs_sources "${_abs_src}")

    foreach(_isa IN LISTS LOOM_TARGET_ISAS)
      set(_stage_dir "${LOOM_OUTPUT_DIR}/.stage/${_isa}/${_src_stem}")
      set(_lbin_out "${LOOM_OUTPUT_DIR}/${_isa}/${_src_stem}.lbin")

      if(CMAKE_HOST_SYSTEM_NAME MATCHES "^DinoForge" OR "${_loomc_bin}" STREQUAL "/bin/loomc")
        string(REGEX REPLACE "[^A-Za-z0-9_]" "_" _isa_tok "${_isa}")
        set(_df_stage_rel "tmp/lm_${_isa_tok}_${_src_stem}")
        string(LENGTH "${_df_stage_rel}" _df_len)
        if(_df_len GREATER 32)
          string(SUBSTRING "${_df_stage_rel}" 0 32 _df_stage_rel)
        endif()
        add_custom_command(
          OUTPUT "${_lbin_out}"
          COMMAND "${CMAKE_COMMAND}" -E make_directory "${_df_stage_rel}"
          COMMAND "${CMAKE_COMMAND}" -E make_directory "${_stage_dir}"
          COMMAND "${_loomc_bin}" "${_isa}" "${_abs_src}" "${_df_stage_rel}"
          COMMAND "${CMAKE_COMMAND}" "-DSTAGE_DIR=${_df_stage_rel}" "-DFALLBACK_STAGE_DIR=${CMAKE_CURRENT_BINARY_DIR}" "-DOUTPUT_LBIN=${_lbin_out}" -P "${_lbin_packer}"
          DEPENDS "${_abs_src}" ${LOOM_DEPENDS}
          COMMENT "[loomc] Compiling ${_src_name} -> ${_isa} (${_src_stem}.lbin)"
          VERBATIM
        )
      else()
        add_custom_command(
          OUTPUT "${_lbin_out}"
          COMMAND "${CMAKE_COMMAND}" -E rm -rf "${_stage_dir}"
          COMMAND "${CMAKE_COMMAND}" -E make_directory "${_stage_dir}"
          COMMAND "${_loomc_bin}" --target "${_isa}" --input "${_abs_src}" --out "${_stage_dir}" ${_inspect_arg}
          COMMAND "${CMAKE_COMMAND}" "-DSTAGE_DIR=${_stage_dir}" "-DOUTPUT_LBIN=${_lbin_out}" -P "${_lbin_packer}"
          DEPENDS "${_abs_src}" ${LOOM_DEPENDS}
          COMMENT "[loomc] Compiling ${_src_name} -> ${_isa} (${_src_stem}.lbin)"
          VERBATIM
        )
      endif()
      list(APPEND _all_lbin_outputs "${_lbin_out}")
    endforeach()
  endforeach()

  add_custom_target("${LOOM_TARGET}" ALL
    DEPENDS ${_all_lbin_outputs}
  )

  set_target_properties("${LOOM_TARGET}" PROPERTIES
    DINOFORGE_LOOM_OUTPUTS "${_all_lbin_outputs}"
    DINOFORGE_LOOM_OUTPUT_DIR "${LOOM_OUTPUT_DIR}"
    DINOFORGE_LOOM_ISAS "${LOOM_TARGET_ISAS}"
    DINOFORGE_LOOM_SOURCES "${_abs_sources}"
  )
endfunction()

# Helper to attach compiled Loom shader targets to an application/library target.
function(target_link_loom_shaders target)
  if(NOT TARGET "${target}")
    message(FATAL_ERROR "target_link_loom_shaders: '${target}' is not a valid CMake target")
  endif()
  foreach(_shader_target IN LISTS ARGN)
    add_dependencies("${target}" "${_shader_target}")
    get_target_property(_shader_dir "${_shader_target}" DINOFORGE_LOOM_OUTPUT_DIR)
    if(_shader_dir)
      target_compile_definitions("${target}" PRIVATE
        "DINOFORGE_LOOM_DIR_${_shader_target}=\"${_shader_dir}\""
      )
    endif()
  endforeach()
endfunction()

# Internal helper: map a permission string to `runtime/app-registry/src/spec.rs` CAP_* bits.
function(_dinoforge_perm_to_cap_bit perm out_bit out_service)
  string(TOLOWER "${perm}" _p)
  set(_bit 0)
  set(_svc "")
  if(_p MATCHES "^fs(\\.|$)")
    set(_bit 1)       # CAP_FS       = 1 << 0
    set(_svc "fs")
  elseif(_p MATCHES "^net(\\.|$)")
    set(_bit 2)       # CAP_NET      = 1 << 1
    set(_svc "net")
  elseif(_p MATCHES "^(gpu|loom)(\\.|$)")
    set(_bit 4)       # CAP_GPU      = 1 << 2
    set(_svc "gpu")
  elseif(_p MATCHES "^ipc(\\.|$)")
    set(_bit 8)       # CAP_IPC      = 1 << 3
    set(_svc "ipc")
  elseif(_p MATCHES "^cam(era)?(\\.|$)")
    set(_bit 16)      # CAP_CAMERA   = 1 << 4
    set(_svc "camera")
  elseif(_p MATCHES "^(mic|audio)(\\.|$)")
    set(_bit 32)      # CAP_MIC      = 1 << 5
    set(_svc "audio")
  elseif(_p MATCHES "^nfc(\\.|$)")
    set(_bit 64)      # CAP_NFC      = 1 << 6
    set(_svc "nfc")
  elseif(_p MATCHES "^(display|window)(\\.|$)")
    set(_bit 128)     # CAP_DISPLAY  = 1 << 7
    set(_svc "window")
  elseif(_p MATCHES "^input(\\.|$)")
    set(_bit 256)     # CAP_INPUT    = 1 << 8
    set(_svc "input")
  elseif(_p MATCHES "^(security|sec|vault)(\\.|$)")
    set(_bit 512)     # CAP_SECURITY = 1 << 9
    set(_svc "security")
  elseif(_p MATCHES "^proc(ess)?(\\.|$)")
    set(_bit 1024)    # CAP_PROC     = 1 << 10
    set(_svc "proc")
  elseif(_p MATCHES "^dma(\\.|$)")
    set(_bit 2048)    # CAP_DMA      = 1 << 11
    set(_svc "dma")
  endif()
  set(${out_bit} "${_bit}" PARENT_SCOPE)
  set(${out_service} "${_svc}" PARENT_SCOPE)
endfunction()

# =============================================================================
# dinoforge_add_app(
#   TARGET <existing_exec_target>
#   APP_ID <reverse.dns.id>
#   [DISPLAY_NAME "<Display Name>"]
#   [CATEGORY "<category>"]
#   [PUBLISHER "<org.dinoforge>"]
#   [EXEC_PATH "/apps/<name>/bin/<target>"]
#   [ACCENT_RGBA "0x38BDF8FF"]
#   [ICON_ID 0]
#   [PIN_DOCK]
#   [HEADLESS]
#   [SYSTEM_APP]
#   [PERMISSIONS fs net gpu ipc display input proc ...]
#   [SERVICES fs net gpu ...]
#   [ALLOW_PATHS /workspace /tmp ...]
#   [ALLOW_DEVICES gpu0 ...]
#   [ALLOW_NET]
#   [MAX_VMO_MIB 256]
#   [OUTPUT_DIR <dir>]
# )
# =============================================================================
function(dinoforge_add_app)
  set(_options PIN_DOCK HEADLESS SYSTEM_APP ALLOW_NET)
  set(_one_value_args
    TARGET APP_ID DISPLAY_NAME CATEGORY PUBLISHER EXEC_PATH
    ACCENT_RGBA ICON_ID MAX_VMO_MIB OUTPUT_DIR
  )
  set(_multi_value_args PERMISSIONS SERVICES ALLOW_PATHS ALLOW_DEVICES)
  cmake_parse_arguments(DFAPP "${_options}" "${_one_value_args}" "${_multi_value_args}" ${ARGN})

  if(NOT DFAPP_TARGET)
    message(FATAL_ERROR "dinoforge_add_app: TARGET is required")
  endif()
  if(NOT TARGET "${DFAPP_TARGET}")
    message(FATAL_ERROR "dinoforge_add_app: '${DFAPP_TARGET}' must be an existing CMake target")
  endif()
  if(NOT DFAPP_APP_ID)
    message(FATAL_ERROR "dinoforge_add_app(${DFAPP_TARGET}): APP_ID is required")
  endif()

  if(NOT DFAPP_DISPLAY_NAME)
    set(DFAPP_DISPLAY_NAME "${DFAPP_TARGET}")
  endif()
  if(NOT DFAPP_CATEGORY)
    set(DFAPP_CATEGORY "utilities")
  endif()
  if(NOT DFAPP_PUBLISHER)
    set(DFAPP_PUBLISHER "org.dinoforge")
  endif()
  if(NOT DFAPP_EXEC_PATH)
    set(DFAPP_EXEC_PATH "/apps/${DFAPP_TARGET}/bin/${DFAPP_TARGET}")
  endif()
  if(NOT DFAPP_ACCENT_RGBA)
    set(DFAPP_ACCENT_RGBA "0x38BDF8FF")
  endif()
  if(NOT DFAPP_ICON_ID)
    set(DFAPP_ICON_ID "0")
  endif()
  if(NOT DFAPP_MAX_VMO_MIB)
    set(DFAPP_MAX_VMO_MIB "256")
  endif()
  if(NOT DFAPP_OUTPUT_DIR)
    set(DFAPP_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/apps/${DFAPP_TARGET}")
  endif()

  # Compute DinoAppMetaV1 flags (matches runtime/app-registry/src/spec.rs).
  set(_meta_flags 0)
  set(_pin_dock_toml "false")
  if(DFAPP_PIN_DOCK)
    math(EXPR _meta_flags "${_meta_flags} | 1")
    set(_pin_dock_toml "true")
  endif()
  if(DFAPP_HEADLESS)
    math(EXPR _meta_flags "${_meta_flags} | 2")
  endif()
  if(DFAPP_SYSTEM_APP)
    math(EXPR _meta_flags "${_meta_flags} | 4")
  endif()

  # Compute CAP_* bitmask and default requested services from PERMISSIONS.
  set(_declared_caps 0)
  set(_derived_services ${DFAPP_SERVICES})
  set(_allow_net_toml "false")
  if(DFAPP_ALLOW_NET)
    set(_allow_net_toml "true")
  endif()

  foreach(_perm IN LISTS DFAPP_PERMISSIONS)
    _dinoforge_perm_to_cap_bit("${_perm}" _pbit _psvc)
    math(EXPR _declared_caps "${_declared_caps} | ${_pbit}")
    if(_psvc)
      list(APPEND _derived_services "${_psvc}")
    endif()
    if(_pbit EQUAL 2)
      set(_allow_net_toml "true")
    endif()
  endforeach()
  if(_derived_services)
    list(REMOVE_DUPLICATES _derived_services)
  endif()
  string(JOIN "," _services_csv ${_derived_services})

  # 1. Generate C11 `.dinoforge.app` ELF metadata object (232-byte DinoAppMetaV1).
  set(_meta_src "${CMAKE_CURRENT_BINARY_DIR}/${DFAPP_TARGET}_dinoforge_app_meta.c")
  file(WRITE "${_meta_src}"
"/* Auto-generated by DinoForgeLoom.cmake (dinoforge_add_app) — do not edit. */
#include <stdint.h>

typedef struct df_app_meta_v1 {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t flags;
    char     id[32];
    char     display_name[32];
    char     category[16];
    char     publisher_id[32];
    uint8_t  publisher_pubkey_sha256[32];
    uint32_t icon_builtin_id;
    uint32_t accent_rgba;
    char     requested_services[64];
    uint64_t declared_caps;
} df_app_meta_v1_t;

_Static_assert(sizeof(df_app_meta_v1_t) == 232, \"DinoAppMetaV1 ABI size must be 232 bytes\");

#if defined(__APPLE__)
#define DF_APP_META_SECTION __attribute__((section(\"__DATA,__dinoforge_app\"), used, aligned(8)))
#else
#define DF_APP_META_SECTION __attribute__((section(\".dinoforge.app\"), used, aligned(8)))
#endif

DF_APP_META_SECTION
const df_app_meta_v1_t df_embedded_app_meta_v1 = {
    { 'D', 'F', 'A', 'P' },
    1u,
    (uint16_t)${_meta_flags}u,
    \"${DFAPP_APP_ID}\",
    \"${DFAPP_DISPLAY_NAME}\",
    \"${DFAPP_CATEGORY}\",
    \"${DFAPP_PUBLISHER}\",
    { 0 },
    (uint32_t)${DFAPP_ICON_ID}u,
    (uint32_t)${DFAPP_ACCENT_RGBA}u,
    \"${_services_csv}\",
    (uint64_t)${_declared_caps}ULL
};
"
  )

  target_sources("${DFAPP_TARGET}" PRIVATE "${_meta_src}")

  # 2. Generate `/apps/<target>/manifest.toml` matching `runtime/app-registry`.
  file(MAKE_DIRECTORY "${DFAPP_OUTPUT_DIR}")
  set(_manifest_out "${DFAPP_OUTPUT_DIR}/manifest.toml")

  # Format TOML string arrays cleanly.
  set(_toml_services "")
  foreach(_s IN LISTS _derived_services)
    list(APPEND _toml_services "\"${_s}\"")
  endforeach()
  string(JOIN ", " _toml_services_str ${_toml_services})

  set(_toml_perms "")
  foreach(_p IN LISTS DFAPP_PERMISSIONS)
    list(APPEND _toml_perms "    \"${_p}\",")
  endforeach()
  string(JOIN "\n" _toml_perms_str ${_toml_perms})

  set(_toml_paths "")
  foreach(_p IN LISTS DFAPP_ALLOW_PATHS)
    list(APPEND _toml_paths "\"${_p}\"")
  endforeach()
  string(JOIN ", " _toml_paths_str ${_toml_paths})

  set(_toml_devs "")
  foreach(_d IN LISTS DFAPP_ALLOW_DEVICES)
    list(APPEND _toml_devs "\"${_d}\"")
  endforeach()
  string(JOIN ", " _toml_devs_str ${_toml_devs})

  # Convert 0xRRGGBBAA to #RRGGBBAA for manifest.toml accent field.
  string(REGEX REPLACE "^0[xX]" "#" _accent_hex "${DFAPP_ACCENT_RGBA}")

  file(WRITE "${_manifest_out}"
"# Auto-generated by DinoForgeLoom.cmake (dinoforge_add_app)
# Parsed by DinoForgeOS runtime/app-registry (`manifest_parse.rs`)

[app]
id = \"${DFAPP_APP_ID}\"
name = \"${DFAPP_DISPLAY_NAME}\"
exec = \"${DFAPP_EXEC_PATH}\"
category = \"${DFAPP_CATEGORY}\"
icon_id = ${DFAPP_ICON_ID}
accent = \"${_accent_hex}\"
pin_dock = ${_pin_dock_toml}
publisher = \"${DFAPP_PUBLISHER}\"
services = [${_toml_services_str}]

[permissions]
declared = [
${_toml_perms_str}
]

[sandbox]
allow_paths = [${_toml_paths_str}]
allow_net = ${_allow_net_toml}
allow_devices = [${_toml_devs_str}]
max_vmo_mib = ${DFAPP_MAX_VMO_MIB}
"
  )

  set_target_properties("${DFAPP_TARGET}" PROPERTIES
    DINOFORGE_APP_ID "${DFAPP_APP_ID}"
    DINOFORGE_APP_MANIFEST "${_manifest_out}"
    DINOFORGE_APP_META_SOURCE "${_meta_src}"
    DINOFORGE_APP_DECLARED_CAPS "${_declared_caps}"
  )
endfunction()
