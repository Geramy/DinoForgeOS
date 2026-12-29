# =============================================================================
# DinoForgePackage.cmake — First-Class `.dpk` Packaging Plugin for CMake
#
# Provides:
#   dinoforge_package(
#     [TARGET <exec_target>]
#     [NAME <pkg_name>]
#     [VERSION <semver>]
#     [ARCH <aarch64|x86_64|any>]
#     [ABI_VERSION <int>]
#     [LICENSE <spdx>]
#     [DESCRIPTION "<text>"]
#     [PUBLISHER "<publisher_id>"]
#     [DISPLAY_NAME "<Display Name>"]
#     [CATEGORY "<category>"]
#     [EXEC_PATH <bin/app>]
#     [PIN_DOCK]
#     [MANIFEST <path/to/Package.toml>]
#     [SHADERS <shader1.loom> ...]
#     [SHADER_TARGETS <loom_target> ...]
#     [READ_PATHS </path> ...]
#     [WRITE_PATHS </path> ...]
#     [MAX_VMO_MIB <int>]
#     [ALLOW_NET]
#     [OUTBOUND_PORTS <port> ...]
#     [LISTEN_PORTS <port> ...]
#     [ALLOW_HOSTS <host> ...]
#     [ALLOW_DEVICES <dev> ...]
#     [REQUESTED_SERVICES <svc> ...]
#     [EXPOSED_SERVICES <svc> ...]
#     [DEPENDS <name=req> ...]
#     [PROVIDES <cap> ...]
#     [ASSETS <file_or_dir> ...]
#     [STAGE_DIR <dir>]
#     [OUTPUT_DPK <file.dpk>]
#     [DINOPKG <path-to-dinopkg>]
#     [KEY <publisher.key>]
#     [CERT <publisher.cert>]
#     [HUB <https://hub.dinoforge.org>]
#     [WATCH]
#   )
#
# Generates CMake custom targets:
#   - `dpk-check`  : Stages artifacts + runs `dinopkg check` (manifest, elf_audit, W^X, loomc)
#   - `dpk`        : Runs `dpk-check` + builds deterministic BLAKE3 + zstd `.dpk` via `dinopkg pack`
#   - `dpk-submit` : Submits `.dpk` to DinoPkg Hub via `dinopkg submit`
# =============================================================================
include_guard(GLOBAL)

function(_dinoforge_find_dinopkg out_var override_path)
  if(override_path AND NOT "${override_path}" STREQUAL "")
    set(${out_var} "${override_path}" PARENT_SCOPE)
    return()
  endif()

  if(DEFINED DINOFORGE_DINOPKG AND NOT "${DINOFORGE_DINOPKG}" STREQUAL "")
    set(${out_var} "${DINOFORGE_DINOPKG}" PARENT_SCOPE)
    return()
  endif()

  if(DEFINED ENV{DINOPKG_BIN} AND NOT "$ENV{DINOPKG_BIN}" STREQUAL "")
    set(${out_var} "$ENV{DINOPKG_BIN}" PARENT_SCOPE)
    return()
  endif()

  find_program(_found_dinopkg
    NAMES dinopkg
    HINTS "$ENV{HOME}/.cargo/bin" "/bin" "/sdk/bin" "/usr/local/bin"
  )
  if(_found_dinopkg)
    set(DINOFORGE_DINOPKG "${_found_dinopkg}" CACHE FILEPATH "Path to dinopkg CLI")
    set(${out_var} "${_found_dinopkg}" PARENT_SCOPE)
  else()
    set(${out_var} "dinopkg" PARENT_SCOPE)
  endif()
endfunction()

function(_dinoforge_detect_arch out_var)
  string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _proc)
  if(_proc MATCHES "^(aarch64|arm64)$")
    set(${out_var} "aarch64" PARENT_SCOPE)
  elseif(_proc MATCHES "^(x86_64|amd64)$")
    set(${out_var} "x86_64" PARENT_SCOPE)
  else()
    set(${out_var} "any" PARENT_SCOPE)
  endif()
endfunction()

function(_dinoforge_toml_array items out_str)
  set(_quoted "")
  foreach(_item IN LISTS items)
    string(REPLACE "\\" "\\\\" _esc "${_item}")
    string(REPLACE "\"" "\\\"" _esc "${_esc}")
    list(APPEND _quoted "\"${_esc}\"")
  endforeach()
  string(JOIN ", " _joined ${_quoted})
  set(${out_str} "[${_joined}]" PARENT_SCOPE)
endfunction()

function(_dinoforge_toml_int_array items out_str)
  string(JOIN ", " _joined ${items})
  set(${out_str} "[${_joined}]" PARENT_SCOPE)
endfunction()

function(dinoforge_package)
  set(_options ALLOW_NET PIN_DOCK HEADLESS WATCH)
  set(_one_value_args
    TARGET NAME VERSION ARCH ABI_VERSION LICENSE DESCRIPTION PUBLISHER
    DISPLAY_NAME CATEGORY EXEC_PATH MAX_VMO_MIB MANIFEST STAGE_DIR OUTPUT_DPK
    DINOPKG KEY CERT HUB
  )
  set(_multi_value_args
    SHADERS SHADER_TARGETS READ_PATHS WRITE_PATHS OUTBOUND_PORTS LISTEN_PORTS
    ALLOW_HOSTS ALLOW_DEVICES REQUESTED_SERVICES EXPOSED_SERVICES
    DEPENDS PROVIDES ASSETS
  )
  cmake_parse_arguments(DFPKG "${_options}" "${_one_value_args}" "${_multi_value_args}" ${ARGN})

  if(NOT DFPKG_NAME)
    if(DFPKG_TARGET)
      set(DFPKG_NAME "${DFPKG_TARGET}")
    elseif(PROJECT_NAME)
      set(DFPKG_NAME "${PROJECT_NAME}")
    else()
      message(FATAL_ERROR "dinoforge_package: NAME or TARGET is required")
    endif()
  endif()

  if(NOT DFPKG_VERSION)
    if(PROJECT_VERSION AND NOT "${PROJECT_VERSION}" STREQUAL "")
      set(DFPKG_VERSION "${PROJECT_VERSION}")
    else()
      set(DFPKG_VERSION "0.1.0")
    endif()
  endif()

  if(NOT DFPKG_ARCH)
    _dinoforge_detect_arch(DFPKG_ARCH)
  endif()

  if(NOT DFPKG_ABI_VERSION)
    set(DFPKG_ABI_VERSION "1")
  endif()

  if(NOT DFPKG_LICENSE)
    set(DFPKG_LICENSE "MIT")
  endif()

  if(NOT DFPKG_DESCRIPTION)
    set(DFPKG_DESCRIPTION "DinoForgeOS application package")
  endif()

  if(NOT DFPKG_PUBLISHER)
    set(DFPKG_PUBLISHER "org.dinoforge")
  endif()

  if(NOT DFPKG_DISPLAY_NAME)
    set(DFPKG_DISPLAY_NAME "${DFPKG_NAME}")
  endif()

  if(NOT DFPKG_CATEGORY)
    set(DFPKG_CATEGORY "utilities")
  endif()

  if(NOT DFPKG_EXEC_PATH)
    if(DFPKG_TARGET)
      set(DFPKG_EXEC_PATH "bin/${DFPKG_TARGET}")
    else()
      set(DFPKG_EXEC_PATH "bin/${DFPKG_NAME}")
    endif()
  endif()

  if(NOT DFPKG_STAGE_DIR)
    set(DFPKG_STAGE_DIR "${CMAKE_CURRENT_BINARY_DIR}/dpk_stage/${DFPKG_NAME}")
  endif()

  if(NOT DFPKG_OUTPUT_DPK)
    set(DFPKG_OUTPUT_DPK "${CMAKE_CURRENT_BINARY_DIR}/${DFPKG_NAME}-${DFPKG_VERSION}-${DFPKG_ARCH}.dpk")
  endif()

  _dinoforge_find_dinopkg(_dinopkg_bin "${DFPKG_DINOPKG}")

  # Gather all `.loom` shader sources from SHADERS and SHADER_TARGETS.
  set(_shader_specs "")
  set(_shader_copy_pairs "")
  set(_shader_deps "")

  foreach(_sh IN LISTS DFPKG_SHADERS)
    if(_sh MATCHES "^([^:]+):([^:]+):([^:]+):(.+)$")
      set(_sh_name "${CMAKE_MATCH_1}")
      set(_sh_stage "${CMAKE_MATCH_2}")
      set(_sh_entry "${CMAKE_MATCH_3}")
      set(_sh_src "${CMAKE_MATCH_4}")
    else()
      set(_sh_src "${_sh}")
      get_filename_component(_sh_name "${_sh_src}" NAME_WE)
      set(_sh_stage "compute")
      set(_sh_entry "${_sh_name}")
    endif()
    get_filename_component(_abs_sh "${_sh_src}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    get_filename_component(_sh_file "${_abs_sh}" NAME)
    set(_rel_sh "shaders/${_sh_file}")
    list(APPEND _shader_specs "${_sh_name}|${_rel_sh}|${_sh_stage}|${_sh_entry}")
    list(APPEND _shader_copy_pairs "${_abs_sh}|${_rel_sh}")
    list(APPEND _shader_deps "${_abs_sh}")
  endforeach()

  foreach(_stgt IN LISTS DFPKG_SHADER_TARGETS)
    if(TARGET "${_stgt}")
      list(APPEND _shader_deps "${_stgt}")
      get_target_property(_tgt_sources "${_stgt}" DINOFORGE_LOOM_SOURCES)
      if(_tgt_sources)
        foreach(_abs_sh IN LISTS _tgt_sources)
          get_filename_component(_sh_name "${_abs_sh}" NAME_WE)
          get_filename_component(_sh_file "${_abs_sh}" NAME)
          set(_rel_sh "shaders/${_sh_file}")
          set(_spec "${_sh_name}|${_rel_sh}|compute|${_sh_name}")
          list(FIND _shader_specs "${_spec}" _exists_idx)
          if(_exists_idx EQUAL -1)
            list(APPEND _shader_specs "${_spec}")
            list(APPEND _shader_copy_pairs "${_abs_sh}|${_rel_sh}")
          endif()
        endforeach()
      endif()
    else()
      message(FATAL_ERROR "dinoforge_package(${DFPKG_NAME}): SHADER_TARGETS entry '${_stgt}' is not a valid CMake target")
    endif()
  endforeach()

  file(MAKE_DIRECTORY "${DFPKG_STAGE_DIR}")
  set(_staged_manifest "${DFPKG_STAGE_DIR}/Package.toml")

  if(DFPKG_MANIFEST)
    get_filename_component(_abs_manifest "${DFPKG_MANIFEST}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    configure_file("${_abs_manifest}" "${_staged_manifest}" COPYONLY)
  else()
    _dinoforge_toml_array("${DFPKG_PROVIDES}" _provides_toml)
    _dinoforge_toml_array("${DFPKG_READ_PATHS}" _read_paths_toml)
    _dinoforge_toml_array("${DFPKG_WRITE_PATHS}" _write_paths_toml)
    _dinoforge_toml_array("${DFPKG_ALLOW_HOSTS}" _allow_hosts_toml)
    _dinoforge_toml_array("${DFPKG_ALLOW_DEVICES}" _allow_devs_toml)
    _dinoforge_toml_array("${DFPKG_REQUESTED_SERVICES}" _req_svc_toml)
    _dinoforge_toml_array("${DFPKG_EXPOSED_SERVICES}" _exp_svc_toml)
    _dinoforge_toml_int_array("${DFPKG_OUTBOUND_PORTS}" _out_ports_toml)
    _dinoforge_toml_int_array("${DFPKG_LISTEN_PORTS}" _listen_ports_toml)

    set(_allow_net_toml "false")
    if(DFPKG_ALLOW_NET OR DFPKG_OUTBOUND_PORTS OR DFPKG_LISTEN_PORTS OR DFPKG_ALLOW_HOSTS)
      set(_allow_net_toml "true")
    endif()

    set(_pin_dock_toml "false")
    if(DFPKG_PIN_DOCK)
      set(_pin_dock_toml "true")
    endif()

    set(_deps_toml "")
    if(DFPKG_DEPENDS)
      set(_deps_toml "\n[dependencies]\n")
      foreach(_dep IN LISTS DFPKG_DEPENDS)
        if(_dep MATCHES "^([^=]+)=(.+)$")
          set(_deps_toml "${_deps_toml}${CMAKE_MATCH_1} = \"${CMAKE_MATCH_2}\"\n")
        else()
          set(_deps_toml "${_deps_toml}${_dep} = \"*\"\n")
        endif()
      endforeach()
    endif()

    set(_max_vmo_line "")
    if(DFPKG_MAX_VMO_MIB)
      set(_max_vmo_line "max_vmo_mib = ${DFPKG_MAX_VMO_MIB}\n")
    endif()

    set(_shaders_toml "")
    foreach(_spec IN LISTS _shader_specs)
      string(REPLACE "|" ";" _parts "${_spec}")
      list(GET _parts 0 _s_name)
      list(GET _parts 1 _s_src)
      list(GET _parts 2 _s_stage)
      list(GET _parts 3 _s_entry)
      set(_shaders_toml "${_shaders_toml}
[[loom_shaders]]
name = \"${_s_name}\"
source = \"${_s_src}\"
stage = \"${_s_stage}\"
entry = \"${_s_entry}\"
")
    endforeach()

    set(_entrypoints_toml "")
    if(NOT DFPKG_HEADLESS)
      set(_entrypoints_toml "
[[entrypoints]]
id = \"${DFPKG_NAME}\"
name = \"${DFPKG_DISPLAY_NAME}\"
exec = \"${DFPKG_EXEC_PATH}\"
category = \"${DFPKG_CATEGORY}\"
pin_dock = ${_pin_dock_toml}
")
    endif()

    file(WRITE "${_staged_manifest}"
"# Auto-generated by DinoForgePackage.cmake (dinoforge_package)
name = \"${DFPKG_NAME}\"
version = \"${DFPKG_VERSION}\"
arch = \"${DFPKG_ARCH}\"
abi_version = ${DFPKG_ABI_VERSION}
license = \"${DFPKG_LICENSE}\"
description = \"${DFPKG_DESCRIPTION}\"
publisher_id = \"${DFPKG_PUBLISHER}\"
provides = ${_provides_toml}
${_deps_toml}
[permissions.net]
allow = ${_allow_net_toml}
outbound_ports = ${_out_ports_toml}
listen_ports = ${_listen_ports_toml}
allow_hosts = ${_allow_hosts_toml}

[permissions.fs]
read_paths = ${_read_paths_toml}
write_paths = ${_write_paths_toml}
${_max_vmo_line}
[permissions.device]
allow_devices = ${_allow_devs_toml}

[permissions.ipc]
requested_services = ${_req_svc_toml}
exposed_services = ${_exp_svc_toml}
${_shaders_toml}${_entrypoints_toml}"
    )
  endif()

  string(REGEX REPLACE "[^A-Za-z0-9_]" "_" _safe_name "${DFPKG_NAME}")
  set(_stage_script "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/dinoforge_stage_${_safe_name}.cmake")
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles")

  set(_copy_cmds "")
  foreach(_pair IN LISTS _shader_copy_pairs)
    string(REPLACE "|" ";" _p "${_pair}")
    list(GET _p 0 _src_file)
    list(GET _p 1 _rel_dst)
    get_filename_component(_rel_dir "${_rel_dst}" DIRECTORY)
    set(_copy_cmds "${_copy_cmds}
file(MAKE_DIRECTORY \"${DFPKG_STAGE_DIR}/${_rel_dir}\")
file(COPY_FILE \"${_src_file}\" \"${DFPKG_STAGE_DIR}/${_rel_dst}\")
")
  endforeach()

  foreach(_asset IN LISTS DFPKG_ASSETS)
    get_filename_component(_abs_asset "${_asset}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    set(_copy_cmds "${_copy_cmds}
file(COPY \"${_abs_asset}\" DESTINATION \"${DFPKG_STAGE_DIR}/assets\")
")
  endforeach()

  file(WRITE "${_stage_script}"
"# Auto-generated by DinoForgePackage.cmake
if(DEFINED BIN_FILE AND NOT \"\${BIN_FILE}\" STREQUAL \"\")
  get_filename_component(_bin_dir \"${DFPKG_STAGE_DIR}/${DFPKG_EXEC_PATH}\" DIRECTORY)
  file(MAKE_DIRECTORY \"\${_bin_dir}\")
  file(COPY_FILE \"\${BIN_FILE}\" \"${DFPKG_STAGE_DIR}/${DFPKG_EXEC_PATH}\")
  file(CHMOD \"${DFPKG_STAGE_DIR}/${DFPKG_EXEC_PATH}\"
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()
${_copy_cmds}
"
  )

  set(_bin_arg "")
  set(_target_deps "")
  if(DFPKG_TARGET)
    if(NOT TARGET "${DFPKG_TARGET}")
      message(FATAL_ERROR "dinoforge_package(${DFPKG_NAME}): TARGET '${DFPKG_TARGET}' is not a valid CMake target")
    endif()
    set(_bin_arg "-DBIN_FILE=$<TARGET_FILE:${DFPKG_TARGET}>")
    list(APPEND _target_deps "${DFPKG_TARGET}")
  endif()
  list(APPEND _target_deps ${_shader_deps})

  set(_check_target "dpk-check")
  set(_pack_target "dpk")
  set(_submit_target "dpk-submit")
  if(TARGET "dpk")
    set(_check_target "${_safe_name}-dpk-check")
    set(_pack_target "${_safe_name}-dpk")
    set(_submit_target "${_safe_name}-dpk-submit")
  endif()

  add_custom_target("${_check_target}"
    COMMAND "${CMAKE_COMMAND}" "${_bin_arg}" -P "${_stage_script}"
    COMMAND "${_dinopkg_bin}" check --root "${DFPKG_STAGE_DIR}"
    DEPENDS ${_target_deps}
    COMMENT "[dinopkg] Checking package ${DFPKG_NAME} (manifest, ELF audit, W^X, Loom shaders)"
    VERBATIM
  )

  set(_pack_cmd "${_dinopkg_bin}" pack --root "${DFPKG_STAGE_DIR}" --out "${DFPKG_OUTPUT_DPK}")
  if(DFPKG_KEY)
    list(APPEND _pack_cmd --key "${DFPKG_KEY}")
  endif()

  add_custom_target("${_pack_target}"
    COMMAND ${_pack_cmd}
    DEPENDS "${_check_target}"
    BYPRODUCTS "${DFPKG_OUTPUT_DPK}"
    COMMENT "[dinopkg] Packing ${DFPKG_OUTPUT_DPK}"
    VERBATIM
  )

  set(_submit_cmd "${_dinopkg_bin}" submit "${DFPKG_OUTPUT_DPK}")
  if(DFPKG_CERT)
    list(APPEND _submit_cmd --cert "${DFPKG_CERT}")
  endif()
  if(DFPKG_KEY)
    list(APPEND _submit_cmd --key "${DFPKG_KEY}")
  endif()
  if(DFPKG_HUB)
    list(APPEND _submit_cmd --hub "${DFPKG_HUB}")
  endif()
  if(DFPKG_WATCH)
    list(APPEND _submit_cmd --watch)
  endif()

  add_custom_target("${_submit_target}"
    COMMAND ${_submit_cmd}
    DEPENDS "${_pack_target}"
    COMMENT "[dinopkg] Submitting ${DFPKG_OUTPUT_DPK}"
    VERBATIM
  )

  if(NOT "${_pack_target}" STREQUAL "dpk")
    add_dependencies(dpk-check "${_check_target}")
    add_dependencies(dpk "${_pack_target}")
    add_dependencies(dpk-submit "${_submit_target}")
  endif()
endfunction()
