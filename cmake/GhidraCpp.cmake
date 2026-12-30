# Selects the vendored Ghidra C++ release and applies the patch queue.
#
# Sets:
#   GERYON_GHIDRA_CPP_VERSION   release being built against (e.g. the newest vendored one)
#   GERYON_GHIDRA_CPP_SOURCE    directory holding that release's (patched) C++ sources

include_guard(GLOBAL)

# Anchored to this file, not CMAKE_SOURCE_DIR, so Geryon also builds as a subproject.
get_filename_component(_geryon_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(_ghidra_cpp_root "${_geryon_root}/third_party/ghidra-cpp")

if(NOT GERYON_GHIDRA_CPP_VERSION)
  file(GLOB _ghidra_cpp_versions LIST_DIRECTORIES true RELATIVE "${_ghidra_cpp_root}"
       "${_ghidra_cpp_root}/*")
  list(FILTER _ghidra_cpp_versions INCLUDE REGEX "^[0-9]+\\.[0-9]+(\\.[0-9]+)?$")
  if(NOT _ghidra_cpp_versions)
    message(FATAL_ERROR "No vendored Ghidra C++ found under ${_ghidra_cpp_root}. "
                        "Run tools/ghidra-compat/vendor-cpp.sh <ghidra-install>.")
  endif()
  list(SORT _ghidra_cpp_versions COMPARE NATURAL)
  list(GET _ghidra_cpp_versions -1 _ghidra_cpp_newest)
  set(GERYON_GHIDRA_CPP_VERSION "${_ghidra_cpp_newest}" CACHE STRING "" FORCE)
endif()

set(_pristine "${_ghidra_cpp_root}/${GERYON_GHIDRA_CPP_VERSION}/cpp")
if(NOT IS_DIRECTORY "${_pristine}")
  message(FATAL_ERROR "Vendored Ghidra C++ ${GERYON_GHIDRA_CPP_VERSION} not found at ${_pristine}")
endif()

# Patch queue: applied to a copy in the build tree, so the vendored tree stays pristine.
file(GLOB _ghidra_cpp_patches "${_ghidra_cpp_root}/patches/*.patch")
list(SORT _ghidra_cpp_patches)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             "${_ghidra_cpp_root}/patches" ${_ghidra_cpp_patches})

if(_ghidra_cpp_patches)
  set(_patched "${CMAKE_BINARY_DIR}/ghidra-cpp/${GERYON_GHIDRA_CPP_VERSION}")
  # Re-create the patched copy only when the pristine tree or a patch changed; otherwise
  # every reconfigure would touch the patched headers and rebuild all of libsla.
  set(_stamp_inputs "${_pristine}/../MANIFEST.sha256" ${_ghidra_cpp_patches})
  set(_stamp "")
  foreach(_f IN LISTS _stamp_inputs)
    file(SHA256 "${_f}" _h)
    string(APPEND _stamp "${_h}\n")
  endforeach()
  set(_stamp_file "${_patched}.stamp")
  set(_old_stamp "")
  if(EXISTS "${_stamp_file}")
    file(READ "${_stamp_file}" _old_stamp)
  endif()
  if(NOT _stamp STREQUAL _old_stamp OR NOT IS_DIRECTORY "${_patched}")
    file(REMOVE_RECURSE "${_patched}")
    file(COPY "${_pristine}/" DESTINATION "${_patched}")
    find_program(GERYON_PATCH patch REQUIRED)
    foreach(_patch IN LISTS _ghidra_cpp_patches)
      execute_process(
        COMMAND "${GERYON_PATCH}" -p1 --forward --batch --input "${_patch}"
        WORKING_DIRECTORY "${_patched}"
        RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _out)
      if(NOT _rc EQUAL 0)
        file(REMOVE_RECURSE "${_patched}")
        message(FATAL_ERROR "Patch ${_patch} does not apply to Ghidra C++ "
                            "${GERYON_GHIDRA_CPP_VERSION}:\n${_out}")
      endif()
    endforeach()
    file(WRITE "${_stamp_file}" "${_stamp}")
  endif()
  set(GERYON_GHIDRA_CPP_SOURCE "${_patched}")
else()
  set(GERYON_GHIDRA_CPP_SOURCE "${_pristine}")
endif()

list(LENGTH _ghidra_cpp_patches _npatches)
message(STATUS "Ghidra C++ ${GERYON_GHIDRA_CPP_VERSION} (${_npatches} patches): ${GERYON_GHIDRA_CPP_SOURCE}")
