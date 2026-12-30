# Compatibility profiles -> generated C++ tables for libs/compat.
file(GLOB_RECURSE GERYON_PROFILE_FILES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ghidra-*/*.json")
set(GERYON_PROFILES_INC "${CMAKE_BINARY_DIR}/generated/geryon/compat/profiles.inc" CACHE INTERNAL "")

add_custom_command(
  OUTPUT "${GERYON_PROFILES_INC}"
  COMMAND Python3::Interpreter -I "${CMAKE_CURRENT_SOURCE_DIR}/../tools/ghidra-compat/codegen.py"
          "${CMAKE_CURRENT_SOURCE_DIR}" "${GERYON_PROFILES_INC}"
  DEPENDS ${GERYON_PROFILE_FILES} "${CMAKE_CURRENT_SOURCE_DIR}/../tools/ghidra-compat/codegen.py"
  COMMENT "Generating Ghidra compatibility profile tables"
  VERBATIM)
add_custom_target(geryon_profiles_inc DEPENDS "${GERYON_PROFILES_INC}")
