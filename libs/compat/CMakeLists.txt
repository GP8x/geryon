add_library(geryon_compat src/compat.cc)
add_library(geryon::compat ALIAS geryon_compat)
add_dependencies(geryon_compat geryon_profiles_inc)
target_include_directories(geryon_compat
  PUBLIC include
  PRIVATE "${CMAKE_BINARY_DIR}/generated")
target_link_libraries(geryon_compat PUBLIC geryon::base)
target_sources(geryon_compat PRIVATE "${GERYON_PROFILES_INC}")
geryon_target_defaults(geryon_compat)
