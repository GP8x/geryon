# nanobind, built from the vendored release: its non-templated core as a static library
# that the `geryon` module links, whether the module is built into the apps or into the wheel.

# robin-map's headers come with the release. nanobind's own CMake would import them for this
# directory only, and the library's users elsewhere couldn't resolve the target.
add_library(tsl::robin_map INTERFACE IMPORTED GLOBAL)
set_target_properties(tsl::robin_map PROPERTIES
  INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/${GERYON_NANOBIND_VERSION}/ext/robin_map/include")

nanobind_build_library(nanobind-static AS_SYSINCLUDE)
target_compile_options(nanobind-static PRIVATE -w)  # vendored code's warnings are its own
add_library(geryon::nanobind ALIAS nanobind-static)
