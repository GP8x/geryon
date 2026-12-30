# libsla: Ghidra's C++ Sleigh engine, built from the vendored sources.
# File list = LIBSLA_NAMES from Ghidra's decompile/cpp/Makefile (CORE + SLEIGH + extras).

set(_ghidra_sla_names
  # CORE
  xml marshal space float address pcoderaw translate opcodes globalcontext
  # SLEIGH
  sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern
  semantics context slaformat compression filemanage
  # extras listed in LIBSLA_NAMES
  loadimage memstate emulate opbehavior)

list(TRANSFORM _ghidra_sla_names PREPEND "${GERYON_GHIDRA_CPP_SOURCE}/" OUTPUT_VARIABLE _ghidra_sla_sources)
list(TRANSFORM _ghidra_sla_sources APPEND ".cc")

add_library(ghidra_sla STATIC ${_ghidra_sla_sources})
add_library(geryon::ghidra_sla ALIAS ghidra_sla)

# Ghidra builds this code as C++11. It relies on two's-complement signed shifts (e.g.
# sign_extend in address.hh), which are undefined behaviour before C++20 and are reported
# by UBSan; C++20 defines them (P1236), so the vendored code is compiled as C++20.
# Its warnings are silenced; Geryon code sees these headers as system headers.
set_target_properties(ghidra_sla PROPERTIES CXX_STANDARD 20 CXX_EXTENSIONS OFF)
target_compile_options(ghidra_sla PRIVATE -w)
target_include_directories(ghidra_sla SYSTEM PUBLIC "${GERYON_GHIDRA_CPP_SOURCE}")
target_link_libraries(ghidra_sla PUBLIC ZLIB::ZLIB)
target_compile_definitions(ghidra_sla PUBLIC
  GERYON_GHIDRA_CPP_VERSION="${GERYON_GHIDRA_CPP_VERSION}")

# The Python bindings' library.
if(GERYON_BUILD_SCRIPTING)
  add_subdirectory(nanobind)
endif()

# The GUI's docking.
if(GERYON_BUILD_GUI)
  add_subdirectory(qt-ads)
endif()
