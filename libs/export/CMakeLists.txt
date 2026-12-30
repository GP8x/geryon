# Export: a program written out as GZF, its original file with patches, raw bytes,
# Intel HEX, S-records, and more; for the window, the CLI and scripts.
add_library(geryon_export
  src/c_export.cc
  src/c_helpers.cc
  src/export.cc
  src/hex_records.cc
  src/listing_export.cc
  src/xml_export.cc)
add_library(geryon::export ALIAS geryon_export)
target_include_directories(geryon_export PUBLIC include PRIVATE src)
target_link_libraries(geryon_export PUBLIC geryon::base geryon::program PRIVATE geryon::db geryon::decomp geryon::edit geryon::listing geryon::copy)
geryon_target_defaults(geryon_export)

# Ghidra's PROGRAM.DTD, which heads every XML export (third_party/ghidra-xml), as a C++ string.
set(_geryon_program_dtd "${PROJECT_SOURCE_DIR}/third_party/ghidra-xml/12.2/PROGRAM.DTD")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_geryon_program_dtd}")
file(READ "${_geryon_program_dtd}" _geryon_dtd_text)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/generated/program_dtd.inc"
  "// Generated from third_party/ghidra-xml/12.2/PROGRAM.DTD by libs/export/CMakeLists.txt.\n"
  "constexpr std::string_view kProgramDtd = R\"GYDTD(${_geryon_dtd_text})GYDTD\";\n")
target_include_directories(geryon_export PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
