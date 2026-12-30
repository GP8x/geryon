# BinDiff interop: BinExport's files, written and read through the
# distribution's protobuf with code generated from the vendored binexport2.proto.
find_package(Protobuf REQUIRED)
set(_binexport_dir "${PROJECT_SOURCE_DIR}/third_party/binexport/2026-11-27")
set(_binexport_out "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${_binexport_out}")
add_custom_command(
  OUTPUT "${_binexport_out}/binexport2.pb.cc" "${_binexport_out}/binexport2.pb.h"
  COMMAND protobuf::protoc --cpp_out=${_binexport_out} -I ${_binexport_dir} ${_binexport_dir}/binexport2.proto
  DEPENDS "${_binexport_dir}/binexport2.proto"
  COMMENT "protoc binexport2.proto")
add_library(geryon_bindiff
  src/binexport.cc
  "${_binexport_out}/binexport2.pb.cc")
add_library(geryon::bindiff ALIAS geryon_bindiff)
target_include_directories(geryon_bindiff PUBLIC include PRIVATE src)
target_include_directories(geryon_bindiff SYSTEM PRIVATE "${_binexport_out}")
target_link_libraries(geryon_bindiff PUBLIC geryon::base geryon::listing geryon::program PRIVATE geryon::analysis protobuf::libprotobuf)
geryon_target_defaults(geryon_bindiff)
# protoc's code isn't Geryon's: its warnings aren't Geryon's either.
set_source_files_properties("${_binexport_out}/binexport2.pb.cc" PROPERTIES COMPILE_OPTIONS "-w")

# `.BinDiff` result files: Qt's SQL module, so a library of their own, which the
# command line links where Qt is there.
if(TARGET Qt6::Sql)
  add_library(geryon_bindiff_results src/bindiff_file.cc)
  add_library(geryon::bindiff_results ALIAS geryon_bindiff_results)
  target_include_directories(geryon_bindiff_results PUBLIC include PRIVATE src)
  target_link_libraries(geryon_bindiff_results PUBLIC geryon::base geryon::compare geryon::listing geryon::program PRIVATE geryon::bindiff geryon::analysis Qt6::Core Qt6::Sql)
  geryon_target_defaults(geryon_bindiff_results)
endif()
