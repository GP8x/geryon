add_library(geryon_demangle
  src/demangled.cc
  src/gnu.cc
  src/gnu_parser.cc
  src/microsoft.cc
  src/rust.cc)
add_library(geryon::demangle ALIAS geryon_demangle)
target_include_directories(geryon_demangle PUBLIC include PRIVATE src)
target_link_libraries(geryon_demangle PUBLIC geryon::base PRIVATE geryon::ghidra_env)
geryon_target_defaults(geryon_demangle)
