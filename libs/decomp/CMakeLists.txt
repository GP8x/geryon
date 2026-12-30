# The decompiler: Ghidra's installed `decompile` process, driven natively.
add_library(geryon_decomp
  src/cache.cc
  src/computed.cc
  src/dalvik.cc
  src/dynamic_hash.cc
  src/decomp_settings.cc
  src/debug_dump.cc
  src/decompiler.cc
  src/high.cc
  src/high_text.cc
  src/inject.cc
  src/jvm.cc
  src/markup.cc
  src/marshal.cc
  src/pcode_graphs.cc
  src/pool.cc
  src/process.cc
  src/rule_bisect.cc
  src/seen_pcode.cc
  src/specs.cc
  src/structure.cc
  src/type_encoder.cc)
add_library(geryon::decomp ALIAS geryon_decomp)
target_include_directories(geryon_decomp PUBLIC include PRIVATE src)
target_link_libraries(geryon_decomp PUBLIC geryon::base geryon::compat geryon::graph geryon::settings geryon::program geryon::listing PRIVATE ZLIB::ZLIB)
geryon_target_defaults(geryon_decomp)
