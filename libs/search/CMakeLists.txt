find_package(PkgConfig REQUIRED)
pkg_check_modules(PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8)

add_library(geryon_search
  src/assembly.cc
  src/bytes.cc
  src/charset_rank.cc
  src/charsets.cc
  src/instructions.cc
  src/java_numbers.cc
  src/references.cc
  src/regex.cc
  src/scalars.cc
  src/string_model.cc
  src/strings.cc
  src/search.cc
  src/text.cc)
add_library(geryon::search ALIAS geryon_search)
target_include_directories(geryon_search PUBLIC include PRIVATE src)
target_link_libraries(geryon_search PUBLIC geryon::base geryon::program PRIVATE geryon::asm geryon::listing PkgConfig::PCRE2)
geryon_target_defaults(geryon_search)
