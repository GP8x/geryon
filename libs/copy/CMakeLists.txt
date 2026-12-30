# Copy As and paste: the clipboard's formats, for the window, scripts and the CLI.
add_library(geryon_copy
  src/checksums.cc
  src/formats.cc
  src/markup.cc)
add_library(geryon::copy ALIAS geryon_copy)
target_include_directories(geryon_copy PUBLIC include PRIVATE src)
target_link_libraries(geryon_copy PUBLIC geryon::base geryon::program PRIVATE geryon::listing geryon::search OpenSSL::Crypto nlohmann_json::nlohmann_json)
geryon_target_defaults(geryon_copy)
