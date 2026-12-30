# MCP: the Model Context Protocol's server, of both eras, over standard streams, the window's Unix
# socket and HTTP on the loopback; and a client for external servers' tools.
add_library(geryon_mcp
  src/client.cc
  src/http.cc
  src/server.cc
  src/stream.cc)
add_library(geryon::mcp ALIAS geryon_mcp)
target_include_directories(geryon_mcp PUBLIC include PRIVATE src)
target_link_libraries(geryon_mcp PUBLIC geryon::base nlohmann_json::nlohmann_json PRIVATE CURL::libcurl geryon::tomlplusplus Threads::Threads)
geryon_target_defaults(geryon_mcp)
