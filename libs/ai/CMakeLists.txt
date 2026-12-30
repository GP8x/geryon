# The AI: OpenAI-compatible endpoints over libcurl, profiles and keys, and what may reach them.

# The built-in prompts, carried inside the library.
file(GLOB _geryon_prompts CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/prompts/*.mustache")
set(_geryon_prompts_embedded "${CMAKE_CURRENT_BINARY_DIR}/embedded_prompts.cc")
set(_geryon_prompts_embedder "${PROJECT_SOURCE_DIR}/tools/build/embed_prompts.py")
add_custom_command(
  OUTPUT "${_geryon_prompts_embedded}"
  COMMAND Python3::Interpreter -I "${_geryon_prompts_embedder}" --out "${_geryon_prompts_embedded}" ${_geryon_prompts}
  DEPENDS ${_geryon_prompts} "${_geryon_prompts_embedder}"
  COMMENT "Embedding the built-in AI prompts"
  VERBATIM)

add_library(geryon_ai
  src/ai_settings.cc
  src/client.cc
  src/endpoints.cc
  src/keys.cc
  src/failure.cc
  src/probe.cc
  src/profile.cc
  src/prompts.cc
  src/service.cc
  src/sse.cc
  src/template.cc
  src/transport.cc
  "${_geryon_prompts_embedded}")
add_library(geryon::ai ALIAS geryon_ai)
target_include_directories(geryon_ai PUBLIC include PRIVATE src)
target_link_libraries(geryon_ai PUBLIC geryon::base geryon::settings nlohmann_json::nlohmann_json PRIVATE CURL::libcurl PkgConfig::LIBSECRET geryon::tomlplusplus)
geryon_target_defaults(geryon_ai)
