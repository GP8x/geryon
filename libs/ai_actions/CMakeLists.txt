# The AI's actions on a program: the context a prompt is given, the actions, their answers read
# into proposals, and the ChangeSets that apply them with their provenance records.
add_library(geryon_ai_actions
  src/actions.cc
  src/agent.cc
  src/batch.cc
  src/brief.cc
  src/context.cc
  src/external_tools.cc
  src/graph_ai.cc
  src/mcp_tools.cc
  src/transcript.cc
  src/triage.cc
  src/type_action.cc
  src/translate_action.cc)
add_library(geryon::ai_actions ALIAS geryon_ai_actions)
target_include_directories(geryon_ai_actions PUBLIC include PRIVATE src)
target_link_libraries(geryon_ai_actions
  PUBLIC geryon::ai geryon::mcp geryon::base geryon::changeset geryon::edit geryon::program geryon::settings nlohmann_json::nlohmann_json
  PRIVATE geryon::analysis geryon::compare geryon::decomp geryon::listing)
geryon_target_defaults(geryon_ai_actions)
