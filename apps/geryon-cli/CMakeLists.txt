add_executable(geryon-cli
  ai_cmd.cc
  analyze_cmd.cc
  changeset_cmd.cc
  config_cmd.cc
  db_cmd.cc
  types_cmd.cc
  db_replay.cc
  decomp_cmd.cc
  demangle_cmd.cc
  doctor.cc
  dump_cmd.cc
  edit_cmd.cc
  autostruct_cmd.cc
  blocks_cmd.cc
  calls_cmd.cc
  search_cmd.cc
  patch_cmd.cc
  asm_cmd.cc
  compare_cmd.cc
  diff_cmd.cc
  match_cmd.cc
  bindiff_cmd.cc
  export_cmd.cc
  program_graph_cmd.cc
  data_graph_cmd.cc
  pcode_graph_cmd.cc
  evidence_cmd.cc
  graph_cmd.cc
  fid_cmd.cc
  fs_cmd.cc
  sarif_cmd.cc
  import_cmd.cc
  main.cc
  project_cmd.cc
  ghidra_script_cmd.cc)
target_link_libraries(geryon-cli PRIVATE
  geryon::ai geryon::ai_actions geryon::app_common geryon::base geryon::formats geryon::compat geryon::db geryon::project geryon::program geryon::analysis geryon::bindiff geryon::changeset geryon::compare geryon::cparse geryon::diff geryon::demangle geryon::edit geryon::listing geryon::search geryon::copy geryon::export geryon::asm geryon::decomp geryon::fallback geryon::ghidra_env geryon::importer geryon::lang geryon::loaders geryon::settings
  CLI11::CLI11 nlohmann_json::nlohmann_json)
if(GERYON_BUILD_SCRIPTING)
  target_sources(geryon-cli PRIVATE run_cmd.cc)
  target_link_libraries(geryon-cli PRIVATE geryon::script)
  target_compile_definitions(geryon-cli PRIVATE GERYON_SCRIPTING)
endif()
geryon_target_defaults(geryon-cli)
geryon_use_allocator(geryon-cli)
# `.BinDiff` results where Qt's SQL module is there.
if(TARGET geryon::bindiff_results)
  target_link_libraries(geryon-cli PRIVATE geryon::bindiff_results)
  target_compile_definitions(geryon-cli PRIVATE GERYON_HAVE_BINDIFF_RESULTS=1)
endif()
