# Test suites. Labels:
#   unit    fast, hermetic
#   ghidra  needs a Ghidra install (found like the app finds one; skipped when absent)
#   repo    repository checks (lint, generated files current)
#   env     checks this machine (doctor)
#   oracle  runs headless Ghidra (slow); excluded from the default test presets
#   fuzz    short libFuzzer runs (fuzz preset only)

# Tests never read or write the developer's own configuration.
set(_test_home "${CMAKE_BINARY_DIR}/test-home")
set(GERYON_TEST_ENV
  "XDG_CONFIG_HOME=${_test_home}/config"
  "XDG_DATA_HOME=${_test_home}/data"
  "XDG_STATE_HOME=${_test_home}/state"
  "XDG_CACHE_HOME=${_test_home}/cache"
  "GERYON_SYSTEM_CONFIG_DIR=${_test_home}/etc")
if("address" IN_LIST GERYON_SANITIZE)
  # System libraries' process-wide allocations (fontconfig), not Geryon's leaks.
  list(APPEND GERYON_TEST_ENV "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp:print_suppressions=0")
endif()

add_library(geryon_doctest_main STATIC doctest_main.cc)
target_link_libraries(geryon_doctest_main PUBLIC doctest::doctest)
# The tree's own path, in one small file: the tests that ask it compile the same wherever the tree lies.
add_library(geryon_test_paths STATIC test_paths.cc)
target_include_directories(geryon_test_paths PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(geryon_test_paths PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}" GERYON_EXAMPLE_SCRIPTS="${PROJECT_SOURCE_DIR}/examples/scripts")

function(geryon_unit_test name)
  cmake_parse_arguments(T "" "LABEL" "SOURCES;LIBS" ${ARGN})
  add_executable(${name} ${T_SOURCES})
  target_link_libraries(${name} PRIVATE geryon_doctest_main ${T_LIBS})
  target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  geryon_target_defaults(${name})
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES LABELS "${T_LABEL}" ENVIRONMENT "${GERYON_TEST_ENV}")
endfunction()

geryon_unit_test(base_test LABEL unit SOURCES base_test.cc LIBS geryon::base)
# The applications' allocator (libs/base/src/allocator.cc), linked as they have it.
geryon_unit_test(allocator_test LABEL unit SOURCES allocator_test.cc LIBS geryon::base)
geryon_use_allocator(allocator_test)
# Under sanitizers it isn't linked: their allocator holds what's freed (a quarantine) and isn't ours to measure.
if(GERYON_SANITIZE)
  target_compile_definitions(allocator_test PRIVATE GERYON_SYSTEM_ALLOCATOR=1)
endif()
geryon_unit_test(settings_test LABEL unit SOURCES settings_test.cc LIBS geryon::settings)
geryon_unit_test(settings_map_test LABEL unit SOURCES settings_map_test.cc LIBS geryon::app_common geryon::settings)
target_compile_definitions(settings_map_test PRIVATE GERYON_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
geryon_unit_test(app_common_test LABEL unit SOURCES app_common_test.cc LIBS geryon::app_common geryon::settings geryon::project)
geryon_unit_test(graph_test LABEL unit SOURCES graph_test.cc LIBS geryon::graph nlohmann_json::nlohmann_json)
# The AI, against the mock server that answers as vLLM and SGLang do.
geryon_unit_test(ai_test LABEL unit SOURCES ai_test.cc LIBS geryon_test_paths geryon::ai geryon::settings)
target_compile_definitions(ai_test PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
geryon_unit_test(ai_actions_test LABEL unit SOURCES ai_actions_test.cc
                 LIBS geryon_test_paths geryon::ai geryon::ai_actions geryon::analysis geryon::changeset geryon::compare geryon::decomp geryon::edit geryon::ghidra_env geryon::listing geryon::project)
geryon_unit_test(mcp_test LABEL unit SOURCES mcp_test.cc LIBS geryon::mcp geryon::ai_actions)
target_compile_definitions(mcp_test PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
geryon_unit_test(compat_test LABEL unit SOURCES compat_test.cc LIBS geryon::compat)
geryon_unit_test(ghidra_env_test LABEL ghidra SOURCES ghidra_env_test.cc
                 LIBS geryon::ghidra_env geryon::settings)
geryon_unit_test(lang_test LABEL ghidra SOURCES lang_test.cc
                 LIBS geryon::lang geryon::ghidra_env geryon::compat geryon::program nlohmann_json::nlohmann_json)
target_compile_definitions(lang_test PRIVATE GERYON_COMPAT_DIR="${PROJECT_SOURCE_DIR}/compat")
geryon_unit_test(db_test LABEL unit SOURCES db_test.cc LIBS geryon::db ZLIB::ZLIB)
target_include_directories(db_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/db/src")
geryon_unit_test(db_write_test LABEL unit SOURCES db_write_test.cc LIBS geryon::db)
geryon_unit_test(edit_test LABEL unit SOURCES edit_test.cc LIBS geryon::edit geryon::listing geryon::program geryon::lang geryon::ghidra_env geryon::db)
# The Java semantics of the Ghidra-compatible preprocessor, and cases from Ghidra.
geryon_unit_test(cparse_test LABEL unit SOURCES cparse_test.cc LIBS geryon::cparse geryon::edit geryon::program geryon::compat)
target_include_directories(cparse_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/cparse/src")
target_compile_definitions(cparse_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions")
# The applications' allocator, as geryon-cli has it: the pragma case depends on how freed memory is reused.
geryon_use_allocator(cparse_test)
target_include_directories(edit_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/edit/src")
geryon_unit_test(db_ghidra_test LABEL ghidra SOURCES db_ghidra_test.cc LIBS geryon::db geryon::ghidra_env)
geryon_unit_test(project_test LABEL unit SOURCES project_test.cc LIBS geryon::project ZLIB::ZLIB)
target_compile_definitions(project_test PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
target_include_directories(project_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/project/src")  # the ZIP reader and writer
geryon_unit_test(program_test LABEL unit SOURCES program_test.cc LIBS geryon::program geryon::edit geryon::listing geryon::lang geryon::ghidra_env geryon::db)
geryon_unit_test(formats_test LABEL unit SOURCES formats_test.cc LIBS geryon::formats)
target_compile_definitions(formats_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions")
geryon_unit_test(golang_test LABEL unit SOURCES golang_test.cc LIBS geryon::formats)
geryon_unit_test(dwarf_test LABEL unit SOURCES dwarf_test.cc
                 LIBS geryon::analysis geryon::formats geryon::program geryon::project geryon::db geryon::lang geryon::ghidra_env)
target_include_directories(dwarf_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/analysis/src")
geryon_unit_test(analysis_test LABEL unit SOURCES analysis_test.cc variadic_test.cc LIBS geryon::analysis)
target_include_directories(analysis_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/analysis/src")
geryon_unit_test(listing_test LABEL unit SOURCES listing_test.cc LIBS geryon::listing)
geryon_unit_test(decomp_test LABEL unit SOURCES decomp_test.cc LIBS geryon::decomp geryon::project geryon::ghidra_env)
target_compile_definitions(decomp_test PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
geryon_unit_test(demangle_test LABEL unit SOURCES demangle_test.cc LIBS geryon::demangle)
if(GERYON_BUILD_SCRIPTING)
  geryon_unit_test(script_test LABEL unit
                   SOURCES script_test.cc script_api_test.cc script_shared_test.cc script_write_test.cc script_cookbook_test.cc script_declared_test.cc script_extensions_test.cc
                   LIBS geryon::script geryon::app_common geryon::analysis geryon::importer geryon::loaders geryon::changeset geryon::edit geryon::listing geryon::program
                        geryon::project geryon::db geryon::lang geryon::ghidra_env geryon::settings)
  target_compile_definitions(script_test PRIVATE GERYON_EXAMPLE_SCRIPTS="${PROJECT_SOURCE_DIR}/examples/scripts")
  target_link_libraries(script_test PRIVATE geryon::ai geryon_test_paths)
endif()
if(GERYON_BUILD_SCRIPTING AND NOT GERYON_SANITIZE)
  # The wheel, installed as a user installs it: into a venv, by that venv's pip, from the
  # file. A sanitizer's build of the module wants its runtime loaded first, which a plain Python
  # hasn't done.
  # With the corpus, every recipe runs there too, on a project of one of its programs.
  set(_geryon_gallery_binary "$ENV{HOME}/geryon-corpus/bin/programs/x86_64-linux-gnu/O2g/hello")
  if(DEFINED ENV{GERYON_CORPUS_DIR})
    set(_geryon_gallery_binary "$ENV{GERYON_CORPUS_DIR}/bin/programs/x86_64-linux-gnu/O2g/hello")
  endif()
  add_test(NAME wheel_test COMMAND Python3::Interpreter -I "${CMAKE_CURRENT_SOURCE_DIR}/wheel_test.py" --wheel "${GERYON_WHEEL}"
                                   --scripts "${PROJECT_SOURCE_DIR}/examples/scripts" --cli "$<TARGET_FILE:geryon-cli>" --binary "${_geryon_gallery_binary}")
  set_tests_properties(wheel_test PROPERTIES LABELS unit ENVIRONMENT "${GERYON_TEST_ENV}" TIMEOUT 600)
endif()
geryon_unit_test(changeset_test LABEL unit SOURCES changeset_test.cc
                 LIBS geryon::changeset geryon::copy geryon::analysis geryon::decomp geryon::edit geryon::listing geryon::search geryon::project geryon::ghidra_env geryon::db geryon::lang)
target_compile_definitions(changeset_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions" GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
# The exports: each format over a corpus program, read back.
geryon_unit_test(export_test LABEL unit SOURCES export_test.cc
                 LIBS geryon::export geryon::decomp geryon::edit geryon::importer geryon::copy geryon::listing geryon::program geryon::project geryon::db geryon::lang geryon::ghidra_env geryon::base)
# Program comparison: the correlation's invariants over corpus programs.
# BinDiff interop: BinExport files written and read back.
geryon_unit_test(bindiff_test LABEL unit SOURCES bindiff_test.cc
                 LIBS geryon::bindiff geryon::listing geryon::program geryon::project geryon::db geryon::lang geryon::ghidra_env geryon::base)
target_compile_definitions(bindiff_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions")
if(TARGET geryon::bindiff_results)  # .BinDiff results, where Qt's SQL module is there
  target_link_libraries(bindiff_test PRIVATE geryon::bindiff_results geryon::compare)
  target_compile_definitions(bindiff_test PRIVATE GERYON_HAVE_BINDIFF_RESULTS=1)
endif()
geryon_unit_test(compare_test LABEL unit SOURCES compare_test.cc
                 LIBS geryon::compare geryon::diff geryon::changeset geryon::edit geryon::decomp geryon::listing geryon::program geryon::project geryon::db geryon::lang geryon::ghidra_env geryon::base)
# The searches: the modes' formats and walks over corpus programs.
geryon_unit_test(search_test LABEL unit SOURCES search_test.cc
                 LIBS geryon::copy geryon::search geryon::analysis geryon::listing geryon::program geryon::project geryon::db geryon::lang geryon::ghidra_env)
# The common containers, from archives libarchive's writer makes.
geryon_unit_test(containers_test LABEL unit SOURCES containers_test.cc LIBS geryon::loaders LibArchive::LibArchive ZLIB::ZLIB)
geryon_unit_test(importer_test LABEL unit SOURCES importer_test.cc
                 LIBS geryon::importer geryon::loaders geryon::demangle geryon::edit geryon::listing geryon::program geryon::project geryon::ghidra_env geryon::db geryon::lang
                      geryon::analysis geryon::settings LibArchive::LibArchive)
target_compile_definitions(importer_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions")
target_include_directories(importer_test PRIVATE "${PROJECT_SOURCE_DIR}/libs/loaders/src" "${PROJECT_SOURCE_DIR}/libs/analysis/src")
# Overlays and coverage: layers, the coverage readers, module matching, set expressions,
# and what the coverage fuzzers found.
geryon_unit_test(overlays_test LABEL unit SOURCES overlays_test.cc
                 LIBS geryon::analysis geryon::formats geryon::importer geryon::loaders geryon::edit geryon::listing geryon::program geryon::lang geryon::ghidra_env geryon::settings)
target_compile_definitions(overlays_test PRIVATE GERYON_FUZZ_REGRESSIONS="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions")
geryon_unit_test(ui_core_test LABEL unit SOURCES ui_core_test.cc LIBS geryon::ui_core)
geryon_unit_test(fallback_test LABEL unit SOURCES fallback_test.cc LIBS geryon::fallback)
target_compile_definitions(ui_core_test PRIVATE GERYON_RESOURCES_DIR="${PROJECT_SOURCE_DIR}/resources")

if("fuzzer-no-link" IN_LIST GERYON_SANITIZE)
  add_subdirectory(fuzz)
endif()

# --- Repository checks ------------------------------------------------------------------

add_test(NAME lint
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/lint/check.py" "${PROJECT_SOURCE_DIR}")
set_tests_properties(lint PROPERTIES LABELS repo)

add_test(NAME ghidra_keys_current
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/ghidra-compat/ghidra_keys.py" --check)
set_tests_properties(ghidra_keys_current PROPERTIES LABELS repo)

add_test(NAME settings_reference_current
  COMMAND ${CMAKE_COMMAND}
    -DCLI=$<TARGET_FILE:geryon-cli>
    -DEXPECTED=${PROJECT_SOURCE_DIR}/docs/reference/settings.md
    -P "${CMAKE_CURRENT_SOURCE_DIR}/check_settings_reference.cmake")
set_tests_properties(settings_reference_current PROPERTIES LABELS repo ENVIRONMENT "${GERYON_TEST_ENV}")

if(TARGET geryon)
  add_test(NAME commands_reference_current
    COMMAND ${CMAKE_COMMAND}
      -DGUI=$<TARGET_FILE:geryon>
      -DEXPECTED=${PROJECT_SOURCE_DIR}/docs/reference/commands.md
      -P "${CMAKE_CURRENT_SOURCE_DIR}/check_commands_reference.cmake")
  set_tests_properties(commands_reference_current PROPERTIES LABELS repo ENVIRONMENT "${GERYON_TEST_ENV};QT_QPA_PLATFORM=offscreen")
endif()

add_test(NAME changeset_reference_current
  COMMAND ${CMAKE_COMMAND}
    -DCLI=$<TARGET_FILE:geryon-cli>
    -DEXPECTED=${PROJECT_SOURCE_DIR}/docs/reference/changeset.md
    -P "${CMAKE_CURRENT_SOURCE_DIR}/check_changeset_reference.cmake")
set_tests_properties(changeset_reference_current PROPERTIES LABELS repo ENVIRONMENT "${GERYON_TEST_ENV}")

# The cookbook is what the recipes under examples/scripts give.
add_test(NAME cookbook_current
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/build/make_cookbook.py"
    --scripts "${PROJECT_SOURCE_DIR}/examples/scripts" --check "${PROJECT_SOURCE_DIR}/docs/cookbook.md")
set_tests_properties(cookbook_current PROPERTIES LABELS repo)

if(GERYON_BUILD_SCRIPTING AND NOT GERYON_SANITIZE)
  # The scripting reference is what the built module's docstrings and signatures give.
  # It reads them from the wheel's module, which a sanitizer's build of can't load in a plain Python.
  add_test(NAME scripting_reference_current
    COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/build/make_scripting_reference.py"
      --stubgen "${PROJECT_SOURCE_DIR}/third_party/nanobind/${GERYON_NANOBIND_VERSION}/stubgen.py"
      --module-dir "${GERYON_WHEEL_STAGE}" --package-root "${PROJECT_SOURCE_DIR}/python"
      --check "${PROJECT_SOURCE_DIR}/docs/reference/scripting")
  set_tests_properties(scripting_reference_current PROPERTIES LABELS repo ENVIRONMENT "${GERYON_TEST_ENV}")
endif()

# --- Apps ---------------------------------------------------------------------------------

add_test(NAME cli_version COMMAND geryon-cli --version)
set_tests_properties(cli_version PROPERTIES LABELS unit PASS_REGULAR_EXPRESSION "^${PROJECT_VERSION}")

add_test(NAME cli_patch COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/check_patch_cli.sh" $<TARGET_FILE:geryon-cli>)
set_tests_properties(cli_patch PROPERTIES LABELS unit SKIP_RETURN_CODE 77 ENVIRONMENT "${GERYON_TEST_ENV}" TIMEOUT 300)

add_test(NAME cli_config_get COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/check_config_cli.sh" $<TARGET_FILE:geryon-cli>)
set_tests_properties(cli_config_get PROPERTIES LABELS unit ENVIRONMENT "${GERYON_TEST_ENV}" TIMEOUT 60)

add_test(NAME cli_doctor COMMAND geryon-cli doctor)
set_tests_properties(cli_doctor PROPERTIES LABELS env ENVIRONMENT "${GERYON_TEST_ENV}")

if(GERYON_BUILD_GUI)
  # Answered with no display to open a window on.
  add_test(NAME gui_version COMMAND geryon --version)
  set_tests_properties(gui_version PROPERTIES LABELS unit TIMEOUT 60 PASS_REGULAR_EXPRESSION "^${PROJECT_VERSION}"
    ENVIRONMENT "QT_QPA_PLATFORM=none;${GERYON_TEST_ENV}")
  add_test(NAME gui_help COMMAND geryon --help)
  set_tests_properties(gui_help PROPERTIES LABELS unit TIMEOUT 60 PASS_REGULAR_EXPRESSION "^Usage: geryon"
    ENVIRONMENT "QT_QPA_PLATFORM=none;${GERYON_TEST_ENV}")
  add_test(NAME gui_unknown_option COMMAND geryon --no-such-option)
  set_tests_properties(gui_unknown_option PROPERTIES LABELS unit TIMEOUT 60 PASS_REGULAR_EXPRESSION "^geryon: --no-such-option isn't an option"
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;${GERYON_TEST_ENV}")

  add_test(NAME gui_smoke COMMAND geryon --smoke-test)
  set_tests_properties(gui_smoke PROPERTIES LABELS unit
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;${GERYON_TEST_ENV}")
  if("thread" IN_LIST GERYON_SANITIZE)
    # The distro's Qt and GLib aren't built with TSan, so TSan reports false races inside
    # them. Geryon's own concurrency is covered by the other suites.
    set_tests_properties(gui_smoke PROPERTIES DISABLED TRUE)
  endif()
endif()

if(GERYON_BUILD_GUI)
  # The GUI's widgets, offscreen, a binary per area so a change builds and runs its own;
  # ui_main.cc is their main (a QApplication), ui_support.hh what they share.
  find_package(Qt6 REQUIRED COMPONENTS Test)
  function(geryon_ui_test name)
    add_executable(${name} ${ARGN} ui_main.cc)
    target_link_libraries(${name} PRIVATE doctest::doctest geryon_test_paths geryon::ui geryon::app_common geryon::project Qt6::Widgets Qt6::Test LibArchive::LibArchive)
    target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${PROJECT_SOURCE_DIR}/libs/ui/src")
    geryon_target_defaults(${name})
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES LABELS unit ENVIRONMENT "QT_QPA_PLATFORM=offscreen;${GERYON_TEST_ENV}")
    if("thread" IN_LIST GERYON_SANITIZE)
      set_tests_properties(${name} PROPERTIES DISABLED TRUE)  # uninstrumented Qt, as gui_smoke
    endif()
  endfunction()
  geryon_ui_test(ui_test ui_test.cc)
  geryon_ui_test(ui_shell_test ui_shell_test.cc ui_shell_window_test.cc)
  geryon_ui_test(ui_views_test ui_views_test.cc ui_views_place_test.cc ui_views_edit_test.cc
    ui_views_follow_test.cc ui_views_same_test.cc ui_views_tables_test.cc ui_views_editors_test.cc
    ui_views_filters_test.cc)
  geryon_ui_test(ui_assistant_test ui_assistant_test.cc ui_assistant_chat_test.cc
    ui_assistant_layout_test.cc ui_assistant_ghost_test.cc ui_assistant_batch_test.cc
    ui_assistant_context_test.cc ui_assistant_review_test.cc)
  geryon_ui_test(ui_dialogs_test ui_dialogs_test.cc ui_dialogs_save_test.cc ui_dialogs_rename_test.cc
    ui_dialogs_analysis_test.cc ui_dialogs_archive_test.cc ui_dialogs_export_test.cc ui_dialogs_import_test.cc
    ui_dialogs_load_test.cc ui_dialogs_parse_c_test.cc ui_dialogs_errors_test.cc ui_dialogs_background_test.cc
    ui_dialogs_tasks_test.cc ui_dialogs_compare_test.cc ui_dialogs_matches_test.cc ui_dialogs_organize_test.cc
    ui_dialogs_export_task_test.cc ui_dialogs_fields_test.cc ui_dialogs_enter_test.cc ui_settings_test.cc)
  # The parts every view shares, and the rules that hold for all of them.
  geryon_ui_test(ui_parts_test
    ui_parts_looks_test.cc ui_parts_menus_test.cc ui_parts_bars_test.cc ui_parts_frames_test.cc
    ui_parts_boxes_test.cc ui_parts_cards_test.cc ui_parts_finder_test.cc ui_parts_words_test.cc
    ui_parts_graphs_test.cc ui_parts_callgraphs_test.cc ui_parts_settings_test.cc ui_parts_lists_test.cc
    ui_parts_listing_test.cc ui_parts_ccode_test.cc ui_parts_window_test.cc ui_parts_commands_test.cc
    ui_parts_compare_test.cc ui_parts_editors_test.cc ui_parts_dialogs_test.cc ui_parts_panels_test.cc
    ui_parts_chat_test.cc ui_parts_review_test.cc ui_parts_hover_test.cc ui_parts_forms_test.cc)
  # A project made in the GUI gets a file through headless Ghidra (one JVM).
  add_test(NAME fallback_import COMMAND ui_test "--test-case=*headless Ghidra*")
  set_tests_properties(fallback_import PROPERTIES LABELS oracle TIMEOUT 900
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;GERYON_RUN_FALLBACK_TEST=1")
endif()

# --- Oracle (headless Ghidra) ------------------------------------------------------------

add_test(NAME profile_reproducible
  COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/check_profile_reproducible.sh" "${PROJECT_SOURCE_DIR}")
set_tests_properties(profile_reproducible PROPERTIES LABELS oracle TIMEOUT 600)

# geryon-cli db dump equals Ghidra's own reader on every corpus DB and every shipped
# .gdt/.fidbf (reads ~/geryon-corpus and the Ghidra install).
add_test(NAME db_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/db/parity.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(db_parity PROPERTIES LABELS oracle TIMEOUT 3600)

# Every data type archive in the Ghidra install, its categories and types, as
# Ghidra's FileDataTypeManager holds them.
add_test(NAME types_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/types/parity.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(types_parity PROPERTIES LABELS oracle TIMEOUT 1800 RESOURCE_LOCK types_oracle_project)
# New archives, as Geryon and Ghidra make them, and Ghidra reading Geryon's.
add_test(NAME types_new_oracle
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/types/parity.py" --new
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(types_new_oracle PROPERTIES LABELS oracle TIMEOUT 900 RESOURCE_LOCK types_oracle_project)
# A random ChangeSet of type ops on an archive, applied by Geryon and by Ghidra's own
# API, equal item by item and in the end.
add_test(NAME types_edit_check
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/types/edit-check.py" --seed 4242 4 6 11 31 32 33 --count 300
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(types_edit_check PROPERTIES LABELS oracle TIMEOUT 3600)
# C headers preprocessed and parsed by Ghidra and by Geryon's Ghidra-compatible mode, on
# hand-written cases.
add_test(NAME types_parse_check
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/types/parse-check.py"
    --case "${PROJECT_SOURCE_DIR}/tools/oracle/types/parse-cases/cases.jsonl"
    --case "${PROJECT_SOURCE_DIR}/tools/oracle/types/parse-cases/c-cases.jsonl" --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(types_parse_check PROPERTIES LABELS oracle TIMEOUT 900)

# What Geryon writes is what Ghidra's own db package would, and Ghidra takes it.
add_test(NAME db_write_oracle
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/db/write-fuzz.py"
    --ops 50000 --rounds 2 --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(db_write_oracle PROPERTIES LABELS oracle TIMEOUT 1800)
add_test(NAME db_resave_oracle
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/db/resave-check.py"
    --only "programs-x86_64-*" --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(db_resave_oracle PROPERTIES LABELS oracle TIMEOUT 3600)

# What Geryon's edits leave in a program is what Ghidra's own API leaves.
add_test(NAME edit_oracle
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/edit-check.py"
    --count 4 --edits 150 --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(edit_oracle PROPERTIES LABELS oracle TIMEOUT 3600)

# geryon-cli project ls equals Ghidra's own listing for every corpus project, the fixture
# projects and the fixture archive; and Geryon sees a live Ghidra's lock.
add_test(NAME project_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/project/parity.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(project_parity PROPERTIES LABELS oracle TIMEOUT 1800)
add_test(NAME project_lock
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/project/check-lock.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(project_lock PROPERTIES LABELS oracle TIMEOUT 600)

# geryon-cli dump equals the golden reopen snapshot and p-code of every corpus program, but
# for compare.py's reviewed allow-list (no Ghidra run).
add_test(NAME dump_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/compare.py"
    --cli $<TARGET_FILE:geryon-cli> --jobs 3)
set_tests_properties(dump_parity PROPERTIES LABELS oracle TIMEOUT 3600)
add_test(NAME compare_selftest
  COMMAND Python3::Interpreter -I "${CMAKE_CURRENT_SOURCE_DIR}/check_compare.py" "${PROJECT_SOURCE_DIR}/tools/oracle")
set_tests_properties(compare_selftest PROPERTIES LABELS repo TIMEOUT 60)
# Every corpus program's listing equals the golden listing field by field (OracleListing.java's
# every default field per address). A Release build's geryon-cli takes about 15 minutes with
# two jobs; a Debug build's, about nine times that.
add_test(NAME layout_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/compare.py"
    --cli $<TARGET_FILE:geryon-cli> --kind layout --jobs 2)
set_tests_properties(layout_parity PROPERTIES LABELS oracle TIMEOUT 21600)
# The same for the benchmark program (3.5M layouts), which compare.py leaves out unless named.
add_test(NAME layout_parity_bench
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/compare.py"
    --cli $<TARGET_FILE:geryon-cli> --kind layout --only "bench/*" --jobs 1)
set_tests_properties(layout_parity_bench PROPERTIES LABELS oracle TIMEOUT 7200)
# Flow selections equal Ghidra's FollowFlow on a sample of programs, delay slots included
# (one headless run per project, about two minutes).
add_test(NAME flow_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/flow-check.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(flow_parity PROPERTIES LABELS oracle TIMEOUT 1800)
# What the golden listing can't show: every field in every format, all data open and the
# dividers at gaps equal Ghidra's on a sample of programs (one headless run per project, about
# 15 minutes, and two with its results cached).
add_test(NAME fields_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/fields-check.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(fields_parity PROPERTIES LABELS oracle TIMEOUT 3600)
# C equal to the oracle's for 99 % of the corpus's functions, its syntax trees read.
add_test(NAME decomp_parity
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/decomp-check.py"
    --cli $<TARGET_FILE:geryon-cli> --tree --require 99)
set_tests_properties(decomp_parity PROPERTIES LABELS oracle TIMEOUT 7200)
# What the corpus has next to none of (equates, stack depth changes, spec extensions, call fixups, union
# facets) is placed on a few programs by Ghidra, and C must still equal Ghidra's.
add_test(NAME decomp_markup
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/decomp-markup.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(decomp_markup PROPERTIES LABELS oracle TIMEOUT 1800)
# Debug Function Decompilation, part by part against Ghidra's own, on that same project.
add_test(NAME decomp_debug
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/decomp-debug.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(decomp_debug PROPERTIES LABELS oracle TIMEOUT 1800 DEPENDS decomp_markup)
# Random byte strings in every charset and layout render as Ghidra's StringDataInstance
# renders them (one headless run).
add_test(NAME string_render
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/string-check.py"
    --cli $<TARGET_FILE:geryon-cli>)
set_tests_properties(string_render PROPERTIES LABELS oracle TIMEOUT 900)

# Golden data for >= 12 processors and both PE flavors (reads ~/geryon-corpus).
add_test(NAME golden_coverage
  COMMAND Python3::Interpreter -I "${PROJECT_SOURCE_DIR}/tools/oracle/make-golden.py" --report)
set_tests_properties(golden_coverage PROPERTIES LABELS oracle)
# The assembler port, against vectors from Ghidra's own classes.
geryon_unit_test(asm_test LABEL unit SOURCES asm_test.cc LIBS geryon::asm geryon::ghidra_env geryon::lang)
target_compile_definitions(asm_test PRIVATE GERYON_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
