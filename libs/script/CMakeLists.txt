# Python scripting: the embedded interpreter and the `geryon` module. Qt-free, so the
# command line, the GUI and the wheel build from the same code.

# The package's Python half, carried inside the library.
set(_geryon_py_root "${PROJECT_SOURCE_DIR}/python")
set(_geryon_py_sources
  "${_geryon_py_root}/geryon/__init__.py"
  "${_geryon_py_root}/geryon/__main__.py"
  "${_geryon_py_root}/geryon/_errors.py"
  "${_geryon_py_root}/geryon/_extensions.py"
  "${_geryon_py_root}/geryon/_host.py"
  "${_geryon_py_root}/geryon/_scripts.py"
  "${_geryon_py_root}/geryon/_settings.py"
  "${_geryon_py_root}/geryon/_tools.py"
  "${_geryon_py_root}/geryon/ai.py"
  "${_geryon_py_root}/geryon/fid.py"
  "${_geryon_py_root}/geryon/graph.py"
  "${_geryon_py_root}/geryon/overlay.py"
  "${_geryon_py_root}/geryon/sarif.py"
  "${_geryon_py_root}/geryon/ui.py")
set(_geryon_py_embedded "${CMAKE_CURRENT_BINARY_DIR}/embedded_sources.cc")
set(_geryon_py_embedder "${PROJECT_SOURCE_DIR}/tools/build/embed_python.py")
add_custom_command(
  OUTPUT "${_geryon_py_embedded}"
  COMMAND Python3::Interpreter -I "${_geryon_py_embedder}" --root "${_geryon_py_root}" --out "${_geryon_py_embedded}" ${_geryon_py_sources}
  DEPENDS ${_geryon_py_sources} "${_geryon_py_embedder}"
  COMMENT "Embedding the geryon package's Python sources"
  VERBATIM)

# The bindings: what the applications' module and the wheel's are both built from.
set(_geryon_binding_sources
  src/analyze.cc
  src/bind_address.cc
  src/bind_ai.cc
  src/bind_ambient.cc
  src/bind_catalog.cc
  src/bind_code.cc
  src/bind_compare.cc
  src/bind_fid.cc
  src/bind_sarif.cc
  src/bind_jni.cc
  src/bind_diff.cc
  src/bind_decompile.cc
  src/bind_externals.cc
  src/bind_functions.cc
  src/bind_graph.cc
  src/bind_layout.cc
  src/bind_marks.cc
  src/bind_notes.cc
  src/bind_program.cc
  src/bind_project.cc
  src/bind_references.cc
  src/bind_search.cc
  src/bind_patches.cc
  src/bind_settings.cc
  src/bind_symbols.cc
  src/bind_types.cc
  src/bind_writes.cc
  src/errors.cc
  src/host.cc
  src/load.cc
  src/module.cc
  src/view.cc)
set(_geryon_binding_libraries
  geryon::ai geryon::ai_actions geryon::base geryon::changeset geryon::settings geryon::analysis geryon::compare geryon::compat geryon::db geryon::decomp geryon::diff geryon::edit geryon::ghidra_env geryon::importer
  geryon::lang geryon::listing geryon::program geryon::project geryon::search geryon::copy geryon::asm geryon::export geryon::ui_core)

add_library(geryon_script
  ${_geryon_binding_sources}
  src/extension_paths.cc
  src/runtime.cc
  "${_geryon_py_embedded}")
add_library(geryon::script ALIAS geryon_script)
target_include_directories(geryon_script PUBLIC include PRIVATE src)
target_link_libraries(geryon_script
  PUBLIC geryon::base geryon::changeset geryon::settings
  PRIVATE geryon::ai geryon::ai_actions geryon::analysis geryon::compare geryon::compat geryon::db geryon::decomp geryon::diff geryon::edit geryon::ghidra_env geryon::importer geryon::lang geryon::listing
          geryon::program geryon::project geryon::search geryon::copy geryon::asm geryon::export geryon::ui_core geryon::nanobind Python::Python)
# The interpreter scripts see as sys.executable: the system's own, not the app.
file(REAL_PATH "${Python_EXECUTABLE}" _geryon_python_executable)
target_compile_definitions(geryon_script PRIVATE GERYON_PYTHON_EXECUTABLE="${_geryon_python_executable}")
geryon_target_defaults(geryon_script)

# The wheel: the same bindings as an extension module of their own, the engine linked into
# it, built against Python's stable ABI so that one file serves every CPython from 3.12 on. It
# sets itself up when imported, as no application has (src/standalone.cc).
nanobind_add_module(geryon_python_module STABLE_ABI NB_STATIC NB_SUPPRESS_WARNINGS NOMINSIZE NOSTRIP PROTECT_STACK
  ${_geryon_binding_sources}
  src/standalone.cc)
target_include_directories(geryon_python_module PRIVATE include src)
target_link_libraries(geryon_python_module PRIVATE ${_geryon_binding_libraries} geryon::app_common)
target_compile_definitions(geryon_python_module PRIVATE GERYON_PYTHON_STANDALONE)
# The engine is the module's own: its symbols bind inside it and none is exported, so nothing
# another extension brings can stand in for them. (It also keeps calls off the PLT, which a debug
# build of this size otherwise overflows the linker's range thunks with on arm64.)
target_link_options(geryon_python_module PRIVATE -Wl,-Bsymbolic -Wl,--exclude-libs,ALL)
set(GERYON_WHEEL_STAGE "${CMAKE_BINARY_DIR}/wheel/stage" CACHE INTERNAL "Where the wheel's files are gathered")
set_target_properties(geryon_python_module PROPERTIES OUTPUT_NAME "_geryon" LIBRARY_OUTPUT_DIRECTORY "${GERYON_WHEEL_STAGE}")
geryon_target_defaults(geryon_python_module)

# The wheel itself: the module, the package's Python half and its stubs, as one file a venv's pip
# installs (`pip install build/<preset>/wheel/geryon-….whl`). Nothing fetches or installs it.
execute_process(
  COMMAND "${Python_EXECUTABLE}" -I -c "import re, sysconfig; print(re.sub(r'[-.]', '_', sysconfig.get_platform()))"
  OUTPUT_VARIABLE _geryon_wheel_platform OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
set(GERYON_WHEEL "${CMAKE_BINARY_DIR}/wheel/geryon-${PROJECT_VERSION}-cp312-abi3-${_geryon_wheel_platform}.whl" CACHE INTERNAL "The geryon wheel")
set(_geryon_wheel_maker "${PROJECT_SOURCE_DIR}/tools/build/make_wheel.py")
# The package as an editor reads it: the application copies it to the user's data directory.
set(GERYON_STUBS "${CMAKE_BINARY_DIR}/wheel/stubs" CACHE INTERNAL "The geryon package's stubs, for editors")
set(_geryon_stubgen "${PROJECT_SOURCE_DIR}/third_party/nanobind/${GERYON_NANOBIND_VERSION}/stubgen.py")
# A sanitized module is imported, for its stubs, by the system's Python, which the sanitizers'
# runtime has to come first in: GCC's shared runtimes are preloaded there, without the leak check
# (Python's own). Clang links its runtime into each program, which leaves nothing to preload: such
# a build makes the wheel only when asked for (`ninja geryon_wheel`), and it can't be imported.
set(_geryon_wheel_env)
set(_geryon_wheel_all ALL)
if(GERYON_SANITIZE AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  set(_geryon_preload)
  foreach(_geryon_san IN ITEMS address undefined thread)
    if(_geryon_san IN_LIST GERYON_SANITIZE)
      set(_geryon_lib "${_geryon_san}")
      string(REPLACE "address" "asan" _geryon_lib "${_geryon_lib}")
      string(REPLACE "undefined" "ubsan" _geryon_lib "${_geryon_lib}")
      string(REPLACE "thread" "tsan" _geryon_lib "${_geryon_lib}")
      execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-file-name=lib${_geryon_lib}.so OUTPUT_VARIABLE _geryon_runtime OUTPUT_STRIP_TRAILING_WHITESPACE)
      list(APPEND _geryon_preload "${_geryon_runtime}")
    endif()
  endforeach()
  list(JOIN _geryon_preload ":" _geryon_preload)
  set(_geryon_wheel_env "${CMAKE_COMMAND}" -E env "LD_PRELOAD=${_geryon_preload}" "ASAN_OPTIONS=detect_leaks=0")
elseif(GERYON_SANITIZE)
  set(_geryon_wheel_all)
endif()
add_custom_command(
  OUTPUT "${GERYON_WHEEL}"
  COMMAND ${_geryon_wheel_env} "$<TARGET_FILE:Python3::Interpreter>" -I "${_geryon_wheel_maker}" --module "$<TARGET_FILE:geryon_python_module>" --package "${_geryon_py_root}/geryon"
          --stubgen "${_geryon_stubgen}" --version "${PROJECT_VERSION}" --out "${CMAKE_BINARY_DIR}/wheel"
          --stubs-out "${GERYON_STUBS}"
          --license "LICENSE=${PROJECT_SOURCE_DIR}/LICENSE"
          --license "NOTICE=${PROJECT_SOURCE_DIR}/NOTICE"
          --license "nanobind-LICENSE=${PROJECT_SOURCE_DIR}/third_party/nanobind/${GERYON_NANOBIND_VERSION}/LICENSE"
          --license "robin-map-LICENSE=${PROJECT_SOURCE_DIR}/third_party/nanobind/${GERYON_NANOBIND_VERSION}/ext/robin_map/include/tsl/robin_map.h"
  DEPENDS geryon_python_module ${_geryon_py_sources} "${_geryon_wheel_maker}" "${_geryon_stubgen}" "${PROJECT_SOURCE_DIR}/LICENSE" "${PROJECT_SOURCE_DIR}/NOTICE"
  COMMENT "Making the geryon wheel"
  VERBATIM)
add_custom_target(geryon_wheel ${_geryon_wheel_all} DEPENDS "${GERYON_WHEEL}")
