# libFuzzer targets (the `fuzz` preset: clang with -fsanitize=fuzzer-no-link).
#   cmake --build --preset fuzz && build/fuzz/tests/fuzz/db_fuzz -max_total_time=600 <corpus-dir>

function(geryon_fuzzer name)
  cmake_parse_arguments(F "" "" "SOURCES;LIBS;DEFINES" ${ARGN})
  add_executable(${name} ${F_SOURCES})
  target_link_libraries(${name} PRIVATE ${F_LIBS})
  target_compile_definitions(${name} PRIVATE ${F_DEFINES})
  target_link_options(${name} PRIVATE -fsanitize=fuzzer)
  geryon_target_defaults(${name})
  # A short smoke run in ctest; real campaigns run for hours.
  set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/${name}-corpus")
  file(MAKE_DIRECTORY "${_corpus}")
  add_test(NAME ${name}_smoke COMMAND ${name} -max_total_time=30 -rss_limit_mb=2048 "${_corpus}")
  set_tests_properties(${name}_smoke PROPERTIES LABELS fuzz TIMEOUT 120)
endfunction()

geryon_fuzzer(db_fuzz SOURCES db_fuzz.cc LIBS geryon::db)
geryon_fuzzer(project_fuzz SOURCES project_fuzz.cc LIBS geryon::project)
geryon_fuzzer(db_write_fuzz SOURCES db_write_fuzz.cc LIBS geryon::db)
geryon_fuzzer(demangle_fuzz SOURCES demangle_fuzz.cc LIBS geryon::demangle)
geryon_fuzzer(rust_demangle_fuzz SOURCES rust_demangle_fuzz.cc LIBS geryon::demangle)  # the Rust demangler
geryon_fuzzer(changeset_fuzz SOURCES changeset_fuzz.cc LIBS geryon::changeset)
# What a person types for the assembler, Edit Value, the searches and Replace, and .1337 files.
geryon_fuzzer(asm_fuzz SOURCES asm_fuzz.cc LIBS geryon::asm geryon::ghidra_env geryon::settings geryon::lang)
geryon_fuzzer(value_fuzz SOURCES value_fuzz.cc LIBS geryon::program)
geryon_fuzzer(query_fuzz SOURCES query_fuzz.cc LIBS geryon::search geryon::changeset)
# What MCP and the AI read from outside: MCP messages and HTTP requests, mcp.toml, and the
# sidecar's AI JSON.
geryon_fuzzer(mcp_fuzz SOURCES mcp_fuzz.cc LIBS geryon::mcp geryon::ai_actions)
# Types from outside: a C header in either parser's mode, and an AI's answer about a type.
geryon_fuzzer(types_fuzz SOURCES types_fuzz.cc LIBS geryon::cparse geryon::edit geryon::changeset geryon::compat geryon::ai_actions)
# What the coverage overlays read from outside: drcov logs, module+offset text, address
# lists, and the expressions over coverage sets a script or a saved state gives (coverage_fuzz.hh).
foreach(_kind "drcov=Drcov" "modoff=ModuleOffsets" "addresses=Addresses" "coverage_expr=Expression")
  string(REPLACE "=" ";" _parts "${_kind}")
  list(GET _parts 0 _short)
  list(GET _parts 1 _what)
  geryon_fuzzer(${_short}_fuzz SOURCES coverage_fuzz.cc DEFINES "GERYON_FUZZ_COVERAGE=${_what}" LIBS geryon::formats)
endforeach()

# A fuzzer per native loader: its whole load, into programs kept in memory. Seed them from
# the corpus with tools/fuzz/seed-loaders.py.
foreach(_loader "raw=Raw Binary" "ihex=Intel Hex" "srec=Motorola Hex" "elf=Executable and Linking Format (ELF)"
                "pe=Portable Executable (PE)" "macho=Mac OS X Mach-O" "coff=Common Object File Format (COFF)"
                "mscoff=MS Common Object File Format (COFF)" "xml=XML Input Format"
                # DOS COM and MZ, NE, Windows minidumps, decompiler debug dumps
                "com=Old-style DOS Executable (COM)" "mz=Old-style DOS Executable (MZ)" "ne=New Executable (NE)"
                "dump=Dump File Loader" "dxml=Decompiler Debug XML")
  string(REPLACE "=" ";" _parts "${_loader}")
  list(GET _parts 0 _short)
  list(GET _parts 1 _name)
  geryon_fuzzer(${_short}_load_fuzz SOURCES loader_fuzz.cc DEFINES "GERYON_FUZZ_LOADER=\"${_name}\""
                LIBS geryon::importer geryon::loaders geryon::lang geryon::ghidra_env geryon::settings)
endforeach()
geryon_fuzzer(archive_fuzz SOURCES archive_fuzz.cc LIBS geryon::loaders)
# The AppleSingle and AppleDouble reader the header annotation analyzers use (libs/formats).
geryon_fuzzer(apple_fuzz SOURCES apple_fuzz.cc LIBS geryon::formats)
# Go's build info, API snapshots, symbol names and versions (libs/formats/golang).
geryon_fuzzer(golang_fuzz SOURCES golang_fuzz.cc LIBS geryon::formats)
geryon_fuzzer(pe_directories_fuzz SOURCES pe_directories_fuzz.cc LIBS geryon::formats)  # the PE data directories' readers
geryon_fuzzer(sarif_fuzz SOURCES sarif_fuzz.cc LIBS geryon::formats)  # SARIF logs
geryon_fuzzer(jni_fuzz SOURCES jni_fuzz.cc LIBS geryon::formats)  # the JNI helper's DEX and class readers, names and descriptors
geryon_fuzzer(objc_fuzz SOURCES objc_fuzz.cc LIBS geryon::formats)  # the Objective-C type metadata readers
geryon_fuzzer(dyld_fuzz SOURCES archive_fuzz.cc DEFINES GERYON_FUZZ_DYLD=true LIBS geryon::loaders)
# A fuzzer per Add To Program loader that has no load of its own: its load into a small PE.
foreach(_loader "def=Module Definition (DEF)=fuzz.def" "map=Program Mapfile (MAP)=fuzz.map" "dbg=Debug Symbols (DBG)=fuzz.dbg"
                "xml=XML Input Format=fuzz.xml")
  string(REPLACE "=" ";" _parts "${_loader}")
  list(GET _parts 0 _short)
  list(GET _parts 1 _name)
  list(GET _parts 2 _file)
  geryon_fuzzer(${_short}_loadinto_fuzz SOURCES loadinto_fuzz.cc DEFINES "GERYON_FUZZ_LOADER=\"${_name}\"" "GERYON_FUZZ_NAME=\"${_file}\""
                LIBS geryon::importer geryon::loaders geryon::lang geryon::ghidra_env geryon::settings)
endforeach()
# A C prototype as a TYPEINFO_CMT's: CParser's subset and ApplyFunctionSignatureCmd
# on a function of the same small PE.
geryon_fuzzer(prototype_fuzz SOURCES prototype_fuzz.cc LIBS geryon::importer geryon::loaders geryon::lang geryon::ghidra_env geryon::settings geryon::edit geryon::listing)

# The debug information readers, seeded from the corpus with tools/fuzz/seed-debug.py.
set(_trial_libs geryon::analysis geryon::importer geryon::loaders geryon::lang geryon::ghidra_env geryon::settings geryon::edit geryon::listing)
geryon_fuzzer(dwarf_fuzz SOURCES dwarf_fuzz.cc LIBS ${_trial_libs})  # a whole DWARF import into a small ELF
target_include_directories(dwarf_fuzz PRIVATE "${PROJECT_SOURCE_DIR}/libs/analysis/src")
geryon_fuzzer(pdb_fuzz SOURCES pdb_fuzz.cc LIBS geryon::formats)  # the PDB reader, every stream as `geryon-cli pdb` reads it
geryon_fuzzer(pdb_apply_fuzz SOURCES pdb_fuzz.cc DEFINES GERYON_FUZZ_PDB_APPLY LIBS ${_trial_libs})  # PDB Universal's applicator on a small PE
target_include_directories(pdb_apply_fuzz PRIVATE "${PROJECT_SOURCE_DIR}/libs/analysis/src")
geryon_fuzzer(fid_fuzz SOURCES fid_fuzz.cc LIBS geryon::formats)  # Function ID's database reader
add_executable(fid_seeds fid_seeds.cc)  # not a fuzzer: fid_fuzz's seeds, cut from the installed databases
target_link_libraries(fid_seeds PRIVATE geryon::formats geryon::db)
geryon_target_defaults(fid_seeds)
geryon_fuzzer(gcc_exceptions_fuzz SOURCES gcc_exceptions_fuzz.cc LIBS ${_trial_libs})  # the GCC Exception Handlers analyzer over a small ELF
# BinDiff interop's readers: BinExport files, and .BinDiff results where Qt's SQL
# module is there.
geryon_fuzzer(binexport_fuzz SOURCES binexport_fuzz.cc LIBS geryon::bindiff)
if(TARGET geryon::bindiff_results)
  geryon_fuzzer(bindiff_fuzz SOURCES bindiff_fuzz.cc LIBS geryon::bindiff_results)
endif()
