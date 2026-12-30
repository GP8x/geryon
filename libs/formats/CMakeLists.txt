# Readers of file formats: bytes in, records out, nothing applied. What applies them is the
# loaders' and analyzers' (libs/loaders, libs/analysis), writing through the editor.
add_library(geryon_formats
  src/apple/apple_single_double.cc
  src/bytes.cc
  src/coff/archive.cc
  src/coff/coff_header.cc
  src/coverage/coverage.cc
  src/coverage/expression.cc
  src/dwarf/constants.cc
  src/dwarf/dwarf.cc
  src/dwarf/tables.cc
  src/dwarf/line.cc
  src/dwarf/expression.cc
  src/elf/elf_extension.cc
  src/elf/elf_header.cc
  src/fid/fid.cc
  src/fid/fid_writer.cc
  src/sarif/sarif.cc
  src/jni/jni.cc
  src/fid/hash.cc
  src/macho/macho_header.cc
  src/pdb/dbi.cc
  src/pdb/lines.cc
  src/pdb/msf.cc
  src/pdb/pdb.cc
  src/pdb/primitives.cc
  src/pdb/registers.cc
  src/pdb/symbol_emit.cc
  src/pdb/symbol_records.cc
  src/pdb/symbols.cc
  src/pdb/type_emit.cc
  src/pdb/types.cc
  src/minidump/minidump.cc
  src/ne/ne.cc
  src/pe/pe_directories.cc
  src/pe/pe_resources.cc
  src/pe/pe_header.cc)
add_library(geryon::formats ALIAS geryon_formats)
target_include_directories(geryon_formats PUBLIC include)
# libs/program for Java's charset decoding (java_string), until that moves to libs/base.
# libs/db for Function ID's databases, read in place.
target_link_libraries(geryon_formats PUBLIC geryon::base geryon::db PRIVATE geryon::program)
geryon_target_defaults(geryon_formats)
# The Mach-O header and COFF archive readers came from libs/loaders, and keep its rule: they are
# Ghidra's Java ported, whose int and long arithmetic wraps, so theirs does too.
set_source_files_properties(src/coff/archive.cc src/macho/macho_header.cc PROPERTIES
  COMPILE_OPTIONS "-fwrapv;$<$<BOOL:${GERYON_SANITIZE}>:-fno-sanitize=signed-integer-overflow>")
# So did the COFF, ELF and PE header readers, and the AppleSingle/AppleDouble reader is Java's too.
# The ELF header reader takes its type tables from the compatibility profile.
target_link_libraries(geryon_formats PUBLIC geryon::compat)
set_source_files_properties(src/apple/apple_single_double.cc src/coff/coff_header.cc src/elf/elf_extension.cc src/elf/elf_header.cc src/pe/pe_header.cc PROPERTIES
  COMPILE_OPTIONS "-fwrapv;$<$<BOOL:${GERYON_SANITIZE}>:-fno-sanitize=signed-integer-overflow>")
# Go's readers: the build id and build info (from libs/loaders), versions, symbol
# names, and the API snapshots read from the install (nlohmann's JSON for Gson's).
target_sources(geryon_formats PRIVATE src/golang/api_snapshot.cc src/golang/build_info.cc src/golang/symbol_name.cc src/golang/version.cc)
target_link_libraries(geryon_formats PRIVATE nlohmann_json::nlohmann_json)
set_source_files_properties(src/golang/build_info.cc PROPERTIES
  COMPILE_OPTIONS "-fwrapv;$<$<BOOL:${GERYON_SANITIZE}>:-fno-sanitize=signed-integer-overflow>")
# Objective-C's type metadata: Java's long and int arithmetic wraps, so theirs does too.
target_sources(geryon_formats PRIVATE src/objc/objc.cc src/objc/objc1.cc)
set_source_files_properties(src/objc/objc.cc src/objc/objc1.cc PROPERTIES
  COMPILE_OPTIONS "-fwrapv;$<$<BOOL:${GERYON_SANITIZE}>:-fno-sanitize=signed-integer-overflow>")
