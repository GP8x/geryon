#pragma once

// DWARF's line tables as Ghidra 12.2 reads and runs them (ghidra.app.util.bin.format.dwarf.line):
// a unit's DWARFLine (its header, directories and files, of DWARF 2 to 5) and the rows its line
// number program gives (DWARFLineProgramExecutor).

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/dwarf/dwarf.hh"

namespace geryon::formats::dwarf {

/// DWARFFile: a directory or a file of a line table.
struct LineFile {
  std::string name;
  int directory_index = -1;
  std::int64_t modification_time = 0, length = 0;
  std::optional<std::vector<std::uint8_t>> md5;
};

/// What reading a line table needs of its unit: its compile directory (DW_AT_comp_dir), pointer
/// size, the import's charset, and a DWARF 5 entry's strings (as DIEContainer.getString).
struct LineContext {
  std::optional<std::string> compile_directory;
  int pointer_size = 8;
  std::string charset = "UTF-8";
  std::function<std::string(Form form, std::int64_t offset_or_index)> string_of;
};

/// DWARFLine.
struct LineTable {
  std::int64_t start = 0, end = 0, length = 0;
  int int_size = 4;
  int version = 0;
  int minimum_instruction_length = 0, maximum_operations_per_instruction = 0;
  bool default_is_stmt = false;
  int line_base = 0, line_range = 0, opcode_base = 0;
  std::vector<int> standard_opcode_lengths;
  std::vector<LineFile> directories, files;
  int address_size = 0, segment_selector_size = 0;
  std::int64_t opcodes_start = 0;

  /// getDir and getFile, with Java's IOException for an index out of range (a DWARF 4 file's from 1).
  [[nodiscard]] const LineFile& directory(int index) const;
  [[nodiscard]] const LineFile& file(int index) const;
  /// DWARFFile.getPathName: its directory's name and its own, joined; its own if the directory isn't
  /// there.
  [[nodiscard]] std::string path_of(const LineFile& file) const;
};
/// DWARFLine.read, from the reader's index (a unit's DW_AT_stmt_list).
[[nodiscard]] LineTable read_line_table(BinaryReader& reader, int default_int_size, const LineContext& unit);

/// DWARFLineProgramState: a row of the line table.
struct LineRow {
  std::int64_t address = 0;
  int file = 1, line = 1, column = 0;
  bool is_statement = false, basic_block = false, end_sequence = false, prologue_end = false, epilogue_begin = false;
  std::int64_t isa = 0, discriminator = 0;
  bool tombstone = false;  ///< a set_address of 0 where 0 marks code that's gone
};
/// DWARFLineProgramExecutor.allRows over .debug_line: the rows its program gives, an end
/// sequence's address one before where it ends.
[[nodiscard]] std::vector<LineRow> line_rows(const ByteProvider& debug_line, bool little_endian, const LineTable& table, int pointer_size,
                                             bool address_0_is_tombstone);

/// FSUtilities.appendPath of two: joined by one slash, none where either is empty.
[[nodiscard]] std::string append_path(std::string_view a, std::string_view b);

}  // namespace geryon::formats::dwarf
