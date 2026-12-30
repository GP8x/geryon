#pragma once

// BinExport: a program as BinExport2 (binexport2.proto), the file BinDiff
// diffs, and such a file read back. What's written follows the format's own rules: every
// expression, operand, mnemonic, instruction and basic block stored once; instructions by
// address, an address only where one doesn't follow on from the one before; mnemonics by how
// often they're used, the most common first (the field's default); call graph vertices and each
// flow graph's blocks by address.

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::bindiff {

struct BinExportOptions {
  /// Meta's executable_name: the program's Executable Location's file name where empty.
  std::string executable_name;
  /// Meta's executable_id: its Executable SHA256 where empty.
  std::string executable_id;
  /// Meta's timestamp, Unix time; none: now.
  std::optional<std::int64_t> timestamp;
};

/// The program as a BinExport2 message, serialized.
[[nodiscard]] Result<std::string> binexport(listing::ListingModel& model, const BinExportOptions& options = {});
[[nodiscard]] Result<void> write_binexport(listing::ListingModel& model, const std::filesystem::path& out, const BinExportOptions& options = {});

/// What a BinExport2 file holds, read back.
struct BinExportFunction {
  std::uint64_t address = 0;
  std::string type;  ///< NORMAL, LIBRARY, IMPORTED, THUNK, INVALID
  std::string name;  ///< the mangled name, empty where there's none
  std::string demangled;
  int blocks = 0, edges = 0, instructions = 0;  ///< of its flow graph, where it has one
};
struct BinExportFile {
  std::string executable_name, executable_id, architecture;
  std::int64_t timestamp = 0;
  int instructions = 0, basic_blocks = 0, flow_graphs = 0, call_edges = 0, mnemonics = 0, expressions = 0, operands = 0;
  int comments = 0, string_references = 0, data_references = 0, sections = 0, libraries = 0;
  std::vector<BinExportFunction> functions;  ///< the call graph's vertices, by address
  /// The format's rules a file breaks, each said once; none for a good file.
  std::vector<std::string> problems;
};

/// Reads a BinExport2 message, checking the format's rules (indices in range, vertices and each
/// flow graph's blocks sorted by address, an operand's expressions one tree, an edge from its
/// block's last instruction's block …).
[[nodiscard]] Result<BinExportFile> read_binexport(const std::string& bytes);
[[nodiscard]] Result<BinExportFile> read_binexport_file(const std::filesystem::path& path);

}  // namespace geryon::bindiff
