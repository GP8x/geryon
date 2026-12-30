#pragma once

// BinDiff's result files: a program match written as a `.BinDiff`
// SQLite database in the schema BinDiff's DatabaseWriter makes (its `file`, `metadata`,
// `function`, `basicblock`, `instruction` and algorithm tables), and such a file read back and
// checked against that schema's rules. A pair's basic block matches are the CFG diff's
// and its instruction matches the instruction correlation's inside them; the `file` rows count
// what the BinExport file Geryon writes for each program holds, as BinDiff counts it. Through
// Qt's SQL module and its SQLite driver: a command-line run is given the QCoreApplication
// it needs.

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compare/program_match.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::bindiff {

struct BinDiffWriteOptions {
  /// The `file` rows' filename: each program's BinExport file's name without its extension; its
  /// program's name where empty.
  std::string filename1, filename2;
  std::string description;
  /// The metadata's `created` and `modified`, "YYYY-MM-DD HH:MM:SS" UTC; empty: now.
  std::string created;
};

/// Writes `pairs` (a's functions with b's) to `out`, replacing what's there.
[[nodiscard]] Result<void> write_bindiff(const std::filesystem::path& out, listing::ListingModel& a, listing::ListingModel& b,
                                         const std::vector<compare::FunctionMatch>& pairs, const BinDiffWriteOptions& options = {},
                                         const std::function<bool()>& stop = {});

/// What a `.BinDiff` file holds.
struct BinDiffFile {
  struct Program {
    std::string filename, exe_filename, hash;
    int functions = 0, library_functions = 0, calls = 0, basic_blocks = 0, library_basic_blocks = 0, edges = 0, library_edges = 0, instructions = 0,
        library_instructions = 0;
  };
  struct Function {
    std::uint64_t address1 = 0, address2 = 0;
    std::string name1, name2;
    double similarity = 0, confidence = 0;
    int flags = 0;
    std::string algorithm;  ///< its functionalgorithm row's name
    bool evaluate = false, comments_ported = false;
    int basic_blocks = 0, edges = 0, instructions = 0;
  };
  Program primary, secondary;
  std::string version, description, created, modified;
  double similarity = 0, confidence = 0;
  std::vector<Function> functions;  ///< by address1
  int basic_block_matches = 0, instruction_matches = 0;
  /// The schema's rules a file breaks, each said once; none for a good file.
  std::vector<std::string> problems;
};

/// Reads a `.BinDiff` file, read-only, checking it against the schema: the tables and their
/// columns, one metadata row naming two file rows, ids unique, each function matched once on each
/// side, every algorithm, function and basic block referred to there.
[[nodiscard]] Result<BinDiffFile> read_bindiff(const std::filesystem::path& path);

/// A `.BinDiff` file's pairs as the program match has them, by the addresses' offsets in each
/// program's default space: imported (Matcher::Imported) with the file's similarity and
/// confidence. A row with no function at either end is left out and counted in `missing`.
struct ImportedPairs {
  std::vector<compare::FunctionMatch> pairs;
  int missing = 0;
};
[[nodiscard]] ImportedPairs imported_pairs(const BinDiffFile& file, const listing::ListingModel& a, const listing::ListingModel& b);

/// Whether `path` starts as an SQLite database does.
[[nodiscard]] bool is_sqlite(const std::filesystem::path& path);

}  // namespace geryon::bindiff
