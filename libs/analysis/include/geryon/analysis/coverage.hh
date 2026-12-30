#pragma once

// Coverage over a program: a coverage file's modules matched to the program by name, its
// blocks made the program's addresses, and what that covers of a function: its instructions, its
// blocks and its frontier, the covered blocks with a successor that isn't. The files themselves
// are formats::coverage's to read.

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "geryon/analysis/flow_graph.hh"
#include "geryon/base/error.hh"
#include "geryon/formats/coverage.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
struct Function;
}  // namespace geryon::program

namespace geryon::analysis::coverage {

/// How alike a module's name and the program's are: the same, the same but for case, the same
/// but for an extension or a version (bash.exe, libfoo.so.1.2 for libfoo.so), or not at all.
enum class Likeness : std::uint8_t { None, Similar, Caseless, Exact };

/// A module that may be the program: its first segment's index in the file's modules
/// (formats::coverage::family_of), its segments, how alike its name is and how many blocks it has.
struct Candidate {
  std::size_t module = 0;
  std::vector<std::size_t> segments;
  Likeness likeness = Likeness::None;
  std::size_t blocks = 0;
};

/// The names the program goes by: its own, and its Executable Location's last part.
[[nodiscard]] std::vector<std::string> program_names(const program::Program& program);

/// The modules of a file that could be the program, the most alike first (then those with more
/// blocks). `chosen` of them are as alike as the first: one is the match, more are a choice to
/// make, and none (every module listed as Likeness::None) means no name matched, and a choice by
/// hand is all there is. A file without modules (an address list) has no candidates.
struct Matching {
  std::vector<Candidate> candidates;
  std::size_t chosen = 0;
};
[[nodiscard]] Matching match_modules(const formats::coverage::File& file, std::span<const std::string> names);

/// What a coverage file comes to in a program.
struct Mapped {
  program::AddressSet addresses;
  std::string module;      ///< the module taken for the program, by its path; empty for an address list
  std::size_t blocks = 0;  ///< its blocks mapped
  std::size_t outside = 0; ///< of them, those outside the program's memory, left out
  std::size_t spaces = 0;  ///< an address list's blocks in a space the program doesn't have, left out
  struct Unmatched {
    std::string module;  ///< by its path
    std::size_t blocks = 0;
  };
  std::vector<Unmatched> unmatched;  ///< the other modules' blocks, by module, the most first
  /// What it says of what was left: "3,456 blocks of libc.so.6 aren't this program's" …
  [[nodiscard]] std::vector<std::string> report() const;
};

/// Maps a file's blocks into the program. A module's (a Candidate's `module`, needed when the
/// file has modules) go at the program's image base, plus their segment's start less the module's
/// first segment's start, plus their offset. An address list's are the program's own addresses,
/// in the default space or the space they name. A block of no size is the instruction there, or
/// one byte where there's none; blocks outside the program's memory are left out.
[[nodiscard]] Result<Mapped> map_to_program(const formats::coverage::File& file, std::optional<std::size_t> module, const listing::ListingModel& model);

/// What a function's coverage is: an instruction is covered when it starts in the set, a block
/// when any of its bytes is in it; a frontier block is covered with an edge out to one that isn't.
/// Its blocks are counted only where something of it is covered (0 otherwise: none ran).
struct FunctionCoverage {
  std::size_t instructions = 0, covered_instructions = 0;
  std::size_t blocks = 0, covered_blocks = 0;
  program::AddressSet covered_block_ranges;  ///< the covered blocks, whole
  program::AddressSet frontier;              ///< the frontier blocks, whole
  std::vector<program::Address> frontier_branches;  ///< each frontier block's last instruction
  /// Per cent of its blocks or its instructions covered; 0 for a function with none.
  [[nodiscard]] double percent(bool by_blocks) const;
};
[[nodiscard]] FunctionCoverage function_coverage(listing::ListingModel& model, const program::Function& f, const program::AddressSet& covered);
/// The same over a flow graph already made (a function graph's), with each vertex's state.
struct BlockCoverage {
  std::vector<bool> covered, frontier;  ///< per vertex
};
[[nodiscard]] BlockCoverage block_coverage(const FlowGraph& g, const program::AddressSet& covered);

}  // namespace geryon::analysis::coverage

namespace geryon::analysis {

/// How complex a function is, for the heat maps: its instructions, its calls and how
/// deeply its loops nest, per block of its flow graph and for it all (the loop depth its deepest).
struct Complexity {
  struct Block {
    program::Address first, last;
    int instructions = 0, calls = 0, loop_depth = 0;
  };
  std::vector<Block> blocks;  ///< the flow graph's, in its order
  int instructions = 0, calls = 0, loop_depth = 0;
};
/// A function's, from its flow graph (none: a function whose entry has no instruction counts nothing).
[[nodiscard]] Complexity complexity(listing::ListingModel& model, const program::Function& f);
[[nodiscard]] Complexity complexity(const listing::ListingModel& model, const FlowGraph& g);

}  // namespace geryon::analysis
