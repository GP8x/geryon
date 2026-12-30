#pragma once

// The Search panel's Address tables mode: runs of pointers analysis didn't make, and the
// two things done with them, Make Table and Disassemble (AutoTableDisassemblerPlugin).

#include <cstddef>
#include <memory>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/base/error.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis {

struct TableQuery {
  int minimum_length = 3;  ///< entries, 2 or more
  /// Of the table's start and of every entry's target; 0 is the language's instruction alignment,
  /// or 1 where it has a low-bit code mode (Thumb, MIPS16).
  int alignment = 0;
  int skip = 0;  ///< bytes between entries
  /// Shifted pointers, where the data organization shifts them.
  bool shifted = true;
};

/// The alignment a query of 0 takes in this program.
[[nodiscard]] int default_table_alignment(const listing::ListingModel& model);

/// An Address tables search over the scope (every block, initialized or not, as Ghidra's), a table
/// at an address at a time and on past it (past the skips too, where Ghidra resumes inside a table
/// with skips). A match is a table: its address the top, its length the table's bytes with its
/// index, its value its entries, its `to` its first target, its text the first target's bytes as
/// hex and ASCII (Ghidra's Data column).
[[nodiscard]] Result<std::unique_ptr<search::Search>> find_address_tables(listing::ListingModel& model, const TableQuery& query, const search::Scope& scope,
                                                                          std::size_t max);

/// Make Table on the tables at `tops` (each as find_address_tables found it), from entry `offset`
/// on: pointers, the index after a table, AddrTable and IndexToAddrTable labels with `auto_label`.
/// How many were made; a table that would cover an instruction or other data isn't.
struct MadeTables {
  int made = 0, refused = 0;
  int gone = 0;  ///< no longer a table with these settings: left alone, as Ghidra leaves them
};
[[nodiscard]] Result<MadeTables> make_address_tables(Manager& manager, const std::vector<program::Address>& tops, const TableQuery& query, int offset,
                                                     bool auto_label);

/// Disassemble at each undefined, aligned target of the tables at `tops`, from entry `offset` on
/// (an odd target in a language with a low-bit code mode in that mode). What it disassembled.
[[nodiscard]] Result<program::AddressSet> disassemble_address_tables(Manager& manager, const std::vector<program::Address>& tops, const TableQuery& query,
                                                                     int offset);

}  // namespace geryon::analysis
