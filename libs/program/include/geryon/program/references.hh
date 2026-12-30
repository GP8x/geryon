#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::db {
struct Changes;
}

namespace geryon::program {

class Program;

/// A reference from the "FROM REFS" lists (RefListV0, or BigRefListV0 tables for long lists).
struct Reference {
  Address from;
  Address to;
  int type = 0;  ///< RefType value
  int op = 0;    ///< operand index (-1 for mnemonic references)
  int source = 0;
  bool primary = false;
  bool offset = false;
  bool shifted = false;
  std::int64_t offset_or_shift = 0;
  std::optional<std::int64_t> symbol_id;
};

class ReferenceTable {
 public:
  [[nodiscard]] static Result<ReferenceTable> load(const Program& program);

  /// References by source address. Entry-point references (from Ghidra's external "from"
  /// address) are kept apart, in entry_points().
  [[nodiscard]] const std::map<Address, std::vector<Reference>>& from() const { return from_; }
  [[nodiscard]] const std::vector<Address>& entry_points() const { return entries_; }
  /// Goes up when entry_points() may have changed.
  [[nodiscard]] std::uint64_t entry_points_version() const { return entries_version_; }
  /// Goes up when entry_points() was read anew, not only added to.
  [[nodiscard]] std::uint64_t entry_points_reset() const { return entries_reset_; }
  /// Referenced addresses (hasReferencesTo) and their reference level (getReferenceLevel).
  [[nodiscard]] const std::map<Address, int>& levels() const { return levels_; }

  /// One entry of a "TO REFS" list: where a reference to the address comes from (invalid
  /// for an entry point's), with its operand and type.
  struct Source {
    Address from;
    int op = 0;
    int type = 0;
  };
  /// getReferencesTo's order: each referenced address's sources as stored (the order the
  /// references were added in).
  [[nodiscard]] const std::map<Address, std::vector<Source>>& to() const { return to_; }
  /// Reads again what `changes` touched, and says which referenced addresses that affects.
  std::vector<Address> apply(const Program& program, const db::Changes& changes);

 private:
  std::map<Address, std::vector<Source>> to_;
  std::map<Address, std::vector<Reference>> from_;
  std::vector<Address> entries_;
  std::uint64_t entries_version_ = 0, entries_reset_ = 0;
  std::map<Address, int> levels_;
};

}  // namespace geryon::program
