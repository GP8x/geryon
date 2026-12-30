#pragma once

// DataType.isEquivalent between a type of one program and a type of another: what
// Program Diff asks of two defined data's types and of two variables' (DefinedDataComparator,
// VariableDB.isEquivalent). The editor's Resolver asks it of a stored type and one being resolved
// into the same program; this asks it of two programs' stored types, read-only.

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "geryon/program/data_types.hh"

namespace geryon::diff::detail {

class TypeEquivalence {
 public:
  TypeEquivalence(const program::DataTypeManager& a, const program::DataTypeManager& b) : a_(a), b_(b) {}
  /// A's `x`.isEquivalent(B's `y`).
  [[nodiscard]] bool equivalent(std::int64_t x, std::int64_t y);
  /// DataTypeUtilities.isSameOrEquivalentDataType: never the same instance across programs.
  [[nodiscard]] bool same_or_equivalent(std::int64_t x, std::int64_t y) { return equivalent(x, y); }

 private:
  [[nodiscard]] bool composite(const program::DataTypeRecord& x, const program::DataTypeRecord& y);
  [[nodiscard]] bool function(const program::DataTypeRecord& x, const program::DataTypeRecord& y);
  [[nodiscard]] bool typedef_(const program::DataTypeRecord& x, const program::DataTypeRecord& y);
  [[nodiscard]] bool dynamic(const program::DataTypeManager& m, std::int64_t id) const;

  const program::DataTypeManager& a_;
  const program::DataTypeManager& b_;
  /// getCachedEquivalence: a pair's answer, none while it's being worked out.
  std::map<std::pair<std::int64_t, std::int64_t>, std::optional<bool>> cache_;
  std::set<std::pair<std::int64_t, std::int64_t>> pointers_;  ///< isEquivalentActive
};

}  // namespace geryon::diff::detail
