#pragma once

// Go's version numbers as Ghidra 12.2 reads them (ghidra.app.util.bin.format.golang): GoVer,
// GoVerRange and GoVerSet, which say which Go releases a structure field or a register layout is
// for.

#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::formats::golang {

/// GoVer: major.minor.patch. 0.0 is invalid; -1.-1 is the wildcard; a patch of -1 matches any.
struct GoVer {
  int major = 0, minor = 0, patch = 0;

  /// GoVer.parse: what follows the first character that's neither '.' nor a digit dropped, then
  /// at least major.minor; a missing patch is 0. Anything else is INVALID.
  [[nodiscard]] static GoVer parse(std::string_view s);
  /// parseWildcardPatch: a missing patch is -1.
  [[nodiscard]] static GoVer parse_wildcard_patch(std::string_view s);
  [[nodiscard]] static constexpr GoVer invalid() { return {0, 0, 0}; }
  [[nodiscard]] static constexpr GoVer any() { return {-1, -1, -1}; }

  [[nodiscard]] bool is_invalid() const { return major == 0 && minor == 0; }
  [[nodiscard]] bool is_wildcard() const { return major == -1 && minor == -1; }
  [[nodiscard]] GoVer prev_patch() const { return {major, minor, patch > 0 ? patch - 1 : 0}; }
  [[nodiscard]] GoVer with_patch(int p) const { return {major, minor, p}; }
  /// compareTo: a patch of -1 on either side compares equal.
  [[nodiscard]] int compare(const GoVer& o) const;
  /// toString: "1.21.3", or "1.21" for a wildcard patch.
  [[nodiscard]] std::string str() const;

  friend bool operator==(const GoVer&, const GoVer&) = default;
};

/// GoVerRange: from start to end, either a wildcard.
struct GoVerRange {
  GoVer start = GoVer::invalid(), end = GoVer::invalid();

  [[nodiscard]] static GoVerRange all() { return {GoVer::any(), GoVer::any()}; }
  /// GoVerRange.parse: "1.2-1.5", "1.2+" or "1.2-" (to any), "-1.2" (from any), "1.2" alone. Both
  /// ends wildcards, or either invalid, is EMPTY.
  [[nodiscard]] static GoVerRange parse(std::string_view s);
  [[nodiscard]] bool is_empty() const { return start.is_invalid() || end.is_invalid(); }
  [[nodiscard]] bool has_wildcard() const { return start.is_wildcard() || end.is_wildcard(); }
  [[nodiscard]] bool contains(const GoVer& v) const;
};

/// GoVerSet: ranges separated by commas, or "all".
struct GoVerSet {
  std::vector<GoVerRange> ranges;

  [[nodiscard]] static GoVerSet all() { return {{GoVerRange::all()}}; }
  /// GoVerSet.parse: an error (Java's IOException) for a start wildcard after the first range or
  /// a range after one that ends in a wildcard; empty ranges are skipped.
  [[nodiscard]] static Result<GoVerSet> parse(std::string_view s);
  [[nodiscard]] bool is_empty() const { return ranges.empty(); }
  [[nodiscard]] bool contains(const GoVer& v) const;
};

}  // namespace geryon::formats::golang
