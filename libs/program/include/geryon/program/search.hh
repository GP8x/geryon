#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::program {

class Program;

/// A byte pattern with a mask per byte, as Ghidra's memory search builds them: a byte
/// matches where (memory & mask) == (value & mask); a 0 mask matches anything.
struct BytePattern {
  std::vector<std::uint8_t> value, mask;
  bool fold_ascii_case = false;  ///< ASCII letters match either case (a string search)

  /// Hex bytes, spaced or not: "48 8b ?? 24", "488b??24"; "?" is a wildcard nibble ("4?").
  [[nodiscard]] static Result<BytePattern> hex(std::string_view text);
  /// Bits, eight per byte, spaces ignored; "x", "." or "?" matches either bit.
  [[nodiscard]] static Result<BytePattern> binary(std::string_view text);
  enum class Encoding { Utf8, Utf16Le, Utf16Be };
  /// A string's bytes in an encoding (ASCII is UTF-8's subset).
  [[nodiscard]] static Result<BytePattern> string(std::string_view utf8, Encoding encoding, bool case_sensitive);

  [[nodiscard]] std::size_t size() const { return value.size(); }
  /// The first match in `data` at or after `from`.
  [[nodiscard]] std::optional<std::size_t> find(std::span<const std::uint8_t> data, std::size_t from) const;
};

/// A match: where it starts and how many bytes it covers.
struct MemoryMatch {
  Address address;
  std::size_t length = 0;
};

/// A matcher over bytes: the first match at or after `from` (its offset and length).
using ByteMatcher = std::function<std::optional<std::pair<std::size_t, std::size_t>>(std::span<const std::uint8_t> data,
                                                                                      std::size_t from)>;

/// Where a search looks: memory's initialized blocks, within this set when given.
struct SearchScope {
  std::optional<AddressSet> set;
};

/// Searches the initialized memory in scope, block by block in address order, reading
/// each in chunks (a match longer than kSearchOverlap bytes can be missed across a chunk
/// boundary). Stops after `max` matches or once `cancel` is set; tells `progress` how far it
/// is (0–100). Reads a const Program only, so it can run on a worker thread.
inline constexpr std::size_t kSearchOverlap = 4096;
[[nodiscard]] std::vector<MemoryMatch> search_memory(const Program& program, const ByteMatcher& matcher, const SearchScope& scope,
                                                     std::size_t max, const std::atomic<bool>* cancel = nullptr,
                                                     const std::function<void(int)>& progress = {});

}  // namespace geryon::program
