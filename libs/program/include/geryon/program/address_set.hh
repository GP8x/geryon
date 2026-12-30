#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "geryon/program/address.hh"

namespace geryon::program {

/// A set of addresses (Ghidra's AddressSet): inclusive ranges, disjoint and merged where they
/// touch, in address order. Spaces stay apart: a range never crosses one.
class AddressSet {
 public:
  struct Range {
    Address first, last;
    friend bool operator==(const Range&, const Range&) = default;
  };

  void add(Address first, Address last);
  void add(Address a) { add(a, a); }
  void add(const AddressSet& other);
  void remove(Address first, Address last);
  void remove(const AddressSet& other);
  void clear() { ranges_.clear(); }

  [[nodiscard]] bool empty() const { return ranges_.empty(); }
  [[nodiscard]] bool contains(Address a) const;
  /// Whether every address in [first, last] is in the set (AddressSetView.contains(start, end)).
  [[nodiscard]] bool contains(Address first, Address last) const;
  /// Whether any address in [first, last] is in the set.
  [[nodiscard]] bool intersects(Address first, Address last) const;
  /// The addresses in both.
  [[nodiscard]] AddressSet intersection(const AddressSet& other) const;
  /// getNumAddresses.
  [[nodiscard]] std::uint64_t count() const;
  /// The range holding `a`, or else the first after it.
  [[nodiscard]] std::optional<Range> range_from(Address a) const;
  /// The last address of the set below `a`.
  [[nodiscard]] std::optional<Address> last_below(Address a) const;
  [[nodiscard]] std::vector<Range> ranges() const;
  /// The first and last addresses; only when not empty.
  [[nodiscard]] Address first() const { return ranges_.begin()->first; }
  [[nodiscard]] Address last() const { return ranges_.rbegin()->second; }
  /// Range stepping (NextRangeAction, PreviousRangeAction): where the cursor at `at`, its code
  /// unit ending at `unit_last`, goes to reach the next range forward, or the previous one back.
  /// Forward that's the next range's start; back, the range's own start when the cursor is inside
  /// it, else the previous range's. With `ends` (Navigation's Top and Bottom of Range) a range's
  /// last address is a stop too: forward before leaving it, back as the previous range is reached.
  /// None where there's nothing that way.
  [[nodiscard]] std::optional<Address> step(Address at, Address unit_last, bool forward, bool ends) const;

  friend bool operator==(const AddressSet& a, const AddressSet& b) { return a.ranges_ == b.ranges_; }

 private:
  std::map<Address, Address> ranges_;  ///< first -> last
};

}  // namespace geryon::program
