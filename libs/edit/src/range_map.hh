#pragma once

#include <functional>
#include <optional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/db/writer.hh"
#include "geryon/program/program.hh"

namespace geryon::edit::detail {

/// A table of address ranges and their values (AddressRangeMapDB): a record's key is where its
/// range starts, and it holds where it ends and the value. Neighbors with one value are merged.
class RangeMap {
 public:
  /// `key_of` gives an address's key, making a new address map base if it must.
  using KeyOf = std::function<Result<std::int64_t>(program::Address)>;
  RangeMap(db::Writer& writer, const program::Program& program, std::string name, db::FieldKind kind, bool indexed, KeyOf key_of);

  /// Gives the range `value`, or clears it.
  [[nodiscard]] Result<void> paint(program::Address first, program::Address last, const std::optional<db::Value>& value);
  /// Changes what's over a range piece by piece, gaps included, for a value that's only part of
  /// what a record holds.
  using Change = std::function<std::optional<db::Value>(const std::optional<db::Value>&)>;
  [[nodiscard]] Result<void> change(program::Address first, program::Address last, const Change& change);
  /// The value at an address, if any.
  [[nodiscard]] Result<std::optional<db::Value>> value_at(program::Address address);
  /// AddressRangeMapDB.moveAddressRange: what's in a range, the same distance on.
  [[nodiscard]] Result<void> move(program::Address from, program::Address to, std::uint64_t length);
  /// The different values anywhere in a range.
  [[nodiscard]] Result<std::vector<db::Value>> values_in(program::Address first, program::Address last);
  /// AddressRangeMapDB.getAddressRanges(first, last)'s first: the first painted range reaching into
  /// [first, last], cut to it.
  [[nodiscard]] Result<std::optional<std::pair<program::Address, program::Address>>> first_range_in(program::Address first, program::Address last);
  /// Whether any range has `value`.
  [[nodiscard]] Result<bool> holds(const db::Value& value);
  /// The first and last address painted with `value`, if any is.
  [[nodiscard]] Result<std::optional<std::pair<program::Address, program::Address>>> extent(const db::Value& value);

 private:
  [[nodiscard]] program::Address start_of(const db::Record& record) const;
  [[nodiscard]] program::Address end_of(const db::Record& record) const;
  [[nodiscard]] bool exists() const;
  [[nodiscard]] Result<void> create();
  [[nodiscard]] Result<void> add(program::Address first, program::Address last, const db::Value& value);
  [[nodiscard]] Result<void> paint_ready();
  [[nodiscard]] Result<void> split_wrapped();
  /// AddressKeyRecordIterator: the nearest record at or past an address, in address order.
  [[nodiscard]] Result<std::optional<db::Record>> after(program::Address address, bool inclusive);
  [[nodiscard]] Result<std::optional<db::Record>> before(program::Address address, bool inclusive);
  [[nodiscard]] Result<std::optional<program::Address>> check_before(program::Address first, program::Address last, const std::optional<db::Value>& value);
  [[nodiscard]] Result<program::Address> fix_inside(program::Address first, program::Address last, const std::optional<db::Value>& value);
  [[nodiscard]] Result<program::Address> merge_next(program::Address last, const std::optional<db::Value>& value);

  db::Writer& writer_;
  const program::Program& program_;
  std::string table_;
  db::FieldKind kind_;
  bool indexed_;
  KeyOf key_of_;
  bool checked_wrap_ = false;
};

}  // namespace geryon::edit::detail
