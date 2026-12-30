#pragma once

// DWARF's tables beside .debug_info, as Ghidra 12.2 reads them: the string tables (StringTable),
// DWARF 5's indirect tables and their headers (DWARFIndirectTable: string offsets, addresses,
// range lists, location lists), and range and location lists of DWARF 4 and 5.

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/dwarf/dwarf.hh"

namespace geryon::formats::dwarf {

/// StringTable: strings by their offset in .debug_str or .debug_line_str, read once.
class StringTable {
 public:
  StringTable(const ByteProvider& section, bool little_endian, std::string charset);
  /// getStringAtOffset: an IOException for an offset outside the section.
  [[nodiscard]] const std::string& at(std::int64_t offset);

 private:
  BinaryReader reader_;
  std::string charset_;
  std::map<std::int64_t, std::string> cache_;
};

/// DWARFIndirectTableHeader: one table of a DWARF 5 section of them, and how its elements are found.
struct IndirectTableHeader {
  enum class Kind : std::uint8_t { StringOffsets, Addresses, RangeLists, LocationLists };
  Kind kind = Kind::StringOffsets;
  std::int64_t start = 0, end = 0, first_element = 0;
  int int_size = 4;              ///< the offsets' (string offsets, range and location lists)
  int count = 0;                 ///< elements, or offset entries
  int address_size = 0, segment_selector_size = 0;
};
/// DWARFStringOffsetTableHeader.readV5, DWARFAddressListHeader.read, DWARFRangeListHeader.read and
/// DWARFLocationListHeader.read: none where the section ends in zeros. An address table whose
/// addresses and segment selectors have no size is Java's ArithmeticException (std::domain_error).
[[nodiscard]] std::optional<IndirectTableHeader> read_indirect_header(IndirectTableHeader::Kind kind, BinaryReader& reader, int default_int_size);

/// DWARFIndirectTable: a section's tables, the one a unit's base offset is in giving an index's
/// element.
class IndirectTable {
 public:
  IndirectTable() = default;
  IndirectTable(const ByteProvider* section, bool little_endian, IndirectTableHeader::Kind kind);
  /// bootstrap: every header in the section (none where there's no section).
  void bootstrap(int default_int_size);
  [[nodiscard]] bool present() const { return section_ != nullptr; }
  /// getOffset(index, cu): `unit_start` for the message when the base is before every table.
  [[nodiscard]] std::int64_t offset(int index, std::int64_t base, std::uint64_t unit_start) const;

 private:
  const ByteProvider* section_ = nullptr;
  bool little_endian_ = true;
  IndirectTableHeader::Kind kind_ = IndirectTableHeader::Kind::StringOffsets;
  std::vector<IndirectTableHeader> headers_;
};

/// DWARFRange: [from, to), unsigned.
struct Range {
  std::uint64_t from = 0, to = 0;
  /// The constructor's check: an IllegalArgumentException where `to` is below `from`.
  static Range of(std::uint64_t from, std::uint64_t to);
  [[nodiscard]] bool empty() const { return from == to; }
  [[nodiscard]] bool contains(std::uint64_t address) const { return from <= address && address < to; }
  auto operator<=>(const Range&) const = default;
};

/// What reading a unit's lists needs of it: its pointer size, its base address (its own PC range's
/// start) and its address table (getAddress(DW_FORM_addrx, index, cu)).
struct ListContext {
  int pointer_size = 8;
  std::uint64_t base_address = 0;
  std::function<std::uint64_t(int index)> address_of;
};

/// DWARFRangeList.readV4 and readV5.
[[nodiscard]] std::vector<Range> read_range_list_v4(BinaryReader& reader, const ListContext& unit);
[[nodiscard]] std::vector<Range> read_range_list_v5(BinaryReader& reader, const ListContext& unit);
/// getFlattenedRange: none for no ranges, else the lowest start to the highest end.
[[nodiscard]] std::optional<Range> flattened(const std::vector<Range>& ranges);

/// DWARFLocation: an expression and where it holds (none: everywhere, a wildcard).
struct Location {
  std::optional<Range> range;
  std::vector<std::uint8_t> expression;
};
inline constexpr int kMaxSaneExpression = 512;  ///< DWARFExpression.MAX_SANE_EXPR
/// DWARFLocationList.readV4 and readV5.
[[nodiscard]] std::vector<Location> read_location_list_v4(BinaryReader& reader, const ListContext& unit);
[[nodiscard]] std::vector<Location> read_location_list_v5(BinaryReader& reader, const ListContext& unit);

}  // namespace geryon::formats::dwarf
