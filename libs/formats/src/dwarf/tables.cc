// DWARF's tables beside .debug_info: StringTable, DWARFIndirectTable and its headers, and
// DWARFRangeList and DWARFLocationList of DWARF 4 and 5.

#include "geryon/formats/dwarf/tables.hh"

#include <algorithm>
#include <cstdio>
#include <stdexcept>

namespace geryon::formats::dwarf {

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// readNextUnsignedIntExact.
int next_unsigned_int_exact(BinaryReader& r) {
  const std::uint32_t n = r.next_u32();
  if (n > static_cast<std::uint32_t>(INT32_MAX)) {
    throw JavaIoError("ghidra.app.util.bin.InvalidDataException", "Value out of range for positive java 32 bit unsigned int: " + std::to_string(n));
  }
  return static_cast<int>(n);
}

}  // namespace

// --- Strings -----------------------------------------------------------------------------------

StringTable::StringTable(const ByteProvider& section, bool little_endian, std::string charset)
    : reader_(section, little_endian), charset_(std::move(charset)) {}

const std::string& StringTable::at(std::int64_t offset) {
  if (offset < 0 || !reader_.valid_index(static_cast<std::uint64_t>(offset))) {
    throw IoError("Invalid offset requested " + std::to_string(offset) + " [0x" + hex(static_cast<std::uint64_t>(offset)) + "]");
  }
  if (const auto it = cache_.find(offset); it != cache_.end()) return it->second;
  return cache_.emplace(offset, reader_.string_in(static_cast<std::uint64_t>(offset), charset_)).first->second;
}

// --- Indirect tables ---------------------------------------------------------------------------

std::optional<IndirectTableHeader> read_indirect_header(IndirectTableHeader::Kind kind, BinaryReader& reader, int default_int_size) {
  using Kind = IndirectTableHeader::Kind;
  IndirectTableHeader h;
  h.kind = kind;
  h.start = static_cast<std::int64_t>(reader.index());
  const auto length = read_length(reader, default_int_size);
  if (!length) return std::nullopt;
  h.end = static_cast<std::int64_t>(reader.index()) + length->length;
  h.int_size = length->int_size;
  const std::int16_t version = reader.next_s16();
  switch (kind) {
    case Kind::StringOffsets: {
      if (version != 5) throw DwarfError("Unsupported DWARF version [" + std::to_string(version) + "]");
      (void)reader.next_s16();  // padding
      h.first_element = static_cast<std::int64_t>(reader.index());
      h.count = static_cast<int>((h.end - h.first_element) / h.int_size);
      break;
    }
    case Kind::Addresses: {
      if (version != 5) throw DwarfError("Unsupported DWARF version [" + std::to_string(version) + "]");
      h.address_size = reader.next_u8();
      h.segment_selector_size = reader.next_u8();
      h.first_element = static_cast<std::int64_t>(reader.index());
      // Java's long division by an element size of 0 is an ArithmeticException, out of every
      // catch (as the line program's line range of 0).
      if (h.address_size + h.segment_selector_size == 0) throw std::domain_error("/ by zero");
      h.count = static_cast<int>((h.end - h.first_element) / (h.address_size + h.segment_selector_size));
      break;
    }
    case Kind::RangeLists:
    case Kind::LocationLists: {
      if (kind == Kind::RangeLists && version != 5) {
        throw DwarfError("DWARFRangeList (" + hex(static_cast<std::uint64_t>(h.start)) + "): unsupported DWARF version [" + std::to_string(version) + "]");
      }
      if (kind == Kind::LocationLists && version < 5) {
        throw DwarfError("DWARFLocationListHeader (0x" + hex(static_cast<std::uint64_t>(h.start)) + "): unsupported DWARF version [" + std::to_string(version) + "]");
      }
      h.address_size = reader.next_u8();
      h.segment_selector_size = reader.next_u8();
      h.count = next_unsigned_int_exact(reader);
      h.first_element = static_cast<std::int64_t>(reader.index());
      reader.set_index(static_cast<std::uint64_t>(h.end));
      if (h.segment_selector_size != 0) throw IoError("Unsupported segmentSelectorSize: " + std::to_string(h.segment_selector_size));
      return h;
    }
  }
  reader.set_index(static_cast<std::uint64_t>(h.end));
  return h;
}

IndirectTable::IndirectTable(const ByteProvider* section, bool little_endian, IndirectTableHeader::Kind kind)
    : section_(section), little_endian_(little_endian), kind_(kind) {}

void IndirectTable::bootstrap(int default_int_size) {
  if (section_ == nullptr) return;
  BinaryReader reader(*section_, little_endian_);
  while (reader.valid_index(reader.index())) {
    if (auto h = read_indirect_header(kind_, reader, default_int_size)) headers_.push_back(*h);
  }
}

std::int64_t IndirectTable::offset(int index, std::int64_t base, std::uint64_t unit_start) const {
  // Collections.binarySearch of the headers' first elements, else the one before.
  const auto it = std::ranges::upper_bound(headers_, base, {}, &IndirectTableHeader::first_element);
  if (it == headers_.begin()) throw IoError("Invalid base " + std::to_string(base) + " for compUnit " + hex(unit_start));
  const IndirectTableHeader& h = *std::prev(it);
  BinaryReader reader(*section_, little_endian_);
  using Kind = IndirectTableHeader::Kind;
  switch (h.kind) {
    case Kind::StringOffsets: {
      const int local = index + static_cast<int>((base - h.first_element) / h.int_size);
      if (local < 0 || h.count <= local) throw IoError("Invalid indirect string index: " + std::to_string(local) + " [0x" + hex(static_cast<std::uint32_t>(local)) + "]");
      return static_cast<std::int64_t>(reader.value(static_cast<std::uint64_t>(h.first_element + static_cast<std::int64_t>(local * h.int_size)), h.int_size));
    }
    case Kind::Addresses: {
      const int element = h.address_size + h.segment_selector_size;
      const int local = index + static_cast<int>((base - h.first_element) / element);
      if (local < 0 || h.count <= local) throw IoError("Invalid address index: " + std::to_string(local));
      const std::int64_t at = h.first_element + static_cast<std::int64_t>(element) * local;
      if (h.segment_selector_size > 0) (void)reader.value(static_cast<std::uint64_t>(at), h.segment_selector_size);
      return static_cast<std::int64_t>(reader.value(static_cast<std::uint64_t>(at + h.segment_selector_size), h.address_size));
    }
    case Kind::RangeLists:
    case Kind::LocationLists: {
      const bool ranges = h.kind == Kind::RangeLists;
      if (base != h.first_element) {
        throw IoError(std::string("Unexpected baseOffset [0x") + hex(static_cast<std::uint64_t>(base)) + "] for " + (ranges ? "rnglist" : "loclist") +
                      " index: " + std::to_string(index) + " [0x" + hex(static_cast<std::uint32_t>(index)) + "]");
      }
      if (index < 0 || h.count <= index) throw IoError(std::string(ranges ? "Invalid range list index: " : "Invalid location list index: ") + std::to_string(index));
      return h.first_element + static_cast<std::int64_t>(reader.value(static_cast<std::uint64_t>(h.first_element + static_cast<std::int64_t>(index * h.int_size)), h.int_size));
    }
  }
  return -1;
}

// --- Ranges and locations ----------------------------------------------------------------------

Range Range::of(std::uint64_t from, std::uint64_t to) {
  if (to < from) throw std::invalid_argument("Range max (" + hex(to) + ") cannot be less than min (" + hex(from) + ").");
  return Range{from, to};
}

namespace {

constexpr int kEndOfList = 0;

std::vector<std::uint8_t> sized_expression(BinaryReader& r) {
  // uleb128SizedByteArray.
  const int n = r.next_unsigned_var_int_exact(false);
  if (n > kMaxSaneExpression) throw IoError("Invalid DWARF exprloc size: " + std::to_string(n));
  std::vector<std::uint8_t> out;
  for (const std::byte b : r.next_bytes(static_cast<std::uint64_t>(n))) out.push_back(static_cast<std::uint8_t>(b));
  return out;
}

}  // namespace

std::vector<Range> read_range_list_v4(BinaryReader& r, const ListContext& unit) {
  std::vector<Range> out;
  std::uint64_t base = unit.base_address;
  const std::uint64_t max = unit.pointer_size == 4 ? 0xffff'ffffULL : ~std::uint64_t{0};
  while (r.valid_index(r.index())) {
    const std::uint64_t begin = r.next_value(unit.pointer_size), end = r.next_value(unit.pointer_size);
    if (begin == 0 && end == 0) break;
    if (begin == max) {
      base = end;
      continue;
    }
    out.push_back(Range::of(base + begin, base + end));
  }
  return out;
}

std::vector<Range> read_range_list_v5(BinaryReader& r, const ListContext& unit) {
  std::vector<Range> out;
  std::uint64_t base = unit.base_address;
  while (r.valid_index(r.index())) {
    const int id = r.next_u8();
    if (id == kEndOfList) break;
    switch (id) {
      case 1: base = unit.address_of(r.next_unsigned_var_int_exact(false)); break;  // DW_RLE_base_addressx
      case 2: {                                                                       // DW_RLE_startx_endx
        const int start = r.next_unsigned_var_int_exact(false), end = r.next_unsigned_var_int_exact(false);
        const std::uint64_t a = unit.address_of(start), b = unit.address_of(end);
        out.push_back(Range::of(a, b));
        break;
      }
      case 3: {  // DW_RLE_startx_length
        const int start = r.next_unsigned_var_int_exact(false), length = r.next_unsigned_var_int_exact(false);
        const std::uint64_t a = unit.address_of(start);
        out.push_back(Range::of(a, a + static_cast<std::uint64_t>(length)));
        break;
      }
      case 4: {  // DW_RLE_offset_pair
        const int start = r.next_unsigned_var_int_exact(false), end = r.next_unsigned_var_int_exact(false);
        out.push_back(Range::of(base + static_cast<std::uint64_t>(start), base + static_cast<std::uint64_t>(end)));
        break;
      }
      case 5: base = r.next_value(unit.pointer_size); break;  // DW_RLE_base_address
      case 6: {                                               // DW_RLE_start_end
        const std::uint64_t a = r.next_value(unit.pointer_size), b = r.next_value(unit.pointer_size);
        out.push_back(Range::of(a, b));
        break;
      }
      case 7: {  // DW_RLE_start_length
        const std::uint64_t a = r.next_value(unit.pointer_size);
        const int length = r.next_unsigned_var_int_exact(false);
        out.push_back(Range::of(a, a + static_cast<std::uint64_t>(length)));
        break;
      }
      default: throw IoError("Unsupported DWARF Range List Entry type: " + std::to_string(id));
    }
  }
  return out;
}

std::optional<Range> flattened(const std::vector<Range>& ranges) {
  if (ranges.empty()) return std::nullopt;
  if (ranges.size() == 1) return ranges.front();
  std::vector<Range> sorted = ranges;
  std::ranges::sort(sorted);
  return Range::of(sorted.front().from, sorted.back().to);
}

std::vector<Location> read_location_list_v4(BinaryReader& r, const ListContext& unit) {
  std::vector<Location> out;
  std::uint64_t base = unit.base_address;
  const std::uint64_t max = unit.pointer_size == 4 ? 0xffff'ffffULL : ~std::uint64_t{0};
  while (r.valid_index(r.index())) {
    const std::uint64_t begin = r.next_value(unit.pointer_size), end = r.next_value(unit.pointer_size);
    if (begin == 0 && end == 0) break;
    if (begin == max) {
      base = end;
      continue;
    }
    const std::uint16_t size = r.next_u16();
    std::vector<std::uint8_t> expression;
    for (const std::byte b : r.next_bytes(size)) expression.push_back(static_cast<std::uint8_t>(b));
    if (begin == end) continue;
    out.push_back({Range::of(base + begin, base + end), std::move(expression)});
  }
  return out;
}

std::vector<Location> read_location_list_v5(BinaryReader& r, const ListContext& unit) {
  std::vector<Location> out;
  std::uint64_t base = unit.base_address;
  while (r.valid_index(r.index())) {
    const int id = r.next_u8();
    if (id == kEndOfList) break;
    switch (id) {
      case 1: base = unit.address_of(r.next_unsigned_var_int_exact(false)); break;  // DW_LLE_base_addressx
      case 2: {                                                                       // DW_LLE_startx_endx
        const int start = r.next_unsigned_var_int_exact(false), end = r.next_unsigned_var_int_exact(false);
        auto expression = sized_expression(r);
        const std::uint64_t a = unit.address_of(start), b = unit.address_of(end);
        out.push_back({Range::of(a, b), std::move(expression)});
        break;
      }
      case 3: {  // DW_LLE_startx_length
        const int start = r.next_unsigned_var_int_exact(false), length = r.next_unsigned_var_int_exact(false);
        auto expression = sized_expression(r);
        const std::uint64_t a = unit.address_of(start);
        out.push_back({Range::of(a, a + static_cast<std::uint64_t>(length)), std::move(expression)});
        break;
      }
      case 4: {  // DW_LLE_offset_pair
        const int start = r.next_unsigned_var_int_exact(false), end = r.next_unsigned_var_int_exact(false);
        auto expression = sized_expression(r);
        out.push_back({Range::of(base + static_cast<std::uint64_t>(start), base + static_cast<std::uint64_t>(end)), std::move(expression)});
        break;
      }
      case 5: out.push_back({Range{0, 0}, sized_expression(r)}); break;  // DW_LLE_default_location: DWARFRange.EMPTY
      case 6: base = r.next_value(unit.pointer_size); break;            // DW_LLE_base_address
      case 7: {                                                          // DW_LLE_start_end
        const std::uint64_t a = r.next_value(unit.pointer_size), b = r.next_value(unit.pointer_size);
        auto expression = sized_expression(r);
        out.push_back({Range::of(a, b), std::move(expression)});
        break;
      }
      case 8: {  // DW_LLE_start_length
        const std::uint64_t a = r.next_value(unit.pointer_size);
        const int length = r.next_unsigned_var_int_exact(false);
        auto expression = sized_expression(r);
        out.push_back({Range::of(a, a + static_cast<std::uint64_t>(length)), std::move(expression)});
        break;
      }
      default: throw IoError("Unsupported DWARF Location List Entry type: " + std::to_string(id));
    }
  }
  return out;
}

}  // namespace geryon::formats::dwarf
