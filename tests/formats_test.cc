#include <doctest/doctest.h>

#include <cstdint>
#include <initializer_list>
#include <vector>

#include "geryon/formats/bytes.hh"

using namespace geryon;
using namespace geryon::formats;

namespace {

ByteProvider provider(std::initializer_list<int> bytes) {
  std::vector<std::byte> out;
  for (const int b : bytes) out.push_back(static_cast<std::byte>(b));
  return ByteProvider::from_bytes(std::move(out), "test");
}

std::int64_t leb(std::initializer_list<int> bytes, bool is_signed) {
  const ByteProvider p = provider(bytes);
  BinaryReader r(p, true);
  const std::int64_t v = r.next_leb128(is_signed);
  CHECK(r.index() == bytes.size());
  return v;
}

}  // namespace

TEST_CASE("LEB128 reads as LEB128.read reads it") {
  // LEB128Test's cases: encodings that aren't the shortest, the largest, past 32 bits.
  CHECK(leb({0x80, 0x80, 0x80, 0x80, 0x80, 0x0}, false) == 0);
  CHECK(leb({0x81, 0x80, 0x80, 0x80, 0x80, 0x0}, false) == 1);
  CHECK(leb({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, false) == -1);
  CHECK(leb({0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, false) == 0xf'ffff'ffffLL);
  CHECK(leb({0x7f}, false) == 127);
  CHECK(leb({0x80, 0x01}, false) == 128);
  CHECK(leb({0xff, 0x7f}, false) == 16383);
  CHECK(leb({0x7f}, true) == -1);
  CHECK(leb({0x40}, true) == -64);
  CHECK(leb({0x3f}, true) == 63);
  CHECK(leb({0x80, 0x7f}, true) == -128);
  CHECK(leb({0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f}, true) == INT64_MIN);

  // A tenth byte over 1 doesn't fit an unsigned long; an eleventh doesn't fit either kind.
  {
    const ByteProvider p = provider({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02});
    BinaryReader r(p, true);
    CHECK_THROWS_WITH_AS(r.next_leb128(false), "Unsupported LEB128 value, too large to fit in 64bit java long variable", IoError);
  }
  {
    const ByteProvider p = provider({0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00});
    BinaryReader r(p, true);
    CHECK_THROWS_AS(r.next_leb128(true), IoError);
  }
  // Past the end: new EOFException(), which prints as its class.
  {
    const ByteProvider p = provider({0x80});
    BinaryReader r(p, true);
    try {
      (void)r.next_leb128(false);
      FAIL("no exception");
    } catch (const IoError& e) {
      CHECK(java_text(e) == "java.io.EOFException");
    }
  }
  // The int forms' range checks.
  {
    const ByteProvider p = provider({0x80, 0x80, 0x80, 0x80, 0x08, 0x7f});
    BinaryReader r(p, true);
    CHECK_THROWS_WITH_AS(r.next_unsigned_var_int_exact(false), "Value out of range for positive java 32 bit unsigned int: 2147483648", IoError);
    CHECK(r.next_var_int(true) == -1);
  }
}

// --- DWARF's lowest layer ------------------------------------------------------------------------

#include "geryon/formats/dwarf/dwarf.hh"

namespace dw = geryon::formats::dwarf;

TEST_CASE("DWARF constants and length values") {
  CHECK(dw::tag_of(0x11) == dw::Tag::DW_TAG_compile_unit);
  CHECK(dw::tag_name(dw::Tag::DW_TAG_compile_unit, 0x11) == "DW_TAG_compile_unit");
  CHECK(dw::tag_of(0x4000) == dw::Tag::DW_TAG_UNKNOWN);
  CHECK(dw::tag_name(dw::tag_of(0x4000), 0x4000) == "DW_TAG_??? 16384 (0x4000)");
  CHECK(dw::is_type(dw::Tag::DW_TAG_subroutine_type));
  CHECK_FALSE(dw::is_type(dw::Tag::DW_TAG_subprogram));
  CHECK(dw::container_type_name(dw::Tag::DW_TAG_subroutine_type) == "subr");
  REQUIRE(dw::attribute_of(0x2) == dw::Attribute::DW_AT_location);
  CHECK(dw::attribute_classes(dw::Attribute::DW_AT_location) ==
        (dw::bit(dw::AttributeClass::exprloc) | dw::bit(dw::AttributeClass::loclist) | dw::bit(dw::AttributeClass::block) | dw::bit(dw::AttributeClass::constant)));
  CHECK_FALSE(dw::attribute_of(0xa));  // DW_AT_subscr_data is left out
  CHECK(dw::form_is_class(dw::Form::DW_FORM_addrx, dw::AttributeClass::address));
  CHECK_FALSE(dw::form_is_class(dw::Form::DW_FORM_sec_offset, dw::AttributeClass::lineptr));  // it has eight

  {  // 64-bit DWARF
    const ByteProvider p = provider({0xff, 0xff, 0xff, 0xff, 0x10, 0, 0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    const auto l = dw::read_length(r, 8);
    REQUIRE(l);
    CHECK(l->length == 0x10);
    CHECK(l->int_size == 8);
  }
  {  // the rest zeros: none, and the reader at the end
    const ByteProvider p = provider({0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    CHECK_FALSE(dw::read_length(r, 8));
    CHECK(r.index() == 6);
  }
  {
    const ByteProvider p = provider({0, 0, 0, 0, 1});
    BinaryReader r(p, true);
    CHECK_THROWS_WITH_AS((void)dw::read_length(r, 8), "Invalid DWARF length 0 at 0x0", IoError);
  }
  {
    const ByteProvider p = provider({0xf0, 0xff, 0xff, 0xff});
    BinaryReader r(p, true);
    CHECK_THROWS_WITH_AS((void)dw::read_length(r, 8), "Reserved DWARF length value: fffffff0. Unknown extension.", IoError);
  }
}

TEST_CASE("DWARF abbreviations, forms and a DIE's attributes") {
  // Two abbreviations: a compile unit with children (a string, a strp, an address, an implicit
  // constant, an unknown attribute), and a base type (data1, data1, an unknown form after none).
  const ByteProvider abbrev = provider({1, 0x11, 1, 0x03, 0x08, 0x25, 0x0e, 0x11, 0x01, 0x1c, 0x21, 0x7b, 0xff, 0x5f, 0x0b, 0, 0,  //
                                        2, 0x24, 0, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,                                            //
                                        0});
  BinaryReader ar(abbrev, true);
  const auto abbreviations = dw::read_abbreviations(ar);
  REQUIRE(abbreviations.size() == 2);
  const dw::Abbreviation& cu = abbreviations.at(1);
  CHECK(cu.tag == dw::Tag::DW_TAG_compile_unit);
  CHECK(cu.has_children);
  REQUIRE(cu.attributes.size() == 5);
  CHECK(cu.attributes[3].form == dw::Form::DW_FORM_implicit_const);
  CHECK(cu.attributes[3].implicit_value == -5);
  CHECK_FALSE(cu.attributes[4].id);
  CHECK(cu.attributes[4].name() == "DW_AT_???? 12287 (0x2fff)");
  CHECK(cu.find(dw::Attribute::DW_AT_low_pc) == &cu.attributes[2]);

  // The DIE: "a.c", a .debug_str offset, an address, nothing for the implicit constant, a data1.
  const ByteProvider info = provider({1, 'a', '.', 'c', 0, 0x20, 0, 0, 0, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0x2a, 0});
  BinaryReader r(info, true);
  const dw::DieHeader die = dw::read_die_header(r, abbreviations, 8, 4, 0, 0);
  REQUIRE(die.abbreviation == &cu);
  CHECK(die.attribute_offsets == std::vector<int>{1, 5, 9, 17, 17});
  CHECK(r.index() == 18);
  const auto value_at = [&](std::size_t i) {
    BinaryReader at = r.clone(die.offset + static_cast<std::uint64_t>(die.attribute_offsets[i]));
    dw::FormContext c{at, 8, 4, cu.attributes[i], "UTF-8", [](dw::Form, std::int64_t offset) { return "string at " + std::to_string(offset); }};
    return dw::read_value(cu.attributes[i].form, c);
  };
  CHECK(std::get<dw::StringValue>(value_at(0)).value == "a.c");
  CHECK(std::get<dw::StringValue>(value_at(1)).value == "string at 32");
  const auto low = std::get<dw::NumericValue>(value_at(2));
  CHECK(low.unsigned_value() == 0x1000);
  CHECK_FALSE(low.is_signed);
  CHECK(std::get<dw::NumericValue>(value_at(3)).value() == -5);
  const auto data = std::get<dw::NumericValue>(value_at(4));
  CHECK(data.ambiguous);
  CHECK(data.value() == 42);
  // The terminator after it.
  CHECK(dw::read_die_header(r, abbreviations, 8, 4, 0, 0).abbreviation == nullptr);
  // An abbreviation the unit doesn't have.
  const ByteProvider bad = provider({9});
  BinaryReader br(bad, true);
  CHECK_THROWS_WITH_AS((void)dw::read_die_header(br, abbreviations, 8, 4, 3, 0x40), "Abbreviation code 9 not found in compunit 3 at 0x40", IoError);

  // A data1 of 0xff is -1 signed, 255 with the hint that it isn't.
  const dw::NumericValue byte(8, 0xff, true, true);
  CHECK(byte.value() == -1);
  CHECK(byte.value_with_sign_hint(false) == 255);
  CHECK(byte.high_bit());
}

#include "geryon/formats/dwarf/tables.hh"

TEST_CASE("DWARF string tables, indirect tables and lists") {
  // .debug_str and .debug_str_offsets (one table: offsets 0 and 4).
  const ByteProvider str = provider({'m', 'a', 'i', 'n', 0, 'x', 0});
  dw::StringTable strings(str, true, "UTF-8");
  CHECK(strings.at(5) == "x");
  CHECK(strings.at(0) == "main");
  CHECK_THROWS_WITH_AS((void)strings.at(7), "Invalid offset requested 7 [0x7]", IoError);
  const ByteProvider offsets = provider({12, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0});
  dw::IndirectTable string_offsets(&offsets, true, dw::IndirectTableHeader::Kind::StringOffsets);
  string_offsets.bootstrap(8);
  CHECK(string_offsets.offset(0, 8, 0) == 0);
  CHECK(string_offsets.offset(1, 8, 0) == 5);
  CHECK_THROWS_WITH_AS((void)string_offsets.offset(2, 8, 0), "Invalid indirect string index: 2 [0x2]", IoError);
  CHECK_THROWS_WITH_AS((void)string_offsets.offset(0, 4, 0x30), "Invalid base 4 for compUnit 30", IoError);

  // .debug_addr: two 8-byte addresses after its header.
  const ByteProvider addr = provider({20, 0, 0, 0, 5, 0, 8, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0});
  dw::IndirectTable addresses(&addr, true, dw::IndirectTableHeader::Kind::Addresses);
  addresses.bootstrap(8);
  CHECK(addresses.offset(1, 8, 0) == 0x20);
  CHECK_THROWS_WITH_AS((void)addresses.offset(2, 8, 0), "Invalid address index: 2", IoError);
  // Addresses of no size and no segment selector: Java's count divides by 0 (dwarf_fuzz).
  const ByteProvider sizeless = provider({4, 0, 0, 0, 5, 0, 0, 0});
  dw::IndirectTable none(&sizeless, true, dw::IndirectTableHeader::Kind::Addresses);
  CHECK_THROWS_WITH_AS(none.bootstrap(8), "/ by zero", std::domain_error);

  const dw::ListContext unit{8, 0x1000, [&](int i) { return static_cast<std::uint64_t>(addresses.offset(i, 8, 0)); }};
  {  // DWARF 4: a pair from the base, a new base, a pair from it, the end
    const ByteProvider p = provider({0x10, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0,                                          //
                                     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0x50, 0, 0, 0, 0, 0, 0,                      //
                                     1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    const auto ranges = dw::read_range_list_v4(r, unit);
    REQUIRE(ranges.size() == 2);
    CHECK(ranges[0] == dw::Range{0x1010, 0x1020});
    CHECK(ranges[1] == dw::Range{0x5001, 0x5002});
    CHECK(dw::flattened(ranges) == dw::Range{0x1010, 0x5002});
  }
  {  // DWARF 5: startx_length, offset_pair, start_end, end
    const ByteProvider p = provider({3, 1, 4, 4, 2, 6, 6, 0x30, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    const auto ranges = dw::read_range_list_v5(r, unit);
    REQUIRE(ranges.size() == 3);
    CHECK(ranges[0] == dw::Range{0x20, 0x24});
    CHECK(ranges[1] == dw::Range{0x1002, 0x1006});
    CHECK(ranges[2] == dw::Range{0x30, 0x40});
  }
  {  // DWARF 5 locations: offset_pair with an expression, default_location, end
    const ByteProvider p = provider({4, 0, 8, 1, 0x50, 5, 2, 0x91, 0x7c, 0});
    BinaryReader r(p, true);
    const auto locations = dw::read_location_list_v5(r, unit);
    REQUIRE(locations.size() == 2);
    CHECK(locations[0].range == dw::Range{0x1000, 0x1008});
    CHECK(locations[0].expression == std::vector<std::uint8_t>{0x50});
    CHECK(locations[1].range == dw::Range{0, 0});
    CHECK(locations[1].expression == std::vector<std::uint8_t>{0x91, 0x7c});
  }
  {  // DWARF 4 locations: an empty range's expression is passed over
    const ByteProvider p = provider({4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x50,  //
                                     4, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x51,  //
                                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    const auto locations = dw::read_location_list_v4(r, unit);
    REQUIRE(locations.size() == 1);
    CHECK(locations[0].range == dw::Range{0x1004, 0x1008});
    CHECK(locations[0].expression == std::vector<std::uint8_t>{0x51});
  }
  {  // A range that ends before it starts.
    const ByteProvider p = provider({6, 0x40, 0, 0, 0, 0, 0, 0, 0, 0x30, 0, 0, 0, 0, 0, 0, 0});
    BinaryReader r(p, true);
    CHECK_THROWS_WITH_AS((void)dw::read_range_list_v5(r, unit), "Range max (30) cannot be less than min (40).", std::invalid_argument);
  }
}

#include "geryon/formats/dwarf/line.hh"

TEST_CASE("DWARF 4 line tables and their programs") {
  // A header (line base -5, range 14, opcode base 13), a directory, a file in it, then the program:
  // set_address 0x1000, a special opcode (line +1), advance_pc 4, copy, advance_pc 2, end_sequence.
  const ByteProvider p = provider({57, 0, 0, 0, 4, 0, 31, 0, 0, 0,                        //
                                   1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1,  //
                                   'i', 'n', 'c', 0, 0, 'a', '.', 'c', 0, 1, 0, 0, 0,          //
                                   0, 9, 2, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 19, 2, 4, 1, 2, 2, 0, 1, 1});
  BinaryReader r(p, true);
  const dw::LineContext unit{std::string("/src"), 8, "UTF-8", {}};
  const dw::LineTable t = dw::read_line_table(r, 8, unit);
  CHECK(t.version == 4);
  CHECK(t.line_base == -5);
  REQUIRE(t.directories.size() == 2);
  CHECK(t.directories[0].name == "/src");
  CHECK(t.directories[1].name == "/src/inc");
  REQUIRE(t.files.size() == 1);
  CHECK(t.path_of(t.file(1)) == "/src/inc/a.c");
  CHECK_THROWS_WITH_AS((void)t.file(0), "Invalid file index 0 for line table at 0x0: ", IoError);
  CHECK(t.opcodes_start == 41);
  const auto rows = dw::line_rows(p, true, t, 8, true);
  REQUIRE(rows.size() == 3);
  CHECK(rows[0].address == 0x1000);
  CHECK(rows[0].line == 2);
  CHECK(rows[0].is_statement);
  CHECK(rows[1].address == 0x1004);
  CHECK(rows[2].end_sequence);
  CHECK(rows[2].address == 0x1005);
  CHECK(dw::append_path("a/", "/b") == "a/b");
  CHECK(dw::append_path("", "b") == "b");
}

#include "geryon/formats/dwarf/expression.hh"

TEST_CASE("DWARF expressions decode as DWARFExpression reads them") {
  // fbreg -20; addr 0x1000; breg6 +16; skip +1; plus_uconst 300
  const std::vector<std::uint8_t> bytes = {0x91, 0x6c, 0x03, 0, 0x10, 0, 0, 0, 0, 0, 0, 0x76, 0x10, 0x2f, 1, 0, 0x23, 0xac, 0x02};
  const dw::Expression e = dw::read_expression(bytes, 8, true, 4);
  REQUIRE(e.instructions.size() == 5);
  CHECK(e.instructions[0].op == dw::OpCode::DW_OP_fbreg);
  CHECK(e.instructions[0].operands[0] == -20);
  CHECK(e.instructions[1].operands[0] == 0x1000);
  CHECK(e.instructions[2].offset == 11);
  CHECK(e.instructions[4].operands[0] == 300);
  CHECK(e.text() == "DW_OP_fbreg: -20; DW_OP_addr: 1000; DW_OP_breg6: +16; DW_OP_skip: +1 /* dest index: -1, offset: 00e */; DW_OP_plus_uconst: 300");
  CHECK(e.text(-1, false, false, [](int reg) -> std::optional<std::string> { return reg == 6 ? std::optional<std::string>("RBP") : std::nullopt; })
            .starts_with("DW_OP_fbreg: -20; DW_OP_addr: 1000; DW_OP_breg6(RBP): +16"));

  // An opcode Ghidra doesn't know: the rest is its blob, and the expression an error.
  const std::vector<std::uint8_t> unknown = {0x30, 0x01, 0xaa};
  try {
    (void)dw::read_expression(unknown, 8, true, 4);
    FAIL("no error");
  } catch (const dw::ExpressionError& err) {
    CHECK(err.message() == "Error reading DWARF expression, partial expression is: \nDW_OP_lit0; DW_OP_unknown_opcode: 01 aa");
  }
  // Past the end.
  const std::vector<std::uint8_t> short_addr = {0x03, 0x00};
  CHECK_THROWS_AS((void)dw::read_expression(short_addr, 8, true, 4), dw::ExpressionError);
}

#include "geryon/formats/apple/apple_single_double.hh"

TEST_CASE("AppleSingle and AppleDouble read as Ghidra's macos readers read them") {
  namespace apple = geryon::formats::apple;
  // An AppleDouble with one resource fork: its header at 38, data at 54 (one resource, 2 bytes),
  // the map at 60 with one 'STR ' type, one reference named "Hi", the name list at the end.
  std::vector<int> b = {0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00};  // magic, version
  for (int i = 0; i < 16; ++i) b.push_back(0);                              // filler
  for (const int v : {0x00, 0x01, 0, 0, 0, 2, 0, 0, 0, 38, 0, 0, 0, 59}) b.push_back(v);  // 1 entry: id 2 at 38, 59 long
  for (const int v : {0, 0, 0, 16, 0, 0, 0, 22, 0, 0, 0, 6, 0, 0, 0, 37}) b.push_back(v);  // data at 16, map at 22
  for (const int v : {0, 0, 0, 2, int{'o'}, int{'k'}}) b.push_back(v);                              // the resource: length, bytes
  for (int i = 0; i < 16; ++i) b.push_back(0);                                             // the map's copy of the header
  for (const int v : {0, 0, 0, 0, 0, 0, 0, 0, 0, 28, 0, 50, 0, 0}) b.push_back(v);          // handle, ref, attrs, lists, 1 type
  for (const int v : {int{'S'}, int{'T'}, int{'R'}, int{' '}, 0, 0, 0, 10}) b.push_back(v);                    // the type: 1 resource, refs at +10
  for (const int v : {0, 128, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0}) b.push_back(v);            // id 128, name 0, data 0
  for (const int v : {2, int{'H'}, int{'i'}}) b.push_back(v);                                        // the name list
  std::vector<std::byte> bytes;
  for (const int v : b) bytes.push_back(static_cast<std::byte>(v));
  const ByteProvider p = ByteProvider::from_bytes(bytes, "double");
  const apple::AppleSingleDouble a = apple::read_apple_single_double(p);
  CHECK(a.magic == apple::kDoubleMagic);
  REQUIRE(a.entries.size() == 1);
  CHECK(apple::entry_name(a.entries[0].id) == "RESOURCE_FORK");
  CHECK(apple::entry_name(0x10) == "Unrecognized entry id: 0x10");
  REQUIRE(a.entries[0].resource);
  const apple::ResourceMap& map = a.entries[0].resource->map;
  CHECK(map.start == 60);
  REQUIRE(map.types.size() == 1);
  CHECK(map.types[0].type_string() == "STR ");
  REQUIRE(map.types[0].references.size() == 1);
  CHECK(map.types[0].references[0].id == 128);
  CHECK(map.types[0].references[0].attributes == 0x20);
  CHECK(map.types[0].references[0].name == std::optional<std::string>("Hi"));
  // A magic it isn't is a MacException; a fork read past the file an IOException.
  bytes[3] = std::byte{0x08};
  CHECK_THROWS_AS((void)apple::read_apple_single_double(ByteProvider::from_bytes(bytes, "bad")), apple::MacError);
  bytes[3] = std::byte{0x07};
  bytes.resize(70);
  CHECK_THROWS_AS((void)apple::read_apple_single_double(ByteProvider::from_bytes(bytes, "short")), IoError);
}

#include <optional>
#include <string>
#include <string_view>

#include "geryon/formats/pe/pe_directories.hh"

namespace {

/// A little PE32 image laid out in a file: little-endian puts.
struct PeFile {
  std::vector<std::byte> b = std::vector<std::byte>(0x400);
  void u8(std::size_t at, int v) { b[at] = static_cast<std::byte>(v & 0xff); }
  void u16(std::size_t at, std::uint32_t v) {
    u8(at, static_cast<int>(v));
    u8(at + 1, static_cast<int>(v >> 8));
  }
  void u32(std::size_t at, std::uint32_t v) {
    u16(at, v & 0xffff);
    u16(at + 2, v >> 16);
  }
  void str(std::size_t at, std::string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) u8(at + i, s[i]);
    u8(at + s.size(), 0);
  }
};

}  // namespace

TEST_CASE("PE data directories read as processDataDirectories reads them") {
  namespace pe = geryon::formats::pe;
  PeFile f;
  f.u16(0, 0x5a4d);
  f.u32(0x3c, 0x40);
  f.u32(0x40, 0x4550);
  f.u16(0x44, 0x14c);  // I386
  f.u16(0x46, 1);      // one section
  f.u16(0x54, 224);
  const std::size_t o = 0x58;  // the optional header
  f.u16(o, 0x10b);
  f.u32(o + 28, 0x400000);  // ImageBase
  f.u32(o + 32, 0x1000);    // SectionAlignment
  f.u32(o + 36, 0x200);     // FileAlignment
  f.u32(o + 56, 0x2000);    // SizeOfImage
  f.u32(o + 60, 0x200);     // SizeOfHeaders
  f.u32(o + 92, 16);
  const auto dir = [&](int index, std::uint32_t rva, std::uint32_t size) {
    f.u32(o + 96 + 8 * static_cast<std::size_t>(index), rva);
    f.u32(o + 100 + 8 * static_cast<std::size_t>(index), size);
  };
  dir(0, 0x1000, 0x50);   // export
  dir(1, 0x1080, 0x28);   // import
  dir(2, 0x3000, 0x10);   // resource, past the image
  dir(5, 0x1100, 0x10);   // base relocations
  dir(9, 0x1140, 0x18);   // TLS
  dir(12, 0x10c0, 12);    // IAT
  dir(14, 0x1180, 0x48);  // COM descriptor
  // .data: RVA 0x1000 at file offset 0x200.
  const std::size_t s = o + 224;
  f.str(s, ".data");
  f.u32(s + 8, 0x200);
  f.u32(s + 12, 0x1000);
  f.u32(s + 16, 0x200);
  f.u32(s + 20, 0x200);
  // Exports: "fn" and a forwarder (its RVA within the directory).
  f.u32(0x200 + 12, 0x1040);  // Name
  f.u32(0x200 + 16, 1);       // Base
  f.u32(0x200 + 20, 2);
  f.u32(0x200 + 24, 1);
  f.u32(0x200 + 28, 0x1028);
  f.u32(0x200 + 32, 0x1030);
  f.u32(0x200 + 36, 0x1034);
  f.u32(0x228, 0x1500);
  f.u32(0x22c, 0x1048);
  f.u32(0x230, 0x1038);
  f.u16(0x234, 0);
  f.str(0x238, "fn");
  f.str(0x240, "t.dll");
  f.str(0x248, "K.F");
  // Imports: one descriptor, a name and an ordinal.
  f.u32(0x280, 0x10b0);
  f.u32(0x280 + 12, 0x10d0);
  f.u32(0x280 + 16, 0x10c0);
  for (const std::size_t table : {0x2b0, 0x2c0}) {
    f.u32(table, 0x10e0);
    f.u32(table + 4, 0x80000005);
  }
  f.str(0x2d0, "k.dll");
  f.u16(0x2e0, 7);
  f.str(0x2e2, "Fn");
  // A base relocation block, then one whose RVA is 0.
  f.u32(0x300, 0x1000);
  f.u32(0x304, 12);
  f.u16(0x308, 0x3004);
  // TLS.
  f.u32(0x340, 0x401000);
  f.u32(0x344, 0x401004);
  f.u32(0x348, 0x401150);

  const ByteProvider p = ByteProvider::from_bytes(f.b, "t.dll");
  const pe::PortableExecutable executable(p);
  REQUIRE(executable.nt());
  const pe::DataDirectories d = pe::read_data_directories(executable);
  REQUIRE(d.directories.size() == 16);
  CHECK_FALSE(d.directories[15]);  // processDataDirectories leaves the 16th null
  CHECK(pe::directory_name(pe::Dir::BoundImport) == "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT");

  REQUIRE(d.at(pe::Dir::Export));
  CHECK(d.at(pe::Dir::Export)->parsed);
  REQUIRE(d.exports);
  REQUIRE(d.exports->exports.size() == 2);
  CHECK(d.exports->exports[0].address == 0x401500);
  CHECK(d.exports->exports[0].comment == "0x1500  1  fn");
  CHECK(d.exports->exports[1].forwarded);
  CHECK(d.exports->exports[1].comment == "0x1048  2    (forwarder -> K.F)");

  REQUIRE(d.imports.size() == 1);
  CHECK(d.imports[0].dll == std::optional<std::string>("k.dll"));
  REQUIRE(d.imports[0].name_thunks.size() == 2);
  REQUIRE(d.imports[0].name_thunks[0].by_name);
  CHECK(d.imports[0].name_thunks[0].by_name->hint == 7);
  CHECK(d.imports[0].name_thunks[0].by_name->name == "Fn");
  CHECK(d.imports[0].name_thunks[1].ordinal());
  CHECK(d.imports[0].name_thunks[1].struct_name() == "IMAGE_THUNK_DATA32");

  // The resource directory's RVA is past the image: made, not parsed.
  REQUIRE(d.at(pe::Dir::Resource));
  CHECK_FALSE(d.at(pe::Dir::Resource)->parsed);
  // An entry of 0 is a directory all the same.
  REQUIRE(d.at(pe::Dir::Exception));
  CHECK(d.at(pe::Dir::Exception)->virtual_address == 0);

  REQUIRE(d.relocations.size() == 1);
  CHECK(d.relocations[0].type_offsets == std::vector<std::uint16_t>{0x3004, 0});
  REQUIRE(d.tls);
  CHECK(d.tls->address_of_index == 0x401150);
  REQUIRE(d.iat.size() == 1);
  CHECK(d.iat[0].size() == 2);
  // Without its CLI headers parsed, the COM descriptor never is.
  REQUIRE(d.at(pe::Dir::ComDescriptor));
  CHECK_FALSE(d.at(pe::Dir::ComDescriptor)->parsed);

  // checkRVA takes the image's size unsigned.
  pe::NtHeader big = *executable.nt();
  big.optional.size_of_image = static_cast<std::int32_t>(0x90000000U);
  CHECK(pe::java_check_rva(big, 0x80000000LL));
  CHECK_FALSE(pe::java_check_rva(big, -1));
  CHECK(pe::rva_to_pointer32(*executable.nt(), 0x1004) == 0x204);
  CHECK(pe::rva_to_pointer32(*executable.nt(), 0x1300) == -1);  // past the raw data

  // A name RVA with no pointer fails the export parse, which keeps no exports.
  f.u32(0x230, 0x5000);
  const ByteProvider q = ByteProvider::from_bytes(f.b, "t.dll");
  const pe::PortableExecutable broken(q);
  const pe::DataDirectories e = pe::read_data_directories(broken);
  REQUIRE(e.at(pe::Dir::Export));
  CHECK_FALSE(e.at(pe::Dir::Export)->parsed);
  REQUIRE(e.exports);
  CHECK(e.exports->exports.empty());
}

TEST_CASE("PE resources, version information and the load config read as Ghidra's readers read them") {
  namespace pe = geryon::formats::pe;
  PeFile f;
  f.b.resize(0x600);
  f.u16(0, 0x5a4d);
  f.u32(0x3c, 0x40);
  f.u32(0x40, 0x4550);
  f.u16(0x44, 0x14c);
  f.u16(0x46, 1);
  f.u16(0x54, 224);
  const std::size_t o = 0x58;
  f.u16(o, 0x10b);
  f.u32(o + 28, 0x400000);
  f.u32(o + 32, 0x1000);
  f.u32(o + 36, 0x200);
  f.u32(o + 56, 0x2000);
  f.u32(o + 60, 0x200);
  f.u32(o + 92, 16);
  f.u32(o + 96 + 8 * 2, 0x1000);  // resources
  f.u32(o + 100 + 8 * 2, 0x80);
  f.u32(o + 96 + 8 * 10, 0x11c0);  // load config
  f.u32(o + 100 + 8 * 10, 0x48);
  const std::size_t s = o + 224;
  f.str(s, ".rsrc");
  f.u32(s + 8, 0x400);
  f.u32(s + 12, 0x1000);
  f.u32(s + 16, 0x400);
  f.u32(s + 20, 0x200);
  // The tree at 0x200: a named entry ("AB") with data, and Version / 1 / 409.
  f.u16(0x200 + 12, 1);
  f.u16(0x200 + 14, 1);
  f.u32(0x210, 0x80000070);
  f.u32(0x214, 0x60);
  f.u32(0x218, 16);
  f.u32(0x21c, 0x80000020);
  f.u16(0x220 + 14, 1);
  f.u32(0x230, 1);
  f.u32(0x234, 0x80000038);
  f.u16(0x238 + 14, 1);
  f.u32(0x248, 0x409);
  f.u32(0x24c, 0x50);
  f.u32(0x250, 0x1100);  // the version information's RVA and size
  f.u32(0x254, 0xa0);
  f.u32(0x260, 0x1200);
  f.u32(0x264, 4);
  f.u16(0x270, 2);
  f.u16(0x272, 'A');
  f.u16(0x274, 'B');
  // VS_VERSION_INFO at 0x300: its name, padding to 4, the fixed fields, then VarFileInfo's
  // Translation.
  const auto utf16 = [&](std::size_t at, std::string_view text) {
    for (std::size_t i = 0; i < text.size(); ++i) f.u16(at + 2 * i, static_cast<std::uint32_t>(text[i]));
    f.u16(at + 2 * text.size(), 0);
  };
  f.u16(0x300, 0xa0);
  f.u16(0x302, 52);
  utf16(0x306, "VS_VERSION_INFO");
  f.u32(0x328, 0xfeef04bd);
  f.u16(0x35c, 0x44);
  utf16(0x362, "VarFileInfo");
  f.u16(0x37c, 0x24);
  f.u16(0x37e, 4);
  utf16(0x382, "Translation");
  f.u32(0x39c, 0x04b00409);
  // The load config at 0x3c0: version 72's SE handler table.
  f.u32(0x3c0, 72);
  f.u32(0x3c0 + 64, 0x401500);
  f.u32(0x3c0 + 68, 2);

  const ByteProvider p = ByteProvider::from_bytes(f.b, "r.dll");
  const pe::PortableExecutable executable(p);
  REQUIRE(executable.nt());
  const pe::DataDirectories d = pe::read_data_directories(executable);
  REQUIRE(d.at(pe::Dir::Resource));
  CHECK(d.at(pe::Dir::Resource)->parsed);
  REQUIRE(d.resources);
  REQUIRE(d.resources->entries.size() == 2);
  CHECK(d.resources->entries[0].text() == "AB");
  CHECK(d.resources->entries[1].text() == "Version");
  const std::vector<pe::ResourceInfo> resources = pe::resources_of(*d.resources);
  REQUIRE(resources.size() == 2);
  CHECK(resources[0].name == "Rsrc_AB");
  CHECK(resources[0].type == 0);
  CHECK(resources[1].name == "Rsrc_Version_1_409");
  CHECK(resources[1].type == 16);
  CHECK(resources[1].id == 1);
  CHECK(resources[1].address == 0x1100);
  CHECK(resources[1].size == 0xa0);

  const BinaryReader r(p, true);
  const pe::VersionInfo v = pe::read_version_info(r, 0x300);
  CHECK(v.info_length == 15);
  CHECK(v.alignment == 2);
  REQUIRE(v.children.size() == 1);
  CHECK(v.children[0].data_type == std::optional<std::string>("VarFileInfo"));
  REQUIRE(v.children[0].children);
  REQUIRE(v.children[0].children->size() == 1);
  const pe::VersionChild& translation = v.children[0].children->front();
  CHECK(translation.data_type == std::optional<std::string>("Var"));
  CHECK(translation.value == std::optional<std::string>("4b00409"));
  CHECK(translation.value_offset() == (11 + 1) * 2 + 2 + 6);
  CHECK(v.values.at("Translation") == "4b00409");
  // A version information cut short is an IOException.
  CHECK_THROWS_AS((void)pe::read_version_info(r, 0x5f0), IoError);

  REQUIRE(d.load_config);
  CHECK(d.load_config->size == 72);
  CHECK(d.load_config->se_handler_table == 0x401500);
  CHECK(d.load_config->se_handler_count == 2);
  CHECK_FALSE(d.load_config->chpe);
  CHECK_FALSE(d.load_config->dvrt);
  // An entry of 0 is a directory all the same; with the load config parsed, the exception one is.
  REQUIRE(d.at(pe::Dir::Exception));

  // A directory met again (a loop in the tree) is read once, and empty the second time.
  f.u32(0x234, 0x80000000);  // 1's directory is the root
  const ByteProvider q = ByteProvider::from_bytes(f.b, "r.dll");
  const pe::PortableExecutable looped(q);
  const pe::DataDirectories e = pe::read_data_directories(looped);
  REQUIRE(e.resources);
  REQUIRE(e.resources->entries[1].sub);
  REQUIRE(e.resources->entries[1].sub->entries.size() == 1);
  REQUIRE(e.resources->entries[1].sub->entries[0].sub);
  CHECK(e.resources->entries[1].sub->entries[0].sub->entries.empty());
}

#include <cstring>
#include <string>

#include "geryon/formats/pdb/msf.hh"

TEST_CASE("an MSF 7.00 container read as Msf700 reads it") {
  using geryon::formats::pdb::Msf;
  constexpr std::size_t kPage = 0x200;
  std::vector<std::byte> file(8 * kPage);  // the header is read at 4 KB, whatever the page size
  const auto put32 = [&](std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) file[at + static_cast<std::size_t>(i)] = static_cast<std::byte>(v >> (8 * i));
  };
  const std::string magic = std::string("Microsoft C/C++ MSF 7.00\r\n\x1a") + "DS";
  std::memcpy(file.data(), magic.data(), magic.size());
  put32(32, kPage);  // page size
  put32(36, 1);      // free page map
  put32(40, 8);      // pages
  put32(44, 16);     // the directory's length
  put32(52, 3);      // the page listing the directory's pages
  put32(3 * kPage, 4);
  put32(4 * kPage, 2);       // streams
  put32(4 * kPage + 4, 0);   // stream 0: empty
  put32(4 * kPage + 8, 10);  // stream 1
  put32(4 * kPage + 12, 5);  // on page 5
  std::memcpy(file.data() + 5 * kPage, "0123456789", 10);
  const auto msf = Msf::parse(geryon::formats::ByteProvider::from_bytes(file, "test.pdb"));
  REQUIRE(msf);
  CHECK(msf->version() == 700);
  CHECK(msf->page_size() == 0x200);
  REQUIRE(msf->num_streams() == 2);
  const std::vector<std::uint8_t> data = msf->read_all(1);
  CHECK(std::string(data.begin(), data.end()) == "0123456789");
  CHECK_THROWS_AS((void)msf->read(*msf->stream(1), 4, 7), geryon::formats::IoError);
  // Another header isn't an MSF.
  std::vector<std::byte> other(64, std::byte{'x'});
  CHECK_THROWS_AS((void)Msf::parse(geryon::formats::ByteProvider::from_bytes(other, "x.pdb")), geryon::formats::pdb::PdbError);
}

TEST_CASE("PdbByteReader's strings, alignment and padding") {
  using geryon::formats::pdb::PdbByteReader;
  PdbByteReader r({'a', 'b', 0, 3, 'x', 'y', 'z', 0xf3, 0xf2, 0xf1, 0x7f});
  CHECK(r.null_terminated_string() == "ab");
  CHECK(r.byte_length_prefixed_string() == "xyz");
  CHECK(r.skip_padding() == 3);
  CHECK(r.unsigned_byte() == 0x7f);
  CHECK_THROWS_AS(r.unsigned_byte(), geryon::formats::pdb::PdbError);
  PdbByteReader a({1, 2, 3, 4, 5, 6, 7, 8});
  (void)a.unsigned_byte();
  CHECK(a.align4() == 3);
  CHECK(a.index() == 4);
  a.mark_align(1);
  (void)a.unsigned_byte();
  CHECK(a.align4() == 0);
  // A string without its terminator leaves the index one past the end, so the next begins past it:
  // Java's new String(bytes, offset, -1, charset) (pdb_fuzz found a module name read there).
  PdbByteReader s({'a', 'b'});
  CHECK(s.null_terminated_string() == "ab");
  try {
    (void)s.null_terminated_string();
    FAIL("no StringIndexOutOfBoundsException");
  } catch (const geryon::formats::pdb::PdbRuntimeError& e) {
    CHECK(e.type == "StringIndexOutOfBoundsException");
    CHECK(std::string(e.what()) == "Range [3, 3 + -1) out of bounds for length 2");
  }
  PdbByteReader w({'a', 0});
  CHECK(w.null_terminated_wide_string() == "a");
  CHECK_THROWS_AS((void)w.null_terminated_wide_string(), geryon::formats::pdb::PdbRuntimeError);
}

#include "geryon/formats/pdb/types.hh"

TEST_CASE("PDB type leaves: numerics, attributes and primitives as Java reads and shows them") {
  namespace pdb = geryon::formats::pdb;
  pdb::PdbByteReader r({0x34, 0x12,                                // a plain value below 0x8000
                        0x00, 0x80, 0xff,                          // LF_CHAR -1
                        0x04, 0x80, 0xff, 0xff, 0xff, 0xff,        // LF_ULONG
                        0x0a, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x80,     // LF_UQUADWORD 2^63
                        0x05, 0x80, 0x3f, 0x80, 0x00, 0x00,        // LF_REAL32, read big-endian: 1.0
                        0xff, 0x80});                              // unknown
  CHECK(pdb::Numeric::parse(r).str() == "4660");
  CHECK(pdb::Numeric::parse(r).str() == "-1");
  CHECK(pdb::Numeric::parse(r).str() == "4294967295");
  const pdb::Numeric big = pdb::Numeric::parse(r);
  CHECK(big.str() == "9223372036854775808");
  CHECK_FALSE(big.is_signed());
  const pdb::Numeric real = pdb::Numeric::parse(r);
  CHECK_FALSE(real.integral);
  CHECK(real.str() == "1.0");
  CHECK_THROWS_AS((void)pdb::Numeric::parse(r), pdb::PdbError);
  CHECK(pdb::int128_string(-pdb::Int128{170141183460469231} * 1000) == "-170141183460469231000");

  CHECK(pdb::RecordNumber::item(0).str() == "TYPE[0]");  // NO_TYPE is a TYPE
  CHECK(pdb::RecordNumber::item(4096).str() == "ITEM[4096]");

  pdb::PdbByteReader p({0x81, 0x02, 0x3b, 0x00});
  CHECK(pdb::MsProperty::parse(p).str() == "packed fwdref hasuniquename");
  const pdb::ClassFieldAttributes a = pdb::ClassFieldAttributes::parse(p);
  CHECK(a.str() == "public <intro,pure><pseudo>");
  CHECK(a.intro());

  CHECK(pdb::PrimitiveType(0x74).name() == "int");
  CHECK(pdb::PrimitiveType(0x74).size() == 4);
  CHECK(pdb::PrimitiveType(0x1234).name() == "_UnknownPrimitiveType0X1234_");
  std::string text = "x";
  pdb::PrimitiveType(0x0403).emit(text, pdb::Bind::None);
  CHECK(text == "void * x");
}

#include "geryon/formats/pdb/pdb.hh"
#include "geryon/formats/pdb/processor.hh"
#include "geryon/formats/pdb/symbols.hh"

TEST_CASE("PDB processors and register names as Java's tables give them") {
  namespace pdb = geryon::formats::pdb;
  using pdb::Processor;
  CHECK(pdb::register_name(Processor::I80386, 17) == "eax");
  CHECK(pdb::register_name(Processor::X64Amd64, 328) == "rax");
  CHECK(pdb::register_name(Processor::X64Amd64, 334) == "fbp");  // Java's table's name for rbp
  CHECK(pdb::register_name(Processor::X64Amd64, 368) == "bad register");
  CHECK(pdb::register_name(Processor::Arm64, 17) == "bad register");  // no table for ARM
  CHECK(pdb::register_name(Processor::Unknown, 1) == "bad register");
  // IA64's map is bounded by its size (705), not its keys.
  CHECK(pdb::register_name(Processor::Ia64Ia64_1, 0) == "None");
  CHECK(pdb::register_name(Processor::Ia64Ia64_1, 512) == "br0");
  CHECK(pdb::register_name(Processor::Ia64Ia64_1, 1) == "null");
  CHECK(pdb::register_name(Processor::Ia64_2, 4108) == "bad register");
  CHECK(pdb::processor_from_value(0xd0) == Processor::X64Amd64);
  CHECK(pdb::processor_from_value(0x99) == Processor::Unknown);
  CHECK(std::string(pdb::label(Processor::X64Amd64)) == "x64");
  CHECK(std::string(pdb::label(Processor::Unknown)) == "???");
  CHECK(pdb::machine_processor(0x8664) == Processor::X64Amd64);
  CHECK(pdb::machine_processor(0xaa64) == Processor::Arm64);
  CHECK(pdb::machine_processor(0x0284) == Processor::Unknown);  // AXP64 replaces ALPHA64's mapping
  CHECK(std::string(pdb::language_label(1)) == "C++");
  CHECK(std::string(pdb::language_label(-128)) == "???");
}

TEST_CASE("PDB symbol parts: procedure and local variable flags, binary annotations") {
  namespace pdb = geryon::formats::pdb;
  CHECK(pdb::ProcedureFlags{0x88}.str() == "Flags: Never Return, Optimized Debug Info");
  CHECK(pdb::ProcedureFlags{0}.str() == "Flags: ");
  pdb::PdbByteReader f({0x03, 0x06});
  std::string text = "116";
  pdb::LocalVariableFlags::parse(f).emit(text);
  CHECK(text == "Param: 116 Address Taken, file static");
  pdb::PdbByteReader a({0x10, 0, 0, 0, 0x01, 0x00, 0x00, 0x00});
  text = "7";
  pdb::LocalVariableAttributes::parse(a).emit(text);
  CHECK(text == "[0001:00000010]: Local: 7");

  using Op = pdb::InstructionAnnotation::Opcode;
  pdb::PdbByteReader r({0x03, 0x05, 0x06, 0x03, 0x0b, 0x2a, 0x0c, 0x81, 0x00, 0x04, 0x00, 0x00, 0x09, 0x01});
  CHECK(pdb::InstructionAnnotation::parse(r).str() == "  CodeOffset 5");
  CHECK(pdb::InstructionAnnotation::parse(r).str() == "  LineOffset ffffffff");  // the low bit the sign
  CHECK(pdb::InstructionAnnotation::parse(r).str() == "  CodeOffsetAndLineOffset 2 a");
  CHECK(pdb::InstructionAnnotation::parse(r).str() == "  CodeLengthAndCodeOffset 100 4");
  CHECK(pdb::InstructionAnnotation::parse(r).opcode == Op::Invalid);
  CHECK(r.index() == 12);  // an invalid opcode aligns to 4
  CHECK(pdb::InstructionAnnotation::parse(r).str() == "  ColumnStart 1");
  pdb::PdbByteReader d({0xc1, 0x02, 0x03, 0x04, 0xe5});
  CHECK(pdb::InstructionAnnotation::decompress(d) == 0x01020304);
  CHECK(pdb::InstructionAnnotation::decompress(d) == INT32_MIN);
}

namespace {

/// An MSF 7.00 file whose PDB stream holds a VC70 header, nothing else.
std::unique_ptr<geryon::formats::pdb::Pdb> tiny_pdb() {
  constexpr std::size_t kPage = 0x200;
  std::vector<std::byte> file(8 * kPage);
  const auto put32 = [&](std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) file[at + static_cast<std::size_t>(i)] = static_cast<std::byte>(v >> (8 * i));
  };
  const std::string magic = std::string("Microsoft C/C++ MSF 7.00\r\n\x1a") + "DS";
  std::memcpy(file.data(), magic.data(), magic.size());
  put32(32, kPage);
  put32(36, 1);
  put32(40, 8);
  put32(44, 16);
  put32(52, 3);
  put32(3 * kPage, 4);
  put32(4 * kPage, 2);        // streams
  put32(4 * kPage + 4, 0);    // stream 0: empty
  put32(4 * kPage + 8, 28);   // stream 1, the PDB stream
  put32(4 * kPage + 12, 5);   // on page 5
  put32(5 * kPage, 20000404);  // VC70
  put32(5 * kPage + 4, 1);
  put32(5 * kPage + 8, 1);
  return geryon::formats::pdb::Pdb::parse(geryon::formats::ByteProvider::from_bytes(file, "tiny.pdb"));
}

}  // namespace

TEST_CASE("PDB symbols parse and show as Java's, a COMPILE3 setting the target processor") {
  namespace pdb = geryon::formats::pdb;
  const auto p = tiny_pdb();
  REQUIRE(p);
  const auto parse = [&](std::vector<std::uint8_t> bytes) {
    pdb::PdbByteReader r(std::move(bytes));
    return pdb::parse_symbol(*p, r);
  };
  CHECK(pdb::RegisterName{p.get(), 328}.str() == "bad register");  // still Unknown
  const auto compile = parse({0x3c, 0x11, 0x01, 0, 0, 0, 0xd0, 0x00, 21, 0, 1, 0, 8, 0, 0, 0, 0x1a, 0x52, 0, 0, 0, 0, 0, 0, 'v', 0});
  CHECK(compile->class_name() == "Compile3MsSymbol");
  CHECK(compile->str().starts_with("COMPILE3:\n   Language: C++\n   Target Processor: x64\n"));
  CHECK(p->target_processor() == pdb::Processor::X64Amd64);
  p->set_target_processor(pdb::Processor::I80386);  // the first that isn't Unknown stays
  CHECK(p->target_processor() == pdb::Processor::X64Amd64);

  CHECK(parse({0x3a, 0x11, 0x10, 0, 0, 0, 0x4f, 0x01, 0x01, 0x00})->str() == "FRAMECOOKIE: rsp+00000010, Type: XOR_SP, 00");
  CHECK(parse({0x41, 0x11, 0x48, 0x01, 0x00, 0x00, 0x00, 0x10, 0, 0, 0x01, 0x00, 0x10, 0x00})->str() ==
        "DEFRANGE_REGISTER:Attributes:  rax   Range: [0001:00001000] - [0001:00001010], 0 Gaps");
  // A record too short for its fields is a BadMsSymbol; an id SymbolParser doesn't know, unknown.
  const auto bad = parse({0x3a, 0x11, 0x10, 0});
  CHECK(bad->class_name() == "BadMsSymbol");
  CHECK(bad->str() == "BAD_SYMBOL: ID=0X113A");
  const auto unknown = parse({0x99, 0x99, 0x01, 0x02});
  CHECK(unknown->class_name() == "UnknownMsSymbol");
  CHECK(unknown->str() == "UNKNOWN_SYMBOL (0X9999): Bytes:\n000000 01 02");
  // Java reads a non-UDT REF_MINIPDB's COFF section as a long from four bytes.
  CHECK(parse({0x60, 0x11, 1, 0, 0, 0, 0, 0, 0, 0, 'x', 0})->class_name() == "BadMsSymbol");
  // DISCARDED shows its file whatever it is, and the records it holds.
  CHECK(parse({0x3b, 0x11, 0x01, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 7, 0, 0, 0, 0x02, 0x00, 0x06, 0x00})->str() ==
        "DISCARDED: Not selected, FileId: FFFFFFFF, Line:        7\nEND\n");
  // A type id TypeParser doesn't know is an UnknownMsType whose getPdbId is that id: -1 is
  // PrimitiveMsType's, which the applicator would take it for (pdb_apply_fuzz).
  pdb::PdbByteReader unknown_type({0x99, 0x99, 0x01, 0x02});
  const auto unknown_t = pdb::parse_type(*p, unknown_type);
  CHECK(unknown_t->class_name() == "UnknownMsType");
  CHECK(unknown_t->pdb_id == 0x9999);
  pdb::PdbByteReader framed({0x02, 0x00, 0x06, 0x00, 0x04, 0x00, 0x4e, 0x11, 0x00, 0x00});
  const pdb::SymbolsByOffset records = pdb::deserialize_symbol_records(*p, framed);
  REQUIRE(records.size() == 2);
  CHECK(records[1].first == 4);
  CHECK(records[1].second->str() == "INLINESITE_END");
}

#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/lines.hh"

namespace {

/// Little-endian bytes for hand-built PDB records.
struct LeBytes {
  std::vector<std::uint8_t> b;
  LeBytes& u16(std::uint32_t v) {
    for (int i = 0; i < 2; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    return *this;
  }
  LeBytes& u32(std::uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    return *this;
  }
  LeBytes& raw(std::initializer_list<std::uint8_t> v) {
    b.insert(b.end(), v);
    return *this;
  }
  LeBytes& section(std::uint32_t type, const LeBytes& body) {
    u32(type).u32(static_cast<std::uint32_t>(body.b.size()));
    b.insert(b.end(), body.b.begin(), body.b.end());
    return *this;
  }
};

}  // namespace

TEST_CASE("PDB C13 sections parse, show and filter as Java's C13SectionIterator does") {
  namespace pdb = geryon::formats::pdb;
  LeBytes checksums;  // an MD5 at 0 (6 + 16 bytes, padded to 24), none at 24
  checksums.u32(0x10).raw({16, 1});
  for (std::uint8_t i = 0; i < 16; ++i) checksums.raw({i});
  checksums.raw({0, 0}).u32(0x20).raw({0, 0, 0, 0});
  LeBytes lines;  // with columns: a statement on lines 10 to 11, then a special line
  lines.u32(0x1000).u16(1).u16(1).u32(0x20);
  lines.u32(24).u32(2).u32(12 + 2 * 8 + 2 * 4);
  lines.u32(0).u32(0x80000000U | (1U << 24) | 10).u32(8).u32(0xfeefee);
  lines.u16(5).u16(7).u16(3).u16(0);
  LeBytes inlinees;  // extended: one line with one extra file
  inlinees.u32(1).u32(0x1003).u32(0).u32(42).u32(1).u32(24);
  LeBytes unknown;
  unknown.raw({1, 2, 3, 4});
  LeBytes part;
  part.section(0xf4, checksums).section(0xf2, lines).section(0x80000099, unknown).section(0xf6, inlinees);

  pdb::C13SectionIterator all(pdb::PdbByteReader(part.b), pdb::C13Type::All);
  std::vector<pdb::C13SectionPtr> sections;
  while (all.has_next()) sections.push_back(all.next());
  REQUIRE(sections.size() == 4);
  CHECK_FALSE(all.error());
  CHECK_THROWS_AS((void)all.next(), pdb::PdbRuntimeError);

  const auto* files = dynamic_cast<const pdb::FileChecksumsC13Section*>(sections[0].get());
  REQUIRE(files != nullptr);
  CHECK(files->str() == "FileChecksumsC13Section: num checksums = 2");
  CHECK(files->offsets() == std::vector<std::int32_t>{0, 24});
  REQUIRE(files->file_checksum_by_offset(24) != nullptr);
  CHECK(files->file_checksum_by_offset(24)->offset_filename == 0x20);
  CHECK(files->file_checksum_by_offset(6) == nullptr);
  CHECK(files->dump() ==
        "FileChecksumsC13Section-------------------------------------\n"
        "0x00000010, 0x10 Md5ChecksumType(01): 000102030405060708090a0b0c0d0e0f\n"
        "0x00000020, 0x00 NoneChecksumType(00): \n"
        "End FileChecksumsC13Section---------------------------------\n");

  const auto* l = dynamic_cast<const pdb::LinesC13Section*>(sections[1].get());
  REQUIRE(l != nullptr);
  CHECK(l->off_con() == 0x1000);
  REQUIRE(l->file_records().size() == 1);
  const pdb::C13LineRecord& first = l->file_records()[0].line_records[0];
  CHECK(first.line_num_start() == 10);
  CHECK(first.line_num_start() + first.delta_line_end() == 11);
  CHECK(first.is_statement());
  CHECK(l->file_records()[0].line_records[1].is_special_line());
  CHECK(l->dump() ==
        "LinesC13Section---------------------------------------------\n"
        "offCon: 0x00001000 segCon: 1 flags: 0x00000001 lenCon: 0x00000020\n"
        "fileId: 000018, nLines: 2, lenFileBlock: 36\n"
        "   10:    5-   11-    7 0x00001000 Statement\n"
        "feefee-    3 0x00001008 Expression\n"
        "End LinesC13Section-----------------------------------------\n");
  // Java's toString has a "%ld" Formatter rejects.
  CHECK_THROWS_AS((void)l->str(), pdb::PdbRuntimeError);

  CHECK(sections[2]->class_name() == std::string("UnknownC13Section"));
  CHECK(sections[2]->ignore());
  CHECK(sections[2]->dump() ==
        "UnknownC13Section-------------------------------------------\n"
        "***NOT IMPLEMENTED***  Bytes follow...\nlimit: 4\nindex: 0\nfirst: 0\nlast: 4\n000000 01 02 03 04\n"
        "End UnknownC13Section---------------------------------------\n");

  const auto* inl = dynamic_cast<const pdb::InlineeLinesC13Section*>(sections[3].get());
  REQUIRE(inl != nullptr);
  REQUIRE(inl->inlinee_lines().size() == 1);
  CHECK(inl->inlinee_lines()[0].extended);
  CHECK(inl->inlinee_lines()[0].str() == "0x000001003, 0x000000, 42 0x000018");

  // A filtered walk skips the others unparsed; one without the ignored ones skips those too.
  pdb::C13SectionIterator only_lines(pdb::PdbByteReader(part.b), pdb::C13Type::Lines);
  REQUIRE(only_lines.has_next());
  CHECK(only_lines.next()->type() == pdb::C13Type::Lines);
  CHECK_FALSE(only_lines.has_next());
  pdb::C13SectionIterator unknowns(pdb::PdbByteReader(part.b), pdb::C13Type::Unknown, false);
  CHECK_FALSE(unknowns.has_next());
  CHECK(pdb::c13_type(0x80000000) == pdb::C13Type::All);  // the ignore bit alone looks up ALL

  // A file record whose block length disagrees with its count ends the walk at that section.
  LeBytes bad;
  bad.u32(0).u16(1).u16(0).u32(0).u32(0).u32(1).u32(12);
  LeBytes broken;
  broken.section(0xf2, bad).section(0xf4, checksums);
  pdb::C13SectionIterator stops(pdb::PdbByteReader(broken.b), pdb::C13Type::All);
  CHECK_FALSE(stops.has_next());
  CHECK(stops.error() == "Corrupt FileRecord");
  pdb::C13SectionIterator skips(pdb::PdbByteReader(broken.b), pdb::C13Type::FileChecksums);
  CHECK(skips.has_next());

  // A skipped section's negative length back onto itself: Java loops; this ends.
  LeBytes loop;
  loop.u32(0xf3).u32(static_cast<std::uint32_t>(-8));
  pdb::C13SectionIterator round(pdb::PdbByteReader(loop.b), pdb::C13Type::Lines);
  CHECK_FALSE(round.has_next());
}

TEST_CASE("PDB C11 lines parse and dump as Java's C11Lines") {
  namespace pdb = geryon::formats::pdb;
  LeBytes c11;
  c11.u16(1).u16(1).u32(20).u32(0x1000).u32(0x1010).u16(1).u16(0);  // the file's part at 20
  c11.u16(1).u16(0).u32(40).u32(0x1000).u32(0x1010).raw({'a', '.', 'c', 0});  // its segment's at 40
  c11.u16(1).u16(2).u32(0x1000).u32(0x1004).u16(3).u16(4);
  pdb::PdbByteReader r(c11.b);
  const pdb::C11Lines lines = pdb::C11Lines::parse(r);
  CHECK(lines.str() == "C11Lines: numFiles = 1, numSegs = 1");
  CHECK(lines.dump() ==
        "C11Lines----------------------------------------------------\n"
        "cFile: 1 cSeg: 1\nbaseSrcFile[0]: 20\n0: start:4096 end: 4112 seg: 1\n"
        "  file[0]: cSeg: 1 name: a.c\n  0: baseSrcLn: 40 start: 4096 end: 4112\n"
        "  seg[0]: Seg: 1 cPair: 2\n  3:4096\n  4:4100\n"
        "End C11Lines------------------------------------------------\n");
  pdb::PdbByteReader few({1, 0});
  CHECK(pdb::C11Lines::parse(few).dump().find("cFile: 0 cSeg: 0\n") != std::string::npos);
}

namespace {

/// An MSF 7.00 file of five streams: tiny_pdb's PDB stream with an empty name table after it, a
/// TPI (TI80) of `records` from 0x1000, and an empty DBI and IPI.
std::vector<std::byte> pdb_with_types(const LeBytes& records, int count) {
  constexpr std::size_t kPage = 0x200;
  LeBytes tpi;
  tpi.u32(20040203).u32(56).u32(0x1000).u32(0x1000 + static_cast<std::uint32_t>(count)).u32(static_cast<std::uint32_t>(records.b.size()));
  tpi.u16(0xffff).u16(0xffff);
  for (int i = 0; i < 8; ++i) tpi.u32(0);
  tpi.b.insert(tpi.b.end(), records.b.begin(), records.b.end());
  std::vector<std::byte> file(8 * kPage);
  const auto put32 = [&](std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) file[at + static_cast<std::size_t>(i)] = static_cast<std::byte>(v >> (8 * i));
  };
  const std::string magic = std::string("Microsoft C/C++ MSF 7.00\r\n\x1a") + "DS";
  std::memcpy(file.data(), magic.data(), magic.size());
  put32(32, kPage);
  put32(36, 1);
  put32(40, 8);
  put32(44, 32);  // the directory: the count, five lengths, two pages
  put32(52, 3);
  put32(3 * kPage, 4);
  const std::uint32_t lengths[] = {0, 48, static_cast<std::uint32_t>(tpi.b.size()), 0, 0};
  put32(4 * kPage, 5);
  for (std::size_t i = 0; i < 5; ++i) put32(4 * kPage + 4 + 4 * i, lengths[i]);
  put32(4 * kPage + 24, 5);  // the PDB stream's page
  put32(4 * kPage + 28, 6);  // the TPI's
  put32(5 * kPage, 20000404);
  put32(5 * kPage + 4, 1);
  put32(5 * kPage + 8, 1);
  std::memcpy(file.data() + 6 * kPage, tpi.b.data(), tpi.b.size());
  return file;
}

}  // namespace

TEST_CASE("a PDB type that refers to itself without end is Java's StackOverflowError") {
  namespace pdb = geryon::formats::pdb;
  // 0x1000, a FIELDLIST whose one MEMBER's type is the field list. (Java's toString recurses
  // until its stack overflows; pdb_fuzz's field-list-member-of-itself is this file.)
  LeBytes records;
  records.u16(14).u16(0x1203).u16(0x150d).u16(3).u32(0x1000).u16(0).raw({'m', 0});
  auto p = pdb::Pdb::parse(ByteProvider::from_bytes(pdb_with_types(records, 1), "self.pdb"));
  REQUIRE(p);
  p->deserialize_type_streams();
  const pdb::MsTypePtr list = p->type_record(pdb::RecordNumber::type(0x1000));
  CHECK(list->class_name() == "FieldListMsType");
  try {
    (void)list->str();
    FAIL("no StackOverflowError");
  } catch (const pdb::PdbRuntimeError& e) {
    CHECK(e.type == "StackOverflowError");
  }
  // A record that only refers to others shows as it did.
  LeBytes plain;
  plain.u16(14).u16(0x1203).u16(0x150d).u16(3).u32(0x0074).u16(0).raw({'m', 0});
  auto q = pdb::Pdb::parse(ByteProvider::from_bytes(pdb_with_types(plain, 1), "plain.pdb"));
  REQUIRE(q);
  q->deserialize_type_streams();
  CHECK(q->type_record(pdb::RecordNumber::type(0x1000))->str() == " {public: int m<@0>}");
}

#include <filesystem>
#include <unistd.h>

#include "geryon/db/packed.hh"
#include "geryon/db/writer.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"

namespace {

namespace fid = geryon::formats::fid;

std::int64_t fnv(std::initializer_list<int> bytes) {
  fid::Fnv1a64 d;
  for (const int b : bytes) d.update(static_cast<std::uint8_t>(b));
  return d.digest_long();
}

}  // namespace

TEST_CASE("FNV-1a's 64-bit digest as FNV1a64MessageDigest gives it") {
  CHECK(fnv({0xd5, 0x6b, 0xb9, 0x53, 0x42, 0x87, 0x08, 0x36}) == 0);  // FNV1a64MessageDigestTest
  CHECK(static_cast<std::uint64_t>(fnv({'f', 'o', 'o', 'b', 'a', 'r'})) == 0x85944171f73967e8ULL);
  CHECK(static_cast<std::uint64_t>(fnv({})) == 0xcbf29ce484222325ULL);
  // update(int) is big-endian, and a digest starts the next afresh.
  fid::Fnv1a64 d;
  d.update_int(0x01020304);
  CHECK(d.digest_long() == fnv({1, 2, 3, 4}));
  CHECK(static_cast<std::uint64_t>(d.digest_long()) == fid::Fnv1a64::kOffsetBasis);
}

TEST_CASE("MessageDigestFidHasher's hash quad over code units") {
  // The values come from a separate reading of MessageDigestFidHasher.hash (Python, in the notes).
  const std::vector<std::uint8_t> any{0xff};
  const std::vector<std::vector<std::uint8_t>> bytes{{0x55},
                                                     {0x8b, 0xec},
                                                     {0x90},
                                                     {0x6a, 0x10},
                                                     {0x68, 0x00, 0x30, 0x40, 0x00},
                                                     {0x8b, 0x83, 0x00, 0x04, 0x00, 0x00},
                                                     {0x8b, 0x45, 0xf8},
                                                     {0xb8, 0x10, 0x20, 0x40, 0x00},
                                                     {0xe8, 0x01, 0x02, 0x03, 0x04},
                                                     {0xc3, 0x07}};
  const std::vector<std::vector<std::uint8_t>> masks{{0xff}, {0xff, 0xc0}, {0xff}, {0xff, 0x00}, {0xff, 0, 0, 0, 0}, {0xff, 0xc0, 0, 0, 0, 0},
                                                     {0xff, 0xc0, 0x00}, {0xf8, 0, 0, 0, 0}, {0xff, 0, 0, 0, 0}, {}};
  using K = fid::OpObject::Kind;
  const auto reg = [&](std::int64_t offset) { return fid::OpObject{K::Register, offset}; };
  const auto scalar = [&](std::int64_t v) { return fid::OpObject{K::Scalar, v}; };
  const auto op = [&](std::vector<fid::OpObject> objects, bool is_scalar = false, bool is_address = false, bool relocated = false) {
    fid::Operand o;
    o.mask = &any;
    o.objects = std::move(objects);
    o.scalar_type = is_scalar;
    o.address_type = is_address;
    o.relocated = relocated;
    return o;
  };
  std::vector<fid::CodeUnit> units(bytes.size());
  for (std::size_t i = 0; i < units.size(); ++i) {
    units[i].bytes = bytes[i];
    units[i].length = static_cast<int>(bytes[i].size());
    units[i].instruction_mask = masks[i].empty() ? nullptr : &masks[i];
  }
  units[1].operands = {op({reg(0x14)}), op({reg(0x10)})};
  units[3].operands = {op({scalar(16)}, true)};                       // a whole-operand constant counts
  units[4].operands = {op({scalar(0x403000)}, true, true)};           // an address's doesn't
  units[5].operands = {op({reg(0)}), op({reg(0xc), scalar(0x400)})};  // nor a big displacement
  units[6].operands = {op({reg(0)}), op({reg(0x14), scalar(-8)})};    // a small one does
  units[7].operands = {op({reg(0)}), op({scalar(0x402010)}, true, false, true)};  // nor a relocated one
  units[8].call = true;
  units[8].operands = {op({fid::OpObject{K::Address, 0}})};
  units[9].operands = {op({scalar(5)})};
  units[9].operands[0].mask = nullptr;  // a prototype without masks: constant bytes, no operands
  fid::Hasher hasher(true);
  for (const fid::CodeUnit& u : units) CHECK(hasher.add(u));
  const auto quad = hasher.finish();
  REQUIRE(quad);
  CHECK(quad->code_unit_size == 8);  // ten, less the NOP and the call
  CHECK(static_cast<std::uint64_t>(quad->full_hash) == 0xdd125b78319962d8ULL);
  CHECK(quad->specific_hash_additional_size == 2);
  CHECK(static_cast<std::uint64_t>(quad->specific_hash) == 0xea9b68289d297b4eULL);
  CHECK(quad->str() == " FH: dd125b78319962d8 (8) +2 XH: ea9b68289d297b4e");

  // Fewer than four code units, the skipped NOP not counted, give none.
  hasher.reset();
  for (std::size_t i = 0; i < 3; ++i) CHECK(hasher.add(units[i]));
  CHECK_FALSE(hasher.finish());
  // Without the x86 skipper the NOP counts.
  fid::Hasher plain(false);
  for (std::size_t i = 0; i < 4; ++i) CHECK(plain.add(units[i]));
  REQUIRE(plain.finish());
  // A function stops being hashed at Short.MAX_VALUE - 1 code units.
  plain.reset();
  int taken = 0;
  while (plain.add(units[0])) ++taken;
  CHECK(taken == 32766);
  const auto big = plain.finish();
  REQUIRE(big);
  CHECK(big->code_unit_size == 32767);
}

TEST_CASE("Function ID's skipper, relocation range, smash and library metadata") {
  const std::vector<std::uint8_t> nop5{0x0f, 0x1f, 0x44, 0x00, 0x00};
  CHECK(fid::x86_should_skip(nop5, 5));
  CHECK_FALSE(fid::x86_should_skip(nop5, 4));
  const std::vector<std::uint8_t> movs{0x8b, 0xff};
  CHECK(fid::x86_should_skip(movs, 2));
  // hasRelocation trims the mask's zero bytes from the code unit's ends.
  CHECK(fid::relocation_range({0, 0xff, 0xff, 0}, 4) == std::pair{1, 2});
  CHECK(fid::relocation_range({0xff}, 5) == std::pair{0, 4});  // a short mask leaves the tail
  CHECK_FALSE(fid::relocation_range({0, 0}, 2));
  // Java's long arithmetic.
  CHECK(fid::hash_smash(1, 0) == static_cast<std::int64_t>(fid::Fnv1a64::kPrime));
  CHECK(fid::hash_smash(-1, -1) == static_cast<std::int64_t>(~(0ULL - fid::Fnv1a64::kPrime)));
  fid::LibraryRecord r;
  CHECK_FALSE(r.compiler_specs());
  r.metadata = "windows";
  CHECK(r.compiler_specs() == "windows");
  CHECK_FALSE(r.source_languages());
  r.metadata = "windows,clangwindows:";
  CHECK(r.compiler_specs() == "windows,clangwindows");
  CHECK_FALSE(r.source_languages());
  r.metadata = ":c,c++";
  CHECK_FALSE(r.compiler_specs());
  CHECK(r.source_languages() == "c,c++");
  r.family = "Visual Studio";
  r.version = "2019";
  CHECK(r.str() == "Visual Studio 2019 null");
}

TEST_CASE("FidFilter: languages but for the variant, compiler specs and source languages") {
  const auto library = [](std::string language, std::optional<std::string> metadata) {
    fid::LibraryRecord r;
    r.language_id = std::move(language);
    r.metadata = std::move(metadata);
    return r;
  };
  const auto program = [](std::string language, std::optional<std::string> compiler, std::optional<std::set<std::string>> sources) {
    return fid::ProgramId{std::move(language), std::move(compiler), std::move(sources)};
  };
  const fid::Filter vs({library("x86:LE:32:default", "windows")});
  CHECK(vs.test(program("x86:LE:32:default", "windows", std::set<std::string>{})));
  CHECK(vs.test(program("x86:LE:32:System Management Mode", "windows", std::set<std::string>{})));  // ProcessorSizeComparator
  CHECK_FALSE(vs.test(program("x86:LE:64:default", "windows", std::set<std::string>{})));
  CHECK_FALSE(vs.test(program("x86:LE:32:default", "gcc", std::set<std::string>{})));
  CHECK(vs.test(program("x86:LE:32:default", std::nullopt, std::nullopt)));  // Ignore Database Filters
  CHECK(vs.test(fid::ProgramId{}));
  CHECK_FALSE(fid::Filter().test(program("x86:LE:32:default", "windows", std::nullopt)));
  // A language whose first library allows every spec allows every spec; a later one doesn't.
  CHECK(fid::Filter({library("x86:LE:32:default", std::nullopt), library("x86:LE:32:default", "windows")}).test(program("x86:LE:32:default", "gcc", {})));
  CHECK_FALSE(fid::Filter({library("x86:LE:32:default", "windows"), library("x86:LE:32:default", std::nullopt)}).test(program("x86:LE:32:default", "gcc", {})));
  // Source languages: one in common, unless a library allows them all or the program ignores them.
  const fid::Filter c({library("x86:LE:32:default", "windows:c, c++")});
  CHECK(c.test(program("x86:LE:32:default", "windows", std::set<std::string>{"c++"})));
  CHECK_FALSE(c.test(program("x86:LE:32:default", "windows", std::set<std::string>{})));
  CHECK(c.test(program("x86:LE:32:default", "windows", std::nullopt)));
  CHECK(fid::Filter({library("x86:LE:32:default", "windows:c"), library("x86:LE:32:default", "windows")}).test(program("x86:LE:32:default", "windows", std::set<std::string>{})));
}

namespace {

/// A small Function ID database made as FidDB.createNewFidDatabase lays one out, saved as a raw
/// buffer file.
struct FidFixture {
  std::filesystem::path dir;
  std::filesystem::path file;
  FidFixture() {
    dir = std::filesystem::temp_directory_path() / ("geryon-fid-test-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    file = dir / "test.fidbf";
  }
  ~FidFixture() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

geryon::db::FieldType field(geryon::db::FieldKind kind) { return *geryon::db::FieldType::decode(static_cast<std::uint8_t>(kind)); }

geryon::db::Schema fid_schema(int version, std::string key, std::vector<std::pair<std::string, geryon::db::FieldKind>> columns) {
  geryon::db::Schema s;
  s.version = version;
  s.key_name = std::move(key);
  s.key = field(geryon::db::FieldKind::Long);
  for (auto& [name, kind] : columns) s.columns.push_back({name, field(kind), false});
  return s;
}

geryon::db::Value long_of(geryon::db::FieldKind kind, std::int64_t v) {
  geryon::db::Value out;
  out.kind = kind;
  out.integer = v;
  return out;
}

geryon::db::Value string_of(std::string v) {
  geryon::db::Value out;
  out.kind = geryon::db::FieldKind::String;
  out.bytes = std::move(v);
  return out;
}

void make_fid_db(const std::filesystem::path& file, int libraries_version) {
  using geryon::db::FieldKind;
  using K = FieldKind;
  auto w = geryon::db::Writer::create();
  REQUIRE(w);
  geryon::db::Writer& writer = **w;
  REQUIRE(writer.begin());
  REQUIRE(writer.create_table("Libraries Table",
                              fid_schema(libraries_version, "Library ID",
                                         {{"Library Family Name", K::String}, {"Library Version", K::String}, {"Library Variant", K::String},
                                          {"Ghidra Version", K::String}, {"Ghidra Language ID", K::String}, {"Ghidra Language Version", K::Int},
                                          {"Ghidra Language Minor Version", K::Int}, {"Library Metadata", K::String}}),
                              {0, 1}));
  REQUIRE(writer.create_table("Strings Table", fid_schema(6, "String ID", {{"String Value", K::String}}), {0}));
  REQUIRE(writer.create_table("Functions Table",
                              fid_schema(6, "Function ID",
                                         {{"Code Unit Size", K::Short}, {"Full Hash", K::Long}, {"Specific Hash Additional Size", K::Byte},
                                          {"Specific Hash", K::Long}, {"Library ID", K::Long}, {"Name ID", K::Long}, {"Entry Point", K::Long},
                                          {"Domain Path ID", K::Long}, {"Flags", K::Byte}}),
                              {1, 5}));
  REQUIRE(writer.create_table("Inferior Table", fid_schema(6, "Relation Smash", {})));
  REQUIRE(writer.create_table("Superior Table", fid_schema(6, "Relation Smash", {})));
  geryon::db::Record library;
  library.key = long_of(K::Long, 7);
  library.values = {string_of("Visual Studio"), string_of("2019"), string_of("Release"), string_of("10.3"), string_of("x86:LE:32:default"),
                    long_of(K::Int, 2), long_of(K::Int, 14), string_of("windows")};
  REQUIRE(writer.put("Libraries Table", library));
  for (const auto& [id, text] : std::vector<std::pair<std::int64_t, std::string>>{{100, "_memcpy"}, {101, "?f@@YAXXZ"}, {102, "/lib/x.obj"}}) {
    geryon::db::Record s;
    s.key = long_of(K::Long, id);
    s.values = {string_of(text)};
    REQUIRE(writer.put("Strings Table", s));
  }
  // Two functions share a full hash (keys out of order on purpose), a third doesn't.
  const auto function = [&](std::int64_t key, std::int64_t full, std::int64_t name, std::int8_t flags) {
    geryon::db::Record f;
    f.key = long_of(K::Long, key);
    f.values = {long_of(K::Short, 12), long_of(K::Long, full), long_of(K::Byte, 3), long_of(K::Long, -5), long_of(K::Long, 7),
                long_of(K::Long, name), long_of(K::Long, 0x401000), long_of(K::Long, 102), long_of(K::Byte, flags)};
    REQUIRE(writer.put("Functions Table", f));
  };
  function(-20, -1234567890123LL, 100, 2);
  function(-30, -1234567890123LL, 101, 16);
  function(40, 99, 100, 0);
  geryon::db::Record smash;
  smash.key = long_of(K::Long, fid::hash_smash(-20, 99));
  REQUIRE(writer.put("Superior Table", smash));
  smash.key = long_of(K::Long, fid::hash_smash(40, -1234567890123LL));
  REQUIRE(writer.put("Inferior Table", smash));
  REQUIRE(writer.commit());
  REQUIRE(writer.save_copy(file));
}

}  // namespace

TEST_CASE("a Function ID database read in place, as FidDB reads it") {
  FidFixture f;
  make_fid_db(f.file, fid::kLibrariesVersion);
  // Installed files are raw buffer files; a user's must be packed.
  CHECK_FALSE(fid::Database::open(f.file, false));
  auto db = fid::Database::open(f.file, true);
  REQUIRE(db);
  const auto libraries = (*db)->libraries();
  REQUIRE(libraries);
  REQUIRE(libraries->size() == 1);
  CHECK(libraries->front().id == 7);
  CHECK(libraries->front().str() == "Visual Studio 2019 Release");
  CHECK(libraries->front().language_id == "x86:LE:32:default");
  CHECK(libraries->front().language_minor_version == 14);
  CHECK(fid::Filter(*libraries).test(fid::ProgramId{"x86:LE:32:default", "windows", std::set<std::string>{}}));
  // By full hash, through the index: in key order.
  const auto found = (*db)->functions_by_full_hash(-1234567890123LL);
  REQUIRE(found);
  REQUIRE(found->size() == 2);
  CHECK(found->at(0).id == -30);
  CHECK(found->at(1).id == -20);
  CHECK(found->at(1).hash == fid::HashQuad{12, -1234567890123LL, 3, -5});
  CHECK(found->at(1).auto_pass());
  CHECK(found->at(0).force_relation());
  CHECK(found->at(0).library_id == 7);
  CHECK((*db)->functions_by_full_hash(98)->empty());
  CHECK((*db)->string(found->at(0).name_id).value() == "?f@@YAXXZ");
  CHECK_FALSE((*db)->string(555).value());
  CHECK((*db)->library(7).value().has_value());
  CHECK_FALSE((*db)->library(8).value().has_value());
  // The relations, each in its own table.
  const auto lone = (*db)->function(40);
  REQUIRE(lone);
  REQUIRE(lone->has_value());
  CHECK((*db)->superior_relation(found->at(1), 99).value());
  CHECK_FALSE((*db)->superior_relation(found->at(0), 99).value());
  CHECK((*db)->inferior_relation(-1234567890123LL, **lone).value());
  CHECK_FALSE((*db)->superior_relation(**lone, -1234567890123LL).value());
  CHECK((*db)->functions()->size() == 3);

  // A Libraries Table of another version is Java's VersionException.
  FidFixture old;
  make_fid_db(old.file, 5);
  const auto refused = fid::Database::open(old.file, true);
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message == "Expected version 6 for table Libraries Table but got 5");
}

TEST_CASE("a Function ID database written as FidDB writes it reads back, packed or raw") {
  FidFixture f;
  const std::filesystem::path packed = f.dir / "made.fidb";
  const std::filesystem::path raw = f.dir / "made.fidbf";
  {
    auto w = fid::Writer::create();
    REQUIRE(w);
    auto lib = w->add_library("libgcc", "13", "O2", "12.2", "x86:LE:64:default", 1, 4, "gcc", "c");
    REQUIRE(lib);
    CHECK(lib->metadata == "gcc:c");
    auto a = w->add_function(*lib, fid::HashQuad{12, 77, 3, -5}, "memcpy", 0x1000, "/libgcc/memcpy.o", true);
    auto b = w->add_function(*lib, fid::HashQuad{20, 66, 2, 9}, "memmove", 0x1100, "/libgcc/memcpy.o", false);
    auto c = w->add_function(*lib, fid::HashQuad{30, 88, 0, 1}, "memcpy", 0x1200, "/libgcc/other.o", true);
    REQUIRE((a && b && c));
    REQUIRE(w->add_function(*lib, fid::HashQuad{14, 77, 1, 2}, "bcopy", 0x1300, "/libgcc/bcopy.o", true));
    // Names and paths are interned once.
    CHECK(a->name_id == c->name_id);
    CHECK(a->domain_path_id == b->domain_path_id);
    CHECK(a->has_terminator());
    CHECK_FALSE(b->has_terminator());
    REQUIRE(w->add_relation(*a, *c, fid::RelationType::DirectCall));
    REQUIRE(w->add_relation(*b, *c, fid::RelationType::InterLibraryCall));
    auto flagged = w->set_flags(b->id, fid::FunctionRecord::kForceSpecific | fid::FunctionRecord::kAutoFail, true);
    REQUIRE(flagged);
    CHECK(flagged->flags == fid::FunctionRecord::kForceSpecific + fid::FunctionRecord::kAutoFail);
    flagged = w->set_flags(b->id, fid::FunctionRecord::kAutoFail, false);
    REQUIRE(flagged);
    CHECK(flagged->flags == fid::FunctionRecord::kForceSpecific);
    CHECK(w->functions_by_full_hash(77)->size() == 2);
    CHECK(w->functions_by_full_hash(66)->size() == 1);
    CHECK_FALSE(w->set_flags(12345, 1, true));
    REQUIRE(w->save_packed(packed));
    REQUIRE(w->save_raw(raw));
  }
  const auto header = geryon::db::read_packed_header(packed);
  REQUIRE(header);
  CHECK(header->content_type == "Function ID Database");
  CHECK(header->item_name == "made.fidb");
  for (const auto& [file, installed] : {std::pair{packed, false}, std::pair{raw, true}}) {
    INFO(file.string());
    auto db = fid::Database::open(file, installed);
    REQUIRE(db);
    const auto libraries = (*db)->libraries();
    REQUIRE(libraries);
    REQUIRE(libraries->size() == 1);
    CHECK(libraries->front().str() == "libgcc 13 O2");
    CHECK(libraries->front().language_minor_version == 4);
    const auto same = (*db)->functions_by_full_hash(77);
    REQUIRE(same);
    REQUIRE(same->size() == 2);
    const auto callers = (*db)->functions_by_full_hash(66);
    REQUIRE(callers);
    REQUIRE(callers->size() == 1);
    const auto memcpy_ = (*db)->functions_by_full_hash(88);
    REQUIRE(memcpy_);
    REQUIRE(memcpy_->size() == 1);
    CHECK((*db)->string(memcpy_->front().name_id).value() == "memcpy");
    CHECK((*db)->string(memcpy_->front().domain_path_id).value() == "/libgcc/other.o");
    const fid::FunctionRecord& a = same->at(same->at(0).hash.code_unit_size == 12 ? 0 : 1);
    const fid::FunctionRecord& b = callers->front();
    CHECK((*db)->superior_relation(a, 88).value());
    CHECK((*db)->superior_relation(b, 88).value());
    CHECK_FALSE((*db)->superior_relation(same->at(same->at(0).hash.code_unit_size == 12 ? 1 : 0), 88).value());
    // Between libraries there's no inferior relation.
    CHECK((*db)->inferior_relation(77, memcpy_->front()).value());
    CHECK_FALSE((*db)->inferior_relation(66, memcpy_->front()).value());
    CHECK(b.force_specific());
    CHECK_FALSE(b.auto_fail());
    CHECK_FALSE(a.force_specific());
  }
  // Opened again for update, a packed database takes more and keeps what it had.
  {
    auto w = fid::Writer::open(packed);
    REQUIRE(w);
    auto libs = w->libraries();
    REQUIRE(libs);
    REQUIRE(libs->size() == 1);
    REQUIRE(w->add_function(libs->front(), fid::HashQuad{40, 99, 0, 0}, "strlen", 0x2000, "/libgcc/strlen.o", true));
    REQUIRE(w->save_packed(packed));
  }
  auto again = fid::Database::open(packed, false);
  REQUIRE(again);
  CHECK((*again)->functions()->size() == 5);
  // A database at another version isn't opened for update.
  FidFixture old;
  make_fid_db(old.file, 5);
  CHECK_FALSE(fid::Writer::open(old.file));
}

TEST_CASE("what the PDB fuzzer found reads without harm") {
  namespace pdb = geryon::formats::pdb;
  // tests/fuzz/regressions/pdb_fuzz: every type read and shown, then the DBI; a type that refers
  // to itself is StackOverflowError, a module name read from past the end
  // StringIndexOutOfBoundsException.
  std::map<std::string, int> thrown;
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "pdb_fuzz")) {
    INFO(file.path().string());
    auto provider = ByteProvider::open(file.path());
    REQUIRE(provider);
    try {
      auto p = pdb::Pdb::parse(std::move(*provider));
      p->deserialize_directory();
      p->deserialize_type_streams();
      for (std::int32_t n = p->tpi() != nullptr ? p->tpi()->type_index_min() : 0; p->tpi() != nullptr && n < p->tpi()->type_index_max_exclusive(); ++n) {
        try {
          (void)p->type_record(pdb::RecordNumber::type(n))->str();
        } catch (const pdb::PdbRuntimeError& e) {
          ++thrown[e.type];
        }
      }
      (void)pdb::DebugInfo::parse(*p);
    } catch (const pdb::PdbRuntimeError& e) {
      ++thrown[e.type];
    } catch (const pdb::PdbError&) {
    } catch (const IoError&) {
    }
  }
  CHECK(thrown["StackOverflowError"] > 0);
  CHECK(thrown["StringIndexOutOfBoundsException"] > 0);
}

TEST_CASE("what the Function ID fuzzer found reads without harm") {
  // tests/fuzz/regressions/fid_fuzz: every function looked up by its full hash. The index is
  // walked as Java walks it, a key out of order and all; a walk that comes round again (Java's
  // never ends) is refused.
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "fid_fuzz")) {
    INFO(file.path().string());
    auto db = fid::Database::open(file.path(), true);
    REQUIRE(db);
    const auto functions = (*db)->functions();
    REQUIRE(functions);
    std::set<std::int64_t> refused;
    for (const fid::FunctionRecord& f : *functions) {
      const auto same = (*db)->functions_by_full_hash(f.hash.full_hash);
      if (same) continue;
      CHECK(same.error().message.find("the leaves' next links go round") != std::string::npos);
      refused.insert(f.hash.full_hash);
    }
    // Where the first leaf's next link is itself, the hash whose entries run on past that leaf.
    CHECK(refused.size() == (file.path().filename() == "index-leaf-next-is-itself" ? 1U : 0U));
  }
}

#include <map>

#include "geryon/formats/objc/objc.hh"

namespace {

/// Program memory for the Objective-C readers: initialized bytes from `base`, then an
/// uninitialized stretch that's in memory but can't be read.
struct ObjcMemory final : objc::Memory {
  std::uint64_t base = 0x1000;
  std::vector<std::uint8_t> data = std::vector<std::uint8_t>(0x1000, 0);
  std::uint64_t uninitialized = 0x100;
  bool little = true;

  void put(std::uint64_t at, std::uint64_t v, int size) {
    for (int i = 0; i < size; ++i) data.at(at - base + static_cast<std::size_t>(little ? i : size - 1 - i)) = static_cast<std::uint8_t>(v >> (8 * i));
  }
  void put_string(std::uint64_t at, std::string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) data.at(at - base + i) = static_cast<std::uint8_t>(s[i]);
    data.at(at - base + s.size()) = 0;
  }
  [[nodiscard]] bool contains(std::uint64_t offset) const override { return offset >= base && offset - base < data.size() + uninitialized; }
  [[nodiscard]] std::vector<std::uint8_t> bytes(std::uint64_t offset, std::size_t length) const override {
    if (offset < base || offset - base >= data.size()) throw IoError("Unable to read bytes at " + std::to_string(offset));
    const std::size_t at = static_cast<std::size_t>(offset - base);
    return {data.begin() + static_cast<std::ptrdiff_t>(at), data.begin() + static_cast<std::ptrdiff_t>(std::min(at + length, data.size()))};
  }
  [[nodiscard]] std::optional<std::uint64_t> max_offset() const override { return base + data.size() + uninitialized - 1; }
};

}  // namespace

TEST_CASE("Objective-C 2: a class, its metaclass and lists, as Objc2TypeMetadata parses them") {
  ObjcMemory m;
  // __objc_classlist: class A, whose metaclass is its own isa's isa.
  m.put(0x1000, 0x1100, 8);
  m.put(0x1100, 0x1128, 8);           // isa: the metaclass
  m.put(0x1120, 0x1200 | 1, 8);       // data, a FAST_DATA_MASK bit set
  m.put(0x1128, 0x1128, 8);           // the metaclass's isa: itself
  m.put(0x1130, 0x1100, 8);           // and its superclass: A
  m.put(0x1148, 0x1300, 8);
  // class_ro_t: three longs, then the name, methods, protocols, ivars, layout and properties.
  m.put(0x1218, 0x1400, 8);
  m.put(0x1220, 0x1500, 8);
  m.put(0x1230, 0x1600, 8);
  m.put(0x1240, 0x1700, 8);
  m.put(0x1318, 0x1400, 8);
  m.put_string(0x1400, "A");
  m.put_string(0x1410, "go");
  m.put_string(0x1420, "v16@0:8");
  m.put_string(0x1430, "x");
  m.put_string(0x1440, "i");
  m.put_string(0x1450, "Ti");
  m.put(0x1500, 24, 4);
  m.put(0x1504, 1, 4);
  m.put(0x1508, 0x1410, 8);
  m.put(0x1510, 0x1420, 8);
  m.put(0x1518, 0x2000, 8);
  m.put(0x1600, 32, 4);
  m.put(0x1604, 1, 4);
  m.put(0x1608, 0x1800, 8);
  m.put(0x1610, 0x1430, 8);
  m.put(0x1618, 0x1440, 8);
  m.put(0x1620, 2, 4);
  m.put(0x1624, 4, 4);
  m.put(0x1700, 16, 4);
  m.put(0x1704, 1, 4);
  m.put(0x1708, 0x1430, 8);
  m.put(0x1710, 0x1450, 8);
  m.put(0x1900, 0, 4);
  m.put(0x1904, 0x40, 4);
  m.put(0x1910, 0x3000, 8);  // a message ref: its imp and selector
  m.put(0x1918, 0x1410, 8);
  const std::vector<objc::Block> blocks = {{"__objc_classlist", 0x1000, 8}, {"__objc_data", 0x1100, 0x50},  {"__objc_const", 0x1200, 0x200},
                                           {"__objc_imageinfo", 0x1900, 8}, {"__objc_msgrefs", 0x1910, 16}, {"__objc_selrefs", 0x1920, 16}};
  const objc::Objc2 md = objc::parse_objc2(m, true, 8, blocks);
  REQUIRE(md.classes.size() == 1);
  const objc::Class& a = *md.classes[0];
  CHECK(a.base == 0x1100);
  REQUIRE(a.isa != nullptr);
  CHECK(a.isa->isa == a.isa);
  CHECK(a.isa->superclass == &a);
  REQUIRE(a.data);
  CHECK(a.data->base == 0x1200);
  CHECK(a.data->name == "A");
  REQUIRE(a.data->base_methods);
  REQUIRE(a.data->base_methods->methods.size() == 1);
  CHECK(a.data->base_methods->methods[0].name == "go");
  CHECK(a.data->base_methods->methods[0].types == "v16@0:8");
  CHECK(a.data->base_methods->methods[0].imp.imp == 0x2000);
  CHECK(a.data->base_methods->methods[0].type == objc::MethodType::Instance);
  REQUIRE(a.data->ivars);
  CHECK(a.data->ivars->ivars[0].offset == 0x1800);
  CHECK(a.data->ivars->ivars[0].name == "x");
  CHECK(a.data->ivars->ivars[0].size == 4);
  REQUIRE(a.data->base_properties);
  CHECK(a.data->base_properties->properties[0].attributes == "Ti");
  REQUIRE(a.isa->data);
  CHECK(a.isa->data->name == "A");
  CHECK_FALSE(a.isa->data->base_methods);
  REQUIRE(md.image_infos.size() == 1);
  CHECK(md.image_infos[0].flags == 0x40);
  REQUIRE(md.message_refs.size() == 1);
  CHECK(md.message_refs[0].implementation == 0x3000);
  CHECK(md.message_refs[0].selector == "go");
  // The references: the selector refs, then each class list entry.
  CHECK(md.refs == std::vector<std::uint64_t>{0x1920, 0x1928, 0x1000});
  CHECK(md.log.empty());
}

TEST_CASE("Objective-C 2: small methods, relative to their fields") {
  ObjcMemory m;
  m.put(0x1000, 0x1100, 8);
  m.put(0x1120, 0x1200, 8);
  m.put(0x1220, 0x1500, 8);  // class_ro_t's baseMethods
  m.put(0x1500, 0x8000000c, 4);
  m.put(0x1504, 1, 4);
  m.put(0x1508, 0x1600 - 0x1508, 4);     // name: to a selector ref
  m.put(0x150c, 0x1420 - 0x150c, 4);     // types: from the second field
  m.put(0x1510, static_cast<std::uint32_t>(-0x10), 4);  // imp: back from the third
  m.put(0x1600, 0x1410, 8);
  m.put_string(0x1410, "go");
  m.put_string(0x1420, "v16@0:8");
  const objc::Objc2 md = objc::parse_objc2(m, true, 8, {{"__objc_classlist", 0x1000, 8}});
  REQUIRE(md.classes.size() == 1);
  REQUIRE(md.classes[0]->data);
  REQUIRE(md.classes[0]->data->base_methods);
  const objc::MethodList& l = *md.classes[0]->data->base_methods;
  CHECK(l.small());
  REQUIRE(l.methods.size() == 1);
  CHECK(l.methods[0].name == "go");
  CHECK(l.methods[0].types == "v16@0:8");
  CHECK(l.methods[0].imp.small);
  CHECK(l.methods[0].imp.imp == 0x1510 - 0x10);
}

TEST_CASE("Objective-C 2: what can't be read ends what Java's catches end") {
  ObjcMemory m;
  // A class in uninitialized memory: read, with nothing in it.
  m.put(0x1000, 0x2000, 8);
  // A category whose name runs into what can't be read: the category list's IOException.
  m.put(0x1008, 0x1100, 8);
  m.put(0x1100, 0x1ff8, 8);
  for (std::uint64_t a = 0x1ff8; a < 0x2000; ++a) m.data.at(a - m.base) = 'z';
  const objc::Objc2 md = objc::parse_objc2(m, true, 8, {{"__objc_classlist", 0x1000, 8}, {"__objc_catlist", 0x1008, 8}});
  REQUIRE(md.classes.size() == 1);
  CHECK(md.classes[0]->base == 0x2000);
  CHECK(md.classes[0]->isa == nullptr);
  CHECK_FALSE(md.classes[0]->cache);
  CHECK_FALSE(md.classes[0]->data);
  CHECK(md.categories.empty());
  REQUIRE(md.log.size() == 1);
  CHECK(md.log[0].starts_with("Objc2TypeMetadata> Failed to parse Objective-C categeory from section '__objc_catlist': "));
  // An image info that can't be read isn't caught.
  CHECK_THROWS_AS((void)objc::parse_objc2(m, true, 8, {{"__objc_imageinfo", 0x2000, 8}}), IoError);
}

TEST_CASE("Objective-C 2: a protocol list holding itself is Java's StackOverflowError") {
  ObjcMemory m;
  m.put(0x1000, 0x1100, 8);  // __objc_protolist: one protocol
  m.put(0x1110, 0x1200, 8);  // its protocols
  m.put(0x1200, 1, 8);       // a list of one: the same protocol
  m.put(0x1208, 0x1100, 8);
  CHECK_THROWS_AS((void)objc::parse_objc2(m, true, 8, {{"__objc_protolist", 0x1000, 8}}), objc::StackOverflow);
}

TEST_CASE("Objective-C 1: a module, its symbol table, class and metaclass, as Objc1TypeMetadata parses them") {
  ObjcMemory m;
  // __module_info: version, size, name, symtab.
  m.put(0x1000, 7, 4);
  m.put(0x1004, 16, 4);
  m.put(0x1008, 0x1400, 4);
  m.put(0x100c, 0x1100, 4);
  // objc_symtab: one class, no categories.
  m.put(0x1108, 1, 2);
  m.put(0x110c, 0x1200, 4);
  // objc_class: isa, super_class, name, version, info, size, ivars, methods, cache, protocols.
  m.put(0x1200, 0x1300, 4);
  m.put(0x1208, 0x1400, 4);
  m.put(0x121c, 0x1500, 4);
  m.put(0x1300, 0x1410, 4);  // the metaclass's isa: a name
  m.put(0x1308, 0x1400, 4);
  m.put(0x1500, 0, 4);  // a method list with no obsolete one
  m.put(0x1504, 1, 4);
  m.put(0x1508, 0x1420, 4);
  m.put(0x150c, 0x1430, 4);
  m.put(0x1510, 0x2000, 4);
  m.put_string(0x1400, "Thing");
  m.put_string(0x1410, "Root");
  m.put_string(0x1420, "count");
  m.put_string(0x1430, "i8@0:4");
  const objc::v1::Objc1 md = objc::v1::parse_objc1(m, true, 4, false, {{"__module_info", 0x1000, 16}});
  REQUIRE(md.modules.size() == 1);
  const objc::v1::Module& mod = md.modules[0];
  CHECK(mod.version == 7);
  CHECK(mod.name == "Thing");
  REQUIRE(mod.symbol_table);
  REQUIRE(mod.symbol_table->classes.size() == 1);
  const objc::v1::Class& c = mod.symbol_table->classes[0];
  CHECK(c.name == "Thing");
  CHECK(c.isa.base == 0x1300);
  CHECK(c.isa.isa == "Root");
  CHECK(c.isa.name == "Thing");
  CHECK(c.variable_list.base == 0);
  CHECK(c.method_list.base == 0x1500);
  REQUIRE(c.method_list.obsolete);
  CHECK(c.method_list.obsolete->base == 0);
  REQUIRE(c.method_list.methods.size() == 1);
  CHECK(c.method_list.methods[0].name == "count");
  CHECK(c.method_list.methods[0].signature == "i8@0:4");
  CHECK(c.method_list.methods[0].address == 0x2000);
  CHECK(md.log.empty());
}

#include "geryon/formats/sarif.hh"

TEST_CASE("a SARIF log reads its runs' rules and results: messages by id, locations, code flows, properties") {
  namespace sarif = geryon::formats::sarif;
  const std::string log = R"({
    "version": "2.1.0",
    "runs": [{
      "tool": {"driver": {"name": "analyzer", "version": "1.2",
        "rules": [{"id": "R1", "shortDescription": {"text": "short"}, "help": {"text": "do this"},
                   "messageStrings": {"m": {"text": "{0} leaks at {1}"}}, "defaultConfiguration": {"level": "error"}}]}},
      "artifacts": [{"location": {"uri": "src/a.c"}, "sourceLanguage": "c"}],
      "addresses": [{"absoluteAddress": 4096, "fullyQualifiedName": "ram"}, {"offsetFromParent": 16, "parentIndex": 0}],
      "logicalLocations": [{"name": "main", "kind": "function"}],
      "results": [
        {"ruleId": "R1", "message": {"id": "m", "arguments": ["buf", "line 3"]},
         "locations": [{"physicalLocation": {"artifactLocation": {"index": 0}, "region": {"startLine": 3, "endLine": 4, "snippet": {"text": "x"}}},
                        "logicalLocations": [{"index": 0}]}],
         "codeFlows": [{"threadFlows": [{"locations": [{"location": {"message": {"text": "here"}, "physicalLocation": {"address": {"index": 1}}},
                                                         "nestingLevel": 1, "kinds": ["acquire"]}]}]}],
         "properties": {"listing/comment": "hi", "viewer/table/x": 3},
         "partialFingerprints": {"a": "f00"}},
        {"ruleIndex": 0, "level": "note", "kind": "review", "message": {"text": "plain"},
         "locations": [{"physicalLocation": {"address": {"absoluteAddress": 8192, "length": 4, "fullyQualifiedName": "OTHER"}}}]},
        7
      ]}]})";
  auto read = sarif::read(log);
  REQUIRE(read);
  REQUIRE(read->runs.size() == 1);
  const sarif::Run& run = read->runs[0];
  CHECK(run.tool == "analyzer");
  CHECK(run.tool_version == "1.2");
  REQUIRE(run.rules.size() == 1);
  CHECK(run.rules[0].help == "do this");
  REQUIRE(run.results.size() == 2);
  CHECK(read->warnings.size() == 1);  // the 7
  const sarif::Result& r = run.results[0];
  CHECK(r.message == "buf leaks at line 3");
  CHECK(sarif::level_of(run, r) == "error");  // the rule's default
  REQUIRE(r.locations.size() == 1);
  CHECK(r.locations[0].artifact->index == 0);
  CHECK(r.locations[0].region->start_line == 3);
  CHECK(r.locations[0].region->snippet == "x");
  CHECK(r.locations[0].logical[0].index == 0);
  REQUIRE(r.code_flows.size() == 1);
  REQUIRE(r.code_flows[0].threads.size() == 1);
  const sarif::FlowStep& step = r.code_flows[0].threads[0][0];
  CHECK(step.location.message == "here");
  CHECK(step.location.address->index == 1);
  CHECK(step.nesting_level == 1);
  CHECK(step.kinds == std::vector<std::string>{"acquire"});
  REQUIRE(r.properties.size() == 2);
  CHECK(r.fingerprint == "f00");
  const sarif::Result& n = run.results[1];
  CHECK(sarif::level_of(run, n) == "note");
  CHECK(run.rule_of(n) == &run.rules[0]);
  CHECK(n.locations[0].address->length == 4);
  CHECK(n.locations[0].address->fully_qualified_name == "OTHER");
  CHECK(run.addresses[1].parent_index == 0);
  // What isn't a log, or nests too deep, is refused.
  CHECK_FALSE(sarif::read("{\"version\": \"2.1.0\"}"));
  CHECK_FALSE(sarif::read("not json"));
  CHECK(sarif::read(std::string(200, '[') + std::string(200, ']')).error().message == "the log nests deeper than 64 levels");
}
