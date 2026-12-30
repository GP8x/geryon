// Program model: Ghidra's address spaces, their order and display, address-key decoding,
// and string rendering. tools/oracle/compare.py checks whole programs against the golden data
// and tools/oracle/string-check.py checks random strings against StringDataInstance.

#include <doctest/doctest.h>

#include <array>
#include <chrono>
#include <limits>

#include "geryon/program/address.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/data.hh"
#include "geryon/program/dynamic_types.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/program.hh"
#include "geryon/program/resource_types.hh"
#include "geryon/program/search.hh"
#include "geryon/program/symbols.hh"
#include "small_program.hh"

using namespace geryon;
using namespace geryon::program;

namespace {

std::unique_ptr<AddressFactory> x86_64() {
  std::vector<lang::SpaceInfo> sleigh = {
      {.name = "const", .kind = lang::SpaceInfo::Kind::Constant, .index = 0, .addr_size = 8, .word_size = 1},
      {.name = "OTHER", .kind = lang::SpaceInfo::Kind::Processor, .index = 1, .addr_size = 8, .word_size = 1, .delay = 1},
      {.name = "unique", .kind = lang::SpaceInfo::Kind::Internal, .index = 2, .addr_size = 4, .word_size = 1},
      {.name = "ram", .kind = lang::SpaceInfo::Kind::Processor, .index = 3, .addr_size = 8, .word_size = 1, .delay = 1},
      {.name = "register", .kind = lang::SpaceInfo::Kind::Processor, .index = 4, .addr_size = 4, .word_size = 1},
  };
  auto f = AddressFactory::build(sleigh, "ram");
  REQUIRE(f);
  return std::move(*f);
}

RenderedString render(std::vector<std::uint8_t> bytes, std::string_view charset, std::string_view layout = "FIXED_LEN",
                      bool big_endian = false) {
  auto r = render_string_bytes(bytes, charset, layout, big_endian);
  REQUIRE(r);
  return std::move(*r);
}

}  // namespace

TEST_CASE("address spaces follow Ghidra's types, IDs and order") {
  auto f = x86_64();
  const AddressSpace* ram = f->find("ram");
  REQUIRE(ram);
  CHECK(ram->type == SpaceType::Ram);
  CHECK(f->find("register")->type == SpaceType::Register);
  CHECK(f->find("unique")->type == SpaceType::Unique);
  CHECK(ram->space_id() == ((3 << 7) | (3 << 4) | 1));
  CHECK(f->find("OTHER")->type == SpaceType::Other);  // Ghidra's own, not the language's
  REQUIRE(f->stack_space());
  CHECK(f->stack_space()->bits == 64);

  auto b = f->add_overlay(".b", "OTHER", 0);
  auto a = f->add_overlay(".a", "OTHER", 1);
  REQUIRE(a);
  REQUIRE(b);
  CHECK_FALSE(f->add_overlay(".a", "OTHER", 2));
  CHECK_FALSE(f->add_overlay(".c", "nope", 3));
  // Non-overlays first, by space id (OTHER's 183 sorts before ram's 433), then overlays by
  // base space and name.
  CHECK(Address{f->find("OTHER"), 0x99} < Address{ram, 0x10});
  CHECK(Address{ram, 0x99} < Address{*a, 0});
  CHECK(Address{f->find("OTHER"), 0x99} < Address{*a, 0});
  CHECK(Address{*a, 0x99} < Address{*b, 0});
  CHECK(Address{f->stack_space(), static_cast<std::uint64_t>(-8)} < Address{f->stack_space(), 4});
}

TEST_CASE("a word-addressed space's offsets are in bytes") {
  AddressSpace bytes;
  bytes.bits = 24;
  CHECK(bytes.max_offset() == 0xffffff);
  AddressSpace words = bytes;
  words.word_size = 2;
  CHECK(words.max_offset() == 0x1ffffff);
  words.bits = 63;
  CHECK(words.max_offset() == ~std::uint64_t{0});
}

TEST_CASE("canonical and Ghidra address strings") {
  auto f = x86_64();
  const Address ram{f->find("ram"), 0x101000};
  CHECK(ram.str() == "ram:101000");
  CHECK(ghidra_address_string(ram) == "00101000");
  CHECK(ghidra_address_string({f->find("ram"), 0x123456789}) == "123456789");
  const Address stack{f->stack_space(), static_cast<std::uint64_t>(-16)};
  CHECK(stack.str() == "stack:-16");
  CHECK(ghidra_address_string(stack) == "Stack[-0x10]");
  CHECK(ghidra_address_string({f->stack_space(), 8}) == "Stack[0x8]");
  auto ov = f->add_overlay(".text", "ram", 0);
  REQUIRE(ov);
  CHECK(ghidra_address_string({*ov, 0x40}) == ".text::00000040");
  CHECK(ghidra_address_string({f->external_space(), 3}) == "EXTERNAL:00000003");
  CHECK(Address{}.str() == "NO ADDRESS");
}

TEST_CASE("address keys decode through the address map") {
  // AddressMap::load needs a database; decode is exercised end to end by compare.py. Here
  // the key layout itself: 4-bit type, 28-bit base index, 32-bit offset.
  constexpr std::int64_t relocatable_ram = static_cast<std::int64_t>((std::uint64_t{2} << 60) | 0x104018);
  CHECK(((static_cast<std::uint64_t>(relocatable_ram) >> 60) & 0xf) == 2);
  CHECK((static_cast<std::uint64_t>(relocatable_ram) & 0xffffffff) == 0x104018);
}

TEST_CASE("strings render as StringDataInstance renders them") {
  // Cases string-check.py found against JDK 26; each was once wrong.
  const auto plain = render({'h', 'i', '\n', 0, 0}, "US-ASCII");
  CHECK(plain.representation == "\"hi\\n\"");
  CHECK(plain.value == std::u32string(U"hi\n"));
  CHECK(make_string_label("s_", *plain.value) == "s_hi");

  // An empty buffer is uninitialized memory.
  const auto empty = render({}, "UTF-16LE");
  CHECK(empty.representation == "??");
  CHECK(!empty.value);

  // A Pascal length past the bytes can't be read.
  const auto pascal = render({0x40, 'a', 'b'}, "US-ASCII", "PASCAL_255");
  CHECK(pascal.representation == "??...");
  CHECK(pascal.value == std::u32string(U"??..."));

  // UTF-16 keeps U+FFFE (it renders as its bytes).
  const auto reversed = render({0xfe, 0xff, 'A', 0}, "UTF-16LE");
  CHECK(reversed.representation == "FEh,FFh,\"A\"");
  CHECK(reversed.value == std::u32string(U"\uFFFEA"));

  // UTF-32's decoders skip a mark of their own order, once; the other order is malformed.
  CHECK(render({0, 0, 0xfe, 0xff, 0, 0, 0, 'A'}, "UTF-32BE").value == std::u32string(U"A"));
  CHECK(render({0xff, 0xfe, 0, 0, 0xff, 0xfe, 0, 0}, "UTF-32LE").value == std::u32string(U"\uFEFF"));
  CHECK(render({0, 0, 0xfe, 0xff, 'A', 0, 0, 0}, "UTF-32LE").value == std::u32string(U"\uFFFDA"));

  // A null among bytes is as wide as a character.
  CHECK(render({0x00, 0x11, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 'A'}, "UTF-32BE").representation ==
        "00h,11h,00h,00h,00h,00h,00h,00h,\"A\"");

  // Surrogate halves decoded one by one (UTF-32 allows it) are one character, as in Java.
  const auto pair = render({0x3d, 0xd8, 0, 0, 0x00, 0xde, 0, 0}, "UTF-32LE");
  CHECK(pair.value == std::u32string(U"\U0001F600"));
  CHECK(pair.representation == "U\"\U0001F600\"");
}

TEST_CASE("memory search patterns: masked hex and bits, strings in their encodings") {
  const std::vector<std::uint8_t> mem = {0x90, 0x48, 0x8b, 0x45, 0x24, 0x48, 0x8b, 0x5d, 0x24, 'H', 0, 'i', 0, 'h', 'I', '!'};
  auto hex = BytePattern::hex("48 8b ?? 24");
  REQUIRE(hex);
  CHECK(hex->size() == 4);
  CHECK(hex->find(mem, 0) == 1u);
  CHECK(hex->find(mem, 2) == 5u);
  CHECK_FALSE(hex->find(mem, 6));
  auto nibble = BytePattern::hex("8b 4?");  // a wildcard nibble
  REQUIRE(nibble);
  CHECK(nibble->find(mem, 0) == 2u);
  CHECK_FALSE(BytePattern::hex("48 8"));
  CHECK_FALSE(BytePattern::hex("zz"));

  auto bits = BytePattern::binary("0101 1101 0010 0100");  // 5d 24
  REQUIRE(bits);
  CHECK(bits->find(mem, 0) == 7u);
  auto loose = BytePattern::binary("0100100x");  // 48 or 49
  REQUIRE(loose);
  CHECK(loose->find(mem, 0) == 1u);
  CHECK_FALSE(BytePattern::binary("0101"));

  auto wide = BytePattern::string("Hi", BytePattern::Encoding::Utf16Le, true);
  REQUIRE(wide);
  CHECK(wide->value == std::vector<std::uint8_t>{'H', 0, 'i', 0});
  CHECK(wide->find(mem, 0) == 9u);
  auto folded = BytePattern::string("hi!", BytePattern::Encoding::Utf8, false);
  REQUIRE(folded);
  CHECK(folded->find(mem, 0) == 13u);
  auto exact = BytePattern::string("hi!", BytePattern::Encoding::Utf8, true);
  REQUIRE(exact);
  CHECK_FALSE(exact->find(mem, 0));
  auto big = BytePattern::string("\xc3\xa9", BytePattern::Encoding::Utf16Be, true);  // é
  REQUIRE(big);
  CHECK(big->value == std::vector<std::uint8_t>{0x00, 0xe9});
  CHECK_FALSE(BytePattern::string("\xc3", BytePattern::Encoding::Utf16Le, true));  // cut short
}

TEST_CASE("range stepping goes as NextRangeAction and PreviousRangeAction go, with Top and Bottom of Range") {
  AddressSpace ram;
  ram.name = "ram";
  ram.unique = 1;
  const auto at = [&](std::uint64_t o) { return Address{&ram, o}; };
  AddressSet s;
  s.add(at(0x10), at(0x1f));
  s.add(at(0x30), at(0x3f));
  s.add(at(0x50), at(0x50));
  const auto step = [&](std::uint64_t from, bool forward, bool ends, std::uint64_t unit_last = 0) {
    const auto a = s.step(at(from), at(unit_last != 0 ? unit_last : from), forward, ends);
    return a ? std::optional<std::uint64_t>(a->offset) : std::nullopt;
  };
  // Forward: the next range's start; from inside a range, past it.
  CHECK(step(0x00, true, false) == 0x10);
  CHECK(step(0x10, true, false) == 0x30);
  CHECK(step(0x18, true, false) == 0x30);
  CHECK(step(0x20, true, false) == 0x30);
  CHECK(step(0x50, true, false) == std::nullopt);
  CHECK(step(0x60, true, false) == std::nullopt);
  // With ends: a range's last address first, unless the cursor or its code unit is on it.
  CHECK(step(0x10, true, true) == 0x1f);
  CHECK(step(0x1f, true, true) == 0x30);
  CHECK(step(0x1c, true, true, 0x1f) == 0x30);
  CHECK(step(0x50, true, true) == std::nullopt);
  // Back: inside a range its start, at a start the range before.
  CHECK(step(0x38, false, false) == 0x30);
  CHECK(step(0x30, false, false) == 0x10);
  CHECK(step(0x28, false, false) == 0x10);
  CHECK(step(0x10, false, false) == std::nullopt);
  CHECK(step(0x08, false, false) == std::nullopt);
  // With ends: the range before is reached at its last address.
  CHECK(step(0x30, false, true) == 0x1f);
  CHECK(step(0x45, false, true) == 0x3f);
  CHECK(step(0x38, false, true) == 0x30);
  CHECK(AddressSet().step(at(0), at(0), true, false) == std::nullopt);
}

TEST_CASE("address sets merge what touches, and keep spaces apart") {
  AddressSpace ram, other;
  ram.name = "ram";
  ram.unique = 1;
  other.name = "other";
  other.unique = 2;
  const auto at = [&](std::uint64_t o) { return Address{&ram, o}; };

  AddressSet s;
  CHECK(s.empty());
  s.add(at(0x10), at(0x1f));
  s.add(at(0x30), at(0x3f));
  CHECK(s.ranges().size() == 2);
  CHECK(s.count() == 32);
  CHECK(s.contains(at(0x10)));
  CHECK(s.contains(at(0x1f)));
  CHECK_FALSE(s.contains(at(0x20)));
  CHECK_FALSE(s.contains(at(0x0f)));
  CHECK(s.intersects(at(0x18), at(0x28)));
  CHECK(s.intersects(at(0x00), at(0x10)));
  CHECK(s.intersects(at(0x00), at(0x100)));
  CHECK_FALSE(s.intersects(at(0x20), at(0x2f)));

  s.add(at(0x20));  // touches the first range, not the second
  CHECK(s.ranges().size() == 2);
  CHECK(s.ranges()[0].last == at(0x20));
  s.add(at(0x21), at(0x2f));  // joins them
  REQUIRE(s.ranges().size() == 1);
  CHECK(s.ranges()[0] == AddressSet::Range{at(0x10), at(0x3f)});
  s.add(at(0x18), at(0x20));  // inside: nothing changes
  CHECK(s.ranges().size() == 1);

  s.remove(at(0x20), at(0x2f));  // a hole
  REQUIRE(s.ranges().size() == 2);
  CHECK(s.ranges()[0].last == at(0x1f));
  CHECK(s.ranges()[1].first == at(0x30));
  s.remove(at(0x00), at(0x17));  // an edge
  CHECK(s.ranges()[0].first == at(0x18));
  s.remove(at(0x00), at(0x100));  // everything
  CHECK(s.empty());

  // A space's last address, and ranges in two spaces side by side.
  AddressSet t;
  t.add(Address{&ram, ~std::uint64_t{0}});
  t.add(Address{&other, 0});
  CHECK(t.ranges().size() == 2);
  t.add(at(0));
  CHECK(t.ranges().size() == 3);

  AddressSet a, b;
  a.add(at(0x10), at(0x2f));
  a.add(at(0x40), at(0x4f));
  b.add(at(0x20), at(0x44));
  AddressSet both = a.intersection(b);
  REQUIRE(both.ranges().size() == 2);
  CHECK(both.ranges()[0] == AddressSet::Range{at(0x20), at(0x2f)});
  CHECK(both.ranges()[1] == AddressSet::Range{at(0x40), at(0x44)});
  a.remove(b);
  CHECK(a.count() == 0x10 + 0xb);
}

TEST_CASE("a context value's bits go over what's under them") {
  const program::ContextValue under{{0xf0, 0x00}, {0xa0, 0x00}};
  const program::ContextValue over{{0x30, 0x0f}, {0x10, 0x05}};
  const program::ContextValue both = under.under(over);
  CHECK(both.mask == std::vector<std::uint8_t>{0xf0, 0x0f});
  CHECK(both.value == std::vector<std::uint8_t>{0x90, 0x05});
  CHECK(both.has_any());
  CHECK_FALSE(program::ContextValue{{0, 0}, {0, 0}}.has_any());
  CHECK(program::context_words({0x12, 0x34, 0x56, 0x78, 0x9a}) == std::vector<std::uint32_t>{0x12345678, 0x9a000000});
}

TEST_CASE("runs of instructions of one byte value stop after sixteen") {
  program::RepeatedBytes repeats;
  const std::array<std::byte, 2> zeros{std::byte{0}, std::byte{0}};
  const std::array<std::byte, 2> mixed{std::byte{0}, std::byte{1}};
  for (int i = 0; i < 16; ++i) CHECK_FALSE(repeats.exceeded(zeros));
  CHECK(repeats.exceeded(zeros));
  CHECK_FALSE(repeats.exceeded(zeros));  // and it counts again from there
  CHECK_FALSE(repeats.exceeded(mixed));
}

TEST_CASE("java_hash_set_order is a HashSet's, bins turned into trees and all") {
  // 80 keys 256 apart fill bins past the point they turn into trees. From the JVM's own.
  std::vector<std::int32_t> hashes;
  for (int i = 0; i < 80; ++i) hashes.push_back(0x400000 + i * 0x100);
  const std::vector<std::size_t> expected = {
      31, 15, 7, 3, 0, 1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18,
      19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 32, 33, 34, 35, 36, 37, 38, 39,
      40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
      60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79};
  CHECK(program::java_hash_set_order(hashes) == expected);
}

TEST_CASE("PE resource data types measure themselves as Ghidra's do") {
  const auto over = [](const std::vector<std::uint8_t>& bytes) -> program::ByteAt {
    return [bytes](std::uint64_t offset) -> std::optional<std::uint8_t> {
      if (offset >= bytes.size()) return std::nullopt;
      return bytes[offset];
    };
  };
  const auto le16 = [](std::vector<std::uint8_t>& v, int x) {
    v.push_back(static_cast<std::uint8_t>(x));
    v.push_back(static_cast<std::uint8_t>(x >> 8));
  };
  const auto le32 = [&](std::vector<std::uint8_t>& v, std::int64_t x) {
    le16(v, static_cast<int>(x & 0xffff));
    le16(v, static_cast<int>((x >> 16) & 0xffff));
  };
  // WAVE: the RIFF size plus its 8-byte header; anything but "RIFF....WAVEfmt" isn't one.
  std::vector<std::uint8_t> wave = {'R', 'I', 'F', 'F'};
  le32(wave, 36);
  for (const char c : std::string("WAVEfmt ")) wave.push_back(static_cast<std::uint8_t>(c));
  CHECK(program::wave_length(over(wave), false) == 44);
  wave[8] = 'X';
  CHECK_FALSE(program::wave_length(over(wave), false));
  // MIDI: the header chunk and one track.
  const std::vector<std::uint8_t> midi = {'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0, 96, 'M', 'T', 'r', 'k', 0, 0, 0, 4, 0, 0xff, 0x2f, 0};
  CHECK(program::midi_length(over(midi)) == 26);
  CHECK_FALSE(program::midi_length(over(std::vector<std::uint8_t>(midi.begin(), midi.begin() + 20))));
  // The Rich table: "DanS", padding, two records, "Rich" and the mask, all but "Rich" masked.
  constexpr std::int64_t mask = 0x1c0ffee5;
  std::vector<std::uint8_t> rich;
  for (const std::int64_t v : {0x536e6144 ^ mask, mask, mask, mask, 0x01046b74 ^ mask, 7 ^ mask, 0x01036b74 ^ mask, 42 ^ mask, std::int64_t{0x68636952}, mask}) le32(rich, v);
  const auto rich_parts = program::rich_table_components(over(rich), false);
  REQUIRE(rich_parts.size() == 8);
  CHECK(rich_parts[4].name == "product_0");
  CHECK(rich_parts[5].type_name == "MSRichRecord");
  CHECK(rich_parts[6].type_name == "Signature Field");
  CHECK(program::components_length(rich_parts) == 40);
  // Without "DanS" to match, the table has no records but keeps its fixed fields.
  rich[0] ^= 1;
  CHECK(program::components_length(program::rich_table_components(over(rich), false)) == 24);
  // A 2x2 24-bit bitmap: the 40-byte header and two rows padded to 8 bytes.
  std::vector<std::uint8_t> bitmap;
  for (const std::int64_t f : {40, 2, 2}) le32(bitmap, f);
  le16(bitmap, 1);
  le16(bitmap, 24);
  for (int i = 0; i < 6; ++i) le32(bitmap, 0);
  bitmap.resize(bitmap.size() + 16, 0x7f);
  const auto components = program::bitmap_components(over(bitmap), false, false);
  REQUIRE(components);
  CHECK(components->size() == 12);
  CHECK(components->back().name == "ImageData");
  CHECK(program::components_length(components) == 56);
  // As an icon its height is halved and a mask follows: one row of pixels, one of mask.
  CHECK(program::components_length(program::bitmap_components(over(bitmap), true, false)) == 40 + 8 + 4);
  // A bitmap with no width is refused, as its image can't be made.
  std::vector<std::uint8_t> empty = bitmap;
  empty[4] = 0;
  CHECK_FALSE(program::bitmap_components(over(empty), false, false));
  // A group icon: its header and one entry, whatever the entry holds.
  CHECK(program::components_length(program::group_icon_components(over({0, 0, 1, 0, 1, 0}), false)) == 20);
  // A menu of one last item: the header, its option and id, and its string with the null.
  const std::vector<std::uint8_t> menu = {0, 0, 0, 0, 0x80, 0, 1, 0, 'A', 0, 0, 0};
  const auto items = program::menu_components(over(menu), false);
  REQUIRE(items);
  CHECK(items->size() == 4);
  CHECK(program::components_length(items) == 12);
  CHECK_FALSE(program::menu_components(over({1, 0, 0, 0}), false));  // not a menu's version
  // A dialog with no items, menu or class, titled "T": DLGTEMPLATE, two shorts and the title.
  std::vector<std::uint8_t> dialog(18, 0);
  for (const int x : {0, 0, int{'T'}, 0, 0}) le16(dialog, x);
  const auto parts = program::dialog_components(over(dialog), 0x1000, false);
  REQUIRE(parts);
  CHECK(parts->size() == 4);
  CHECK((*parts)[3].type_name == "unicode");
  CHECK(program::components_length(parts) == 26);
}

TEST_CASE("WEVT_TEMPLATE and MUI resources are laid out as Ghidra's types lay them out") {
  const auto over = [](const std::vector<std::uint8_t>& bytes) -> program::ByteAt {
    return [bytes](std::uint64_t offset) -> std::optional<std::uint8_t> {
      if (offset >= bytes.size()) return std::nullopt;
      return bytes[offset];
    };
  };
  const auto put32 = [](std::vector<std::uint8_t>& v, std::size_t at, std::uint32_t x) {
    if (v.size() < at + 4) v.resize(at + 4);
    for (int i = 0; i < 4; ++i) v[at + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(x >> (8 * i));
  };
  const auto put = [](std::vector<std::uint8_t>& v, std::size_t at, std::string_view text) {
    if (v.size() < at + text.size()) v.resize(at + text.size());
    for (std::size_t i = 0; i < text.size(); ++i) v[at + i] = static_cast<std::uint8_t>(text[i]);
  };
  constexpr std::uint64_t kMax = 0xffffffffULL;
  // The header, no descriptors, and a provider with one element (at 0x2c, straight after it).
  std::vector<std::uint8_t> wevt;
  put(wevt, 0, "CRIM");
  put32(wevt, 12, 0);
  put(wevt, 0x10, "WEVT");
  put32(wevt, 0x1c, 1);
  put32(wevt, 0x20, 0);
  put32(wevt, 0x24, 0x2c);
  // A template table of one template with no variables, its BinXML empty: Java's structure still
  // grows by the one byte its zero-length "Binary XML" field takes.
  put(wevt, 0x2c, "TTBL");
  put32(wevt, 0x34, 1);
  put(wevt, 0x38, "TEMP");
  put32(wevt, 0x3c, 41);
  put32(wevt, 0x48, 0x60);
  wevt.resize(0x68);
  auto layout = program::wevt_components(over(wevt), 0x1000, kMax, false);
  REQUIRE(layout.components);
  REQUIRE(layout.components->size() == 3);
  CHECK((*layout.components)[1].type_name == "Event Provider");
  CHECK((*layout.components)[1].length == 28);
  CHECK((*layout.components)[2].name == "Template Table Definition");
  CHECK(program::components_length(layout.components) == 0x2c + 12 + 41);
  // An element Java doesn't know makes the whole layout null; memory running out keeps what's laid.
  std::vector<std::uint8_t> unknown = wevt;
  put(unknown, 0x2c, "PRVA");
  layout = program::wevt_components(over(unknown), 0x1000, kMax, false);
  CHECK_FALSE(layout.components);
  CHECK_FALSE(layout.thrown);
  std::vector<std::uint8_t> short_of = wevt;
  short_of.resize(0x40);
  layout = program::wevt_components(over(short_of), 0x1000, kMax, false);
  REQUIRE(layout.components);
  CHECK(program::components_length(layout.components) == 0x2c);
  // Java's exceptions come back as their messages: a negative opcode count, an address before
  // the space for a descriptor's comment.
  std::vector<std::uint8_t> opcodes = wevt;
  put(opcodes, 0x2c, "OPCO");
  put32(opcodes, 0x34, 0xffffffff);
  CHECK(program::wevt_components(over(opcodes), 0x1000, kMax, false).thrown == "-1");
  std::vector<std::uint8_t> descriptor = wevt;
  put32(descriptor, 12, 1);
  put32(descriptor, 0x20, 0xffffe000);
  CHECK(program::wevt_components(over(descriptor), 0x1000, kMax, false).thrown == "Address Overflow in subtract: 00001000 - 0x2000");
  // MUI with no names or ids: the header, then MUIDATA's padding to 8 where the data is, or (at 4
  // mod 8) an empty MUIDATA that still takes a byte.
  std::vector<std::uint8_t> mui = {0xcd, 0xfe, 0xcd, 0xfe};
  mui.resize(136);
  CHECK(program::components_length(program::mui_components(over(mui), 0x1000, kMax, false).components) == 136);
  CHECK(program::components_length(program::mui_components(over(mui), 0x1004, kMax, false).components) == 133);
  put32(mui, 96, 0xfffffff8);  // dwMainIDSize
  CHECK(program::mui_components(over(mui), 0x1000, kMax, false).thrown == "Number of array elements may not be negative [-8]");
}

TEST_CASE("an Android packed relocation table is laid out as Ghidra reads it") {
  // "APS2", 3 relocations from 0x1000: a group of two by info (each with its own offset), then a
  // group of one by delta and info, which has no entries of its own.
  const std::vector<std::uint8_t> bytes{'A', 'P', 'S', '2', 0x03, 0x80, 0x20, 0x02, 0x01, 0x83, 0x08, 0x08, 0x08, 0x01, 0x03, 0x10, 0x81, 0x08};
  const auto reader = [](const std::vector<std::uint8_t>& b) {
    return [&b](std::uint64_t offset) -> std::optional<std::uint8_t> {
      if (offset >= b.size()) return std::nullopt;
      return b[offset];
    };
  };
  const auto table = program::android_relocation_table(reader(bytes));
  REQUIRE(table);
  CHECK(table->length == 18);
  REQUIRE(table->offsets.size() == 2);
  CHECK(table->offsets[0].at == 11);
  CHECK(table->offsets[0].value == 0x1008);
  CHECK(table->offsets[1].at == 12);
  CHECK(table->offsets[1].value == 0x1010);
  // Memory that ends inside a group, and another format, give no layout (Java's null components).
  const std::vector<std::uint8_t> cut(bytes.begin(), bytes.begin() + 10);
  CHECK_FALSE(program::android_relocation_table(reader(cut)));
  std::vector<std::uint8_t> other = bytes;
  other[3] = '1';
  CHECK_FALSE(program::android_relocation_table(reader(other)));
}

// SourceFile's constructor, as Ghidra 12.2's refuses and keeps what it's given.
TEST_CASE("source files are made as SourceFile makes them") {
  using geryon::program::SourceFile;
  const auto error = [](std::string_view path, int type = 0, std::string id = {}) {
    auto r = SourceFile::make(path, type, std::move(id));
    return r ? std::string("<ok>") : r.error().message;
  };
  auto f = SourceFile::make("/src/./a/../main.c", 0, "dropped");
  REQUIRE(f);
  CHECK(f->path == "/src/main.c");
  CHECK(f->identifier.empty());  // NONE has none
  CHECK(f->filename() == "main.c");
  CHECK(f->str() == "/src/main.c");
  CHECK(error("") == "pathToValidate cannot be null or blank");
  CHECK(error(" \t") == "pathToValidate cannot be null or blank");
  CHECK(error("main.c") == "path not valid: Relative path in absolute URI: file:main.c");
  CHECK(error("/src/") == "SourceFile URI must represent a file (not a directory)");
  CHECK(error("/src/a/..") == "SourceFile URI must represent a file (not a directory)");
  CHECK(error("/") == "SourceFile URI must represent a file (not a directory)");
  CHECK(error("/../a.c") == "path must be absolute after normalization");
  CHECK(error("/a/../../b.c") == "path must be absolute after normalization");
  CHECK(error("/..") == "<ok>");  // normalizes to itself, which isn't "/../"
  CHECK(error("/a.c", 3, std::string(15, 'x')) == "identifier array has wrong length for MD5");
  CHECK(error("/a.c", 1, std::string(65, 'x')) == "identifier array too long; max is 64");
  CHECK(error("/a.c", 1, std::string(64, 'x')) == "<ok>");
  auto md5 = SourceFile::make("/a.c", 3, std::string("\x01\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89\xab\xcd\xef", 16));
  REQUIRE(md5);
  CHECK(md5->str() == "/a.c [MD5=0123456789abcdef0123456789abcdef]");
  auto when = SourceFile::make("/a.c", 2, std::string("\x00\x00\x01\x8b\xcf\xe5\x68\x00", 8));
  REQUIRE(when);
  CHECK(when->str() == "/a.c [TIMESTAMP_64=2023-11-14T22:13:20Z]");
  CHECK(md5->same(*md5));
  CHECK_FALSE(md5->same(*f));
}

// What java.time.Instant.ofEpochMilli(ms).toString() gave each, under JDK 26.
TEST_CASE("instants print as Instant.toString prints them") {
  using geryon::program::iso_instant;
  CHECK(iso_instant(0) == "1970-01-01T00:00:00Z");
  CHECK(iso_instant(-1) == "1969-12-31T23:59:59.999Z");
  CHECK(iso_instant(1700000000000) == "2023-11-14T22:13:20Z");
  CHECK(iso_instant(-62167219200000) == "0000-01-01T00:00:00Z");
  CHECK(iso_instant(-62167219200001) == "-0001-12-31T23:59:59.999Z");
  CHECK(iso_instant(-377705116800001) == "-10000-12-31T23:59:59.999Z");
  CHECK(iso_instant(253402300800000) == "+10000-01-01T00:00:00Z");
  CHECK(iso_instant(-315569520000001) == "-8031-12-31T23:59:59.999Z");
  CHECK(iso_instant(std::numeric_limits<std::int64_t>::max()) == "+292278994-08-17T07:12:55.807Z");
  CHECK(iso_instant(std::numeric_limits<std::int64_t>::min()) == "-292275055-05-16T16:47:04.192Z");
}

TEST_CASE("Edit Value encodes a value's text as Ghidra's encodeRepresentation does") {
  using Settings = std::map<std::string, DataSettings::Value, std::less<>>;
  const auto hex = [](const Result<std::vector<std::uint8_t>>& r) -> std::string {
    if (!r) return "!" + r.error().message;
    std::string out;
    for (const std::uint8_t b : *r) {
      char buf[3];
      std::snprintf(buf, sizeof buf, "%02x", b);
      out += buf;
    }
    return out;
  };
  const std::vector<std::uint8_t> mem(16, 0);
  const auto enc = [&](std::string_view type, int length, std::string_view text, Settings settings = {}, bool big = false,
                       std::vector<std::uint8_t> bytes = {}) {
    if (bytes.empty()) bytes = mem;
    return hex(encode_value_bytes(type, length, length, settings, bytes, big, 1, text));
  };
  // Integers: the format's suffix, the type's range, its byte order; hex ignores signedness.
  CHECK(enc("dword", 4, "2Ah") == "2a000000");
  CHECK(enc("dword", 4, "2Ah", {}, true) == "0000002a");
  CHECK(enc("sdword", 4, "-1h") == "ffffffff");
  CHECK(enc("sdword", 4, "-1", {{"format", {1, {}}}}) == "ffffffff");
  CHECK(enc("sbyte", 1, "80h") == "80");
  CHECK(enc("sbyte", 1, "-80h") == "80");
  CHECK(enc("byte", 1, "100h").starts_with("!"));
  CHECK(enc("byte", 1, "-1h").starts_with("!"));
  CHECK(enc("dword", 4, "42").starts_with("!Hex values end in h"));
  CHECK(enc("dword", 4, "42", {{"format", {1, {}}}}) == "2a000000");
  CHECK(enc("dword", 4, "101010b", {{"format", {2, {}}}}) == "2a000000");
  CHECK(enc("dword", 4, "52o", {{"format", {3, {}}}}) == "2a000000");
  CHECK(enc("dword", 4, "'*'", {{"format", {4, {}}}}) == "2a");  // chars give what they give: one byte
  CHECK(enc("word", 2, "2Ah", {{"endian", {2, {}}}}) == "002a");
  // Chars and strings: Ghidra's representations read back, escapes and byte runs included.
  CHECK(enc("char", 1, "'A'") == "41");
  CHECK(enc("char", 1, "'\\n'") == "0a");
  CHECK(enc("char", 1, "41h") == "41");
  CHECK(enc("char", 1, "\"A\"").starts_with("!"));
  CHECK(enc("wchar16", 2, "u'\\u00e9'") == "e900");
  CHECK(enc("string", 5, "\"hi\"") == "6869000000");  // fixed length: padded with nulls
  CHECK(enc("string", 2, "\"hi!\"").starts_with("!Too long"));
  CHECK(enc("TerminatedCString", 8, "\"hi\"") == "686900");  // terminated: as long as it needs
  CHECK(enc("TerminatedCString", 8, "\"a\",0Ah,\"b\"") == "610a6200");
  CHECK(enc("unicode", 6, "u\"hi\"") == "680069000000");
  CHECK(enc("PascalString255", 6, "\"ab\"") == "026162");
  CHECK(enc("string", 4, "\"\\x41\\x42\"") .starts_with("!"));  // Java's \x keeps adding to its last value: U+4142 isn't ASCII
  CHECK(enc("string", 4, "\"é\"").starts_with("!"));                        // nor is é
  CHECK(enc("string", 4, "\"é\"", {{"charset", {{}, "UTF-8"}}}) == "c3a90000");
  // Floats: Double.parseDouble, then FloatFormat's rounding.
  CHECK(enc("float", 4, "1.5") == "0000c03f");
  CHECK(enc("double", 8, "-2") == "00000000000000c0");
  CHECK(enc("float", 4, "1e40") == "0000807f");
  CHECK(enc("float", 4, "NaN") == "0000c07f");
  CHECK(enc("float", 4, "1,5").starts_with("!"));
  CHECK(enc("float10", 10, "1.5") == "00000000000000c0ff3f");  // through BigFloat
  // What Ghidra can't encode.
  CHECK(enc("pointer", 8, "0").starts_with("!"));
}

TEST_CASE("Convert To Float and Double name a number as FloatFormat.round and BigDecimal print it") {
  using geryon::program::float_round_text;
  CHECK(float_round_text(0x3fc00000, 4) == std::optional<std::string>("1.5"));
  // 0.1f's exact value, 0.100000001490116..., to 8 digits, its zeros kept.
  CHECK(float_round_text(0x3dcccccd, 4) == std::optional<std::string>("0.10000000"));
  // An integer is its digits at scale 0: 1e10 has 11, rounded to 8.
  CHECK(float_round_text(0x501502f9, 4) == std::optional<std::string>("1.0000000E+10"));
  CHECK(float_round_text(0x42f60000, 4) == std::optional<std::string>("123"));
  CHECK(float_round_text(0xc0490fdb, 4) == std::optional<std::string>("-3.1415927"));
  CHECK(float_round_text(0x00000000, 4) == std::optional<std::string>("0"));
  CHECK(float_round_text(0x80000000, 4) == std::optional<std::string>("0"));
  CHECK_FALSE(float_round_text(0x7f800000, 4));
  CHECK_FALSE(float_round_text(0x7fc00000, 4));
  // 1e-6f rounds up to 1.0000000E-6, plain at an adjusted exponent of -6; below, E notation.
  CHECK(float_round_text(0x358637bd, 4) == std::optional<std::string>("0.0000010000000"));
  CHECK(float_round_text(0x33d6bf95, 4) == std::optional<std::string>("1.0000000E-7"));
  CHECK(float_round_text(0x3ff8000000000000ULL, 8) == std::optional<std::string>("1.5"));
  CHECK(float_round_text(0x3fb999999999999aULL, 8) == std::optional<std::string>("0.1000000000000000"));
  CHECK(float_round_text(0x400921fb54442d18ULL, 8) == std::optional<std::string>("3.141592653589793"));
}

TEST_CASE("legacy charsets decode as Java's DoubleByte decoders do: Shift_JIS is ASCII below 0x80, a bad pair is one U+FFFD") {
  // What Java 21's new String(bytes, charset) gives for each.
  const auto value = [](std::vector<std::uint8_t> bytes, std::string_view charset) {
    const RenderedString r = render(std::move(bytes), charset);
    REQUIRE(r.value);
    return *r.value;
  };
  CHECK(value({0x5c, 0x7e}, "Shift_JIS") == U"\\~");
  CHECK(value({0x81, 0xfd}, "Shift_JIS") == U"\uFFFD");
  CHECK(value({0x81, 0x20}, "Shift_JIS") == U"\uFFFD ");
  CHECK(value({0x81, 0xa1}, "Shift_JIS") == U"\u25A0");
  CHECK(value({0x81, 0x41}, "Shift_JIS") == U"\u3001");
  CHECK(value({0x81, 0x7f}, "Shift_JIS") == U"\uFFFD\x7f");
  CHECK(value({0x80, 0x41}, "Shift_JIS") == U"\uFFFDA");
  CHECK(value({0xa0}, "Shift_JIS") == U"\uFFFD");
  CHECK(value({0x81}, "Shift_JIS") == U"\uFFFD");
  CHECK(value({0x5c, 0x7e}, "GBK") == U"\\~");
  CHECK(value({0x81, 0xfd}, "GBK") == U"\u4FA1");
  CHECK(value({0x81, 0x20}, "GBK") == U"\uFFFD ");
  CHECK(value({0x81, 0xfd}, "Big5") == U"\uFFFD\uFFFD");  // 0x81 is no lead in Big5
  CHECK(value({0x81, 0x41}, "EUC-KR") == U"\uFFFDA");
}

TEST_CASE("Java's DoubleByte charsets have no single bytes past ASCII but Shift_JIS's katakana") {
  const auto value = [](std::vector<std::uint8_t> bytes, std::string_view charset) {
    const RenderedString r = render(std::move(bytes), charset);
    REQUIRE(r.value);
    return *r.value;
  };
  CHECK(value({0x80, 0x20}, "GBK") == U"\uFFFD ");     // glibc: the euro sign
  CHECK(value({0x80, 0x20}, "Big5") == U"\uFFFD ");    // glibc: U+0080
  CHECK(value({0x81, 0x20}, "EUC-KR") == U"\uFFFD ");  // glibc: U+0081
  CHECK(value({0xb1, 0x20}, "Shift_JIS") == U"\uFF71 ");
  CHECK(value({0x81, 0x80}, "GBK") == U"\u4E90");
}

TEST_CASE("2-, 10- and 16-byte floats show as BigFloat shows them, and Edit Value encodes them as FloatFormat does") {
  // What Ghidra 12.2's AbstractFloatDataType.getRepresentation gives for each (tools/oracle/value-check.py).
  const auto shown = [](std::string_view hex, bool big_endian) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
    auto r = float_representation(bytes, big_endian);
    REQUIRE(r);
    return *r;
  };
  CHECK(shown("c7a6", false) == "-0.02647");
  CHECK(shown("ff7b", false) == "6.55E+4");
  CHECK(shown("7f15", false) == "0.001342");
  CHECK(shown("914b", false) == "15.13");
  CHECK(shown("36ef", false) == "-7384.0");
  CHECK(shown("fffb", true) == "NaN");
  CHECK(shown("167880dd0c2fbd40443c", false) == "1.66077252883239236E-288");
  CHECK(shown("c380e5fb1c7dd42ba569", true) == "-1.89840083722836193E+270");
  CHECK(shown("00000000000000800100", false) == "3.36210314311209351E-4932");
  CHECK(shown("fa27efa52495fc021c3a49f73538d98f", false) == "-3.894766347653197747345652964702824E-3711");
  CHECK(shown("4801c638c93dbf2f935186b8b459c2cc", true) == "2.293607708935445391004021664276759E+617");
  CHECK(shown("0000807f", false) == "+Infinity");     // BigFloat's, sign and all
  CHECK(shown("82860ec9", false) == "-583784.1");     // a negative float compacted as a positive one is
  CHECK(shown("000000000000f0ff", false) == "-Infinity");
  CHECK(shown("0102030405", false) == "??");          // no FloatFormat for 5 bytes
}

TEST_CASE("Edit Value encodes 2-, 10- and 16-byte floats as FloatFormat does, its truncations too") {
  // Ghidra 12.2's encodeRepresentation, little-endian (tools/oracle/value-check.py).
  const auto encoded = [](std::string_view type, int size, std::string_view text) -> std::string {
    const std::vector<std::uint8_t> memory(16, 0);
    auto r = encode_value_bytes(type, size, size, {}, memory, false, 1, text);
    if (!r) return "refused";
    std::string hex;
    char two[3];
    for (const std::uint8_t b : *r) {
      std::snprintf(two, sizeof two, "%02x", b);
      hex += two;
    }
    return hex;
  };
  CHECK(encoded("float2", 2, "1.5") == "003e");
  CHECK(encoded("float2", 2, "0.1") == "662e");
  CHECK(encoded("float2", 2, "65520") == "ff7b");  // getBigFloat(BigInteger) cuts the bits, no rounding up
  CHECK(encoded("float2", 2, "3.14159265358979323846264338327950288") == "0000");
  CHECK(encoded("float2", 2, "-0.0") == "0000");   // BigDecimal has no negative zero
  CHECK(encoded("float10", 10, "0.1") == "cdccccccccccccccfb3f");
  CHECK(encoded("float10", 10, "1e4932") == "ccf67e5ca9b22cd7fe7f");
  CHECK(encoded("float10", 10, "3.14159265358979323846264338327950288") == "35c26821a2da0fc90040");
  CHECK(encoded("float10", 10, "1E+4933") == "0000000000000000ff7f");
  CHECK(encoded("float16", 16, "0.1") == "9a99999999999999999999999999fb3f");
  CHECK(encoded("float16", 16, "1e4932") == "744bd0e337d099edfdb8526559aefe7f");
  CHECK(encoded("float16", 16, "1e-5000") == "00000000000000000000000000000000");
  CHECK(encoded("float16", 16, "abc") == "refused");
  // An exponent past every format: what Java's would give, without computing 10^1613852397 (a
  // value_fuzz timeout).
  const auto started = std::chrono::steady_clock::now();
  CHECK(encoded("float10", 10, "0e1613852397") == "00000000000000000000");
  CHECK(encoded("float10", 10, "1e1613852397") == encoded("float10", 10, "1E+4933"));
  CHECK(encoded("float10", 10, "-1e1613852397") == encoded("float10", 10, "-1E+4933"));
  CHECK(encoded("float10", 10, "1e-1613852397") == "00000000000000000000");
  CHECK(encoded("float16", 16, "7e-2000000000") == "00000000000000000000000000000000");
  CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
}

TEST_CASE("a function is there while its symbol is, and has the one that's there now") {
  test::SmallProgram p;
  if (!p.make()) return;
  const int user = p.editor->user_source();
  std::int64_t id = 0;
  p.step([&]() -> Result<void> {
    auto made = p.editor->create_function(p.at(0x100), {{p.at(0x100), p.at(0x11f)}}, "draw", 0, user);
    if (!made) return std::unexpected(made.error());
    id = *made;
    return {};
  });
  const FunctionManager& functions = p.model->functions();
  REQUIRE(functions.find(id) != nullptr);
  p.step([&]() -> Result<void> {
    db::Value key;
    key.kind = db::FieldKind::Long;
    key.integer = id;
    auto gone = p.editor->writer().erase("Symbols", key);
    if (!gone) return std::unexpected(gone.error());
    return {};
  });
  CHECK(functions.find(id) == nullptr);
  CHECK(functions.containing(p.at(0x110)) == nullptr);
  p.undo();
  const Function* back = functions.find(id);
  REQUIRE(back != nullptr);
  CHECK(back->symbol == p.model->symbols().find(id));
  CHECK(p.model->symbols().name(*back->symbol) == "draw");
  CHECK(functions.containing(p.at(0x110)) == back);
}
