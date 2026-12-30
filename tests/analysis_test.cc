#include <doctest/doctest.h>

#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "analyzers/mingw_relocations.hh"
#include "analyzers/windows_resources.hh"
#include "classes/recovery.hh"
#include "msvc/eh.hh"
#include "msvc/rtti.hh"
#include "pdb/locate.hh"
#include "test_support.hh"
#include "geryon/analysis/block_models.hh"
#include "geryon/analysis/program_graphs.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/analysis/data_graph.hh"
#include "geryon/analysis/jni.hh"
#include "geryon/analysis/type_graph.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/instructions.hh"

// The analyzers' pieces that need no program: here, what WindowsResourceReference makes of the PE
// loader's resource names and of the ids it finds, what the RTTI analyzer searches memory for, and
// what the PE exception handling analyzer makes of a FuncInfo's magic number and a catch's adjectives,
// and where MinGW Relocations finds an unlabeled list and puts its EXTERNAL block, and what it writes.
// And who calls whom (analysis::calls), over a made-up program read through a Reader of its own.

using namespace geryon::analysis;

TEST_CASE("resource symbols match the script's patterns as UserSearchUtils' do") {
  CHECK(winres::name_matches("Rsrc_StringTable*", "Rsrc_StringTable_1_409"));
  CHECK(winres::name_matches("Rsrc_Dialog_65*", "Rsrc_Dialog_65_409"));
  CHECK(winres::name_matches("Rsrc_Dialog_65*", "Rsrc_Dialog_650_409"));  // a longer id too
  CHECK_FALSE(winres::name_matches("Rsrc_Dialog_65*", "Rsrc_Dialog_6_409"));
  CHECK_FALSE(winres::name_matches("Rsrc_Dialog_65*", "rsrc_Dialog_65_409"));  // case-sensitive
  // "Rsrc_*_<id>*" takes any type, and a language as an id: "_4" is the start of "_409".
  CHECK(winres::name_matches("Rsrc_*_6e*", "Rsrc_Bitmap_6e_409"));
  CHECK(winres::name_matches("Rsrc_*_4*", "Rsrc_WAVE_8c_409"));
  CHECK_FALSE(winres::name_matches("Rsrc_*_12c*", "Rsrc_WAVE_8c_409"));
  // Java's '.' doesn't take a line terminator.
  CHECK_FALSE(winres::name_matches("Rsrc_*", "Rsrc_a\nb"));
  CHECK_FALSE(winres::name_matches("Rsrc_*", "Rsrc_a\xe2\x80\xa8"));
  CHECK(winres::name_matches("Rsrc_*", "Rsrc_\xc3\xa9"));
}

TEST_CASE("string table numbers come from their names as findResource reads them") {
  const auto number = [](const char* name) { return winres::table_number(name, "Rsrc_StringTable"); };
  CHECK(number("Rsrc_StringTable_1_409") == 1);
  CHECK(number("Rsrc_StringTable_a_409") == 10);
  CHECK(number("Rsrc_StringTable_10_409") == 16);
  // The first "_<digits>" goes, wherever it is: a language with letters leaves them behind.
  CHECK(number("Rsrc_StringTable_1_40c") == 0x1c);
  CHECK(number("Rsrc_StringTable_7_0") == 7);
  CHECK(number("Rsrc_StringTable_409_409") == 0x409);  // every copy of "_409" taken out
  // Nothing left to read, or what isn't hex: NumberFormatException.
  CHECK_FALSE(number("Rsrc_StringTable_1_c0c"));
  CHECK_FALSE(number("Rsrc_StringTable_NAMED_409"));
  CHECK_FALSE(number("Rsrc_StringTable"));
  CHECK_FALSE(number("Rsrc_StringTable_80000000_409"));
  // A menu's name read as a table's, as LoadMenuA's are.
  CHECK(winres::table_number("Rsrc_Menu_78_409", "Rsrc_Menu") == 0x78);
}

TEST_CASE("ids are a table's items from 0 to 16") {
  CHECK(winres::table_entry(1, 1) == 1);
  CHECK(winres::table_entry(17, 2) == 1);
  CHECK(winres::table_entry(32, 3) == 0);
  CHECK(winres::table_entry(32, 2) == 16);  // one past the table's last, still taken
  CHECK_FALSE(winres::table_entry(33, 2));
  CHECK_FALSE(winres::table_entry(5, 2));
  CHECK_FALSE(winres::table_entry(-1, 1));
  CHECK(winres::table_entry(0, 1) == 0);
  CHECK_FALSE(winres::table_entry(1, 0x78));
  CHECK(winres::java_hex(0x65) == "65");
  CHECK(winres::java_hex(0) == "0");
  CHECK(winres::java_hex(-1) == "ffffffffffffffff");
}

namespace {

geryon::program::AddressSpace ram(int bits) {
  geryon::program::AddressSpace s;
  s.name = "ram";
  s.bits = bits;
  return s;
}

}  // namespace

TEST_CASE("RTTI looks for an address as the program stores one") {
  const auto ram64 = ram(64), ram32 = ram(32);
  using V = std::vector<std::uint8_t>;
  // getDirectAddressBytes: as many bytes as the space's addresses have, in memory's order.
  CHECK(msvc::direct_address_bytes({&ram64, 0x140004210}, false) == V{0x10, 0x42, 0x00, 0x40, 0x01, 0, 0, 0});
  CHECK(msvc::direct_address_bytes({&ram32, 0x403004}, false) == V{0x04, 0x30, 0x40, 0x00});
  CHECK(msvc::direct_address_bytes({&ram32, 0x403004}, true) == V{0x00, 0x40, 0x30, 0x04});
  // getImageBaseOffsets32Bytes: the offset from the image base, low byte first, cut to four.
  CHECK(msvc::image_base_offset_bytes({&ram64, 0x140004010}, {&ram64, 0x140000000}) == V{0x10, 0x40, 0, 0});
  CHECK(msvc::image_base_offset_bytes({&ram64, 0x240000010}, {&ram64, 0x140000000}) == V{0x10, 0, 0, 0});
}

TEST_CASE("RTTI labels lose their ticks only where they start with one") {
  CHECK(msvc::without_ticks("`vftable'") == "vftable");
  CHECK(msvc::without_ticks("`RTTI Complete Object Locator'") == "RTTI Complete Object Locator");
  CHECK(msvc::without_ticks("`a'b`c") == "abc");
  CHECK_FALSE(msvc::without_ticks("vftable"));
  CHECK_FALSE(msvc::without_ticks("RTTI_Type_Descriptor`"));
}

TEST_CASE("the type_info vftable is what the descriptors' pointers agree on") {
  const auto space = ram(64);
  const geryon::program::Address a{&space, 0x140004210}, b{&space, 0x140005000}, zero{&space, 0};
  {
    msvc::TypeInfoVote vote;  // one is enough, where there's no other
    vote.accept(a);
    CHECK(vote.winner() == a);
    CHECK_FALSE(vote.settled());
  }
  {
    msvc::TypeInfoVote vote;  // nothing read, and zero, don't count
    vote.accept(std::nullopt);
    vote.accept(zero);
    CHECK_FALSE(vote.winner());
  }
  {
    msvc::TypeInfoVote vote;  // two agreeing are overturned by a third that doesn't
    vote.accept(a);
    vote.accept(a);
    vote.accept(b);
    CHECK(vote.winner() == b);
  }
  {
    msvc::TypeInfoVote vote;  // three agreeing make the rest outliers, and six settle it
    for (int i = 0; i < 3; ++i) vote.accept(a);
    vote.accept(b);
    CHECK(vote.winner() == a);
    for (int i = 0; i < 2; ++i) vote.accept(a);
    CHECK_FALSE(vote.settled());
    vote.accept(a);
    CHECK(vote.settled());
    CHECK(vote.winner() == a);
  }
}

TEST_CASE("a FuncInfo's magic number is found as the analyzer's pattern finds it") {
  using B = std::array<std::uint8_t, 4>;
  const auto found = [](B b, bool big_endian = false) { return msvc::matches_func_info_magic(b.data(), big_endian); };
  // 0x19930520 to 0x19930522, any bbtFlags in the top three bits.
  CHECK(found({0x20, 0x05, 0x93, 0x19}));
  CHECK(found({0x22, 0x05, 0x93, 0x19}));
  CHECK(found({0x21, 0x05, 0x93, 0xf9}));
  CHECK(found({0x19, 0x93, 0x05, 0x22}, true));
  CHECK_FALSE(found({0x23, 0x05, 0x93, 0x19}));
  CHECK_FALSE(found({0x20, 0x05, 0x93, 0x1a}));
  CHECK_FALSE(found({0x20, 0x93, 0x05, 0x19}));
  CHECK_FALSE(found({0x20, 0x05, 0x93, 0x19}, true));
  // The pattern's character classes hold the commas between their bytes.
  CHECK(found({',', 0x05, 0x93, 0x19}));
  CHECK(found({0x20, 0x05, 0x93, ','}));
  CHECK(found({',', 0x93, 0x05, ','}, true));
}

TEST_CASE("a FuncInfo is as long as its version and the program's pointers make it") {
  // Seven members on 32 bits, eight (dispUnwindHelp) on 64; then the ES type list, then EHFlags.
  CHECK(msvc::EHFunctionInfoModel::length_of(1, false, 4) == 28);
  CHECK(msvc::EHFunctionInfoModel::length_of(2, false, 4) == 32);
  CHECK(msvc::EHFunctionInfoModel::length_of(3, false, 4) == 36);
  CHECK(msvc::EHFunctionInfoModel::length_of(1, true, 8) == 32);
  CHECK(msvc::EHFunctionInfoModel::length_of(2, true, 8) == 36);
  CHECK(msvc::EHFunctionInfoModel::length_of(3, true, 8) == 40);
  CHECK(msvc::EHFunctionInfoModel::length_of(-1, true, 8) == 0);
}

TEST_CASE("a catch handler's adjectives are its bits") {
  const msvc::CatchHandlerTypeModifier all(0x40);
  CHECK(all.is_all_catch());
  CHECK_FALSE(all.is_const());
  const msvc::CatchHandlerTypeModifier some(0x0b);
  CHECK(some.is_const());
  CHECK(some.is_volatile());
  CHECK(some.is_by_reference());
  CHECK_FALSE(some.is_unaligned());
  CHECK_FALSE(some.is_resumable());
  CHECK_FALSE(some.is_all_catch());
  CHECK(msvc::CatchHandlerTypeModifier(INT32_MIN).is_complus());
  CHECK_FALSE(msvc::CatchHandlerTypeModifier(0x7fffffff).is_complus());
}

namespace {

/// .rdata's end as ld leaves it: a "GCC:" string, zeros to a 4-byte boundary, the v2 list's header
/// and `items` items of an image base offset and two dwords, then `after`.
std::vector<std::uint8_t> rdata_tail(int pad, int items, std::vector<std::uint8_t> after) {
  std::vector<std::uint8_t> out = {'x', 'G', 'C', 'C', ':', 'o', 'l', 'd', 0, 'G', 'C', 'C', ':', ' ', '(', 'G', 'N', 'U', ')', ' ', '1', '3', 0};
  out.insert(out.end(), static_cast<std::size_t>(pad), 0);
  for (const int b : {0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}) out.push_back(static_cast<std::uint8_t>(b));
  for (int i = 0; i < items; ++i) {
    for (const int b : {0x98, 0x82, 0, 0, 0x10, 0x45, 0, 0, 64, 0, 0, 0}) out.push_back(static_cast<std::uint8_t>(b));
  }
  out.insert(out.end(), after.begin(), after.end());
  return out;
}

}  // namespace

TEST_CASE("an unlabeled MinGW pseudo-relocation list is found after the last GCC string") {
  const auto any = [](std::uint64_t) { return true; };
  std::vector<std::uint8_t> bytes = rdata_tail(1, 2, {0, 0, 0, 0});
  auto found = mingw::find_unlabeled_list(bytes, bytes.size(), any);
  REQUIRE(found);
  CHECK(found->first == 24);
  CHECK(found->second == 24 + 12 + 24);
  // The header straight after the string's zero: Java's count of zeros takes in its first byte.
  bytes = rdata_tail(0, 1, {0, 0, 0, 0});
  found = mingw::find_unlabeled_list(bytes, bytes.size(), any);
  REQUIRE(found);
  CHECK(found->first == 23);
  // Anything but zeros between them, or no zeros after the items, and there's no list.
  bytes = rdata_tail(4, 1, {0, 0, 0, 0});
  bytes[25] = 7;
  CHECK_FALSE(mingw::find_unlabeled_list(bytes, bytes.size(), any));
  bytes = rdata_tail(1, 1, {});
  CHECK_FALSE(mingw::find_unlabeled_list(bytes, bytes.size(), any));
  // An item whose first dword isn't an image base offset into memory ends the search.
  bytes = rdata_tail(1, 2, {0, 0, 0, 0});
  CHECK_FALSE(mingw::find_unlabeled_list(bytes, bytes.size(), [](std::uint64_t at) { return at != 48; }));
  // The end's four zeros may run past the block's end into the memory after it, but the end
  // must start in the block.
  bytes = rdata_tail(1, 1, {0, 0, 0, 0});
  found = mingw::find_unlabeled_list(bytes, bytes.size() - 2, any);
  REQUIRE(found);
  CHECK(found->second == bytes.size() - 4);
  CHECK_FALSE(mingw::find_unlabeled_list(bytes, bytes.size() - 4, any));
  // A string with a byte outside ASCII before its zero, and no GCC string at all.
  bytes = rdata_tail(1, 1, {0, 0, 0, 0});
  bytes[14] = 0x80;
  CHECK_FALSE(mingw::find_unlabeled_list(bytes, bytes.size(), any));
  const std::vector<std::uint8_t> none(64, 0);
  CHECK_FALSE(mingw::find_unlabeled_list(none, none.size(), any));
}

TEST_CASE("the EXTERNAL block goes at the first free multiple of 0x10000000 with room after it") {
  CHECK(mingw::external_block_start({{0x400000, 0x40ffff}}, 0x20) == 0x10000000);
  CHECK(mingw::external_block_start({{0x140000000, 0x14000ffff}}, 0x20) == 0x10000000);
  // Memory there, or the next memory exactly the block's size on, isn't room.
  CHECK(mingw::external_block_start({{0x10000000, 0x1000ffff}}, 0x20) == 0x20000000);
  CHECK(mingw::external_block_start({{0x10000020, 0x1000ffff}}, 0x20) == 0x20000000);
  CHECK(mingw::external_block_start({{0x10000021, 0x1000ffff}}, 0x20) == 0x10000000);
  CHECK(mingw::external_block_start({{0x0fff0000, 0x10000000}, {0x20000000, 0x20000000}}, 8) == 0x30000000);
  CHECK_FALSE(mingw::external_block_start({{0x10000000, 0xffffffff}}, 8));
}

TEST_CASE("MinGW pseudo-relocations write what the runtime would") {
  CHECK(mingw::relocated_value(8, 0x98, 0x10000000 - 0x140008298LL) == ((0x98 + 0x10000000 - 0x140008298ULL) & 0xff));
  CHECK(mingw::relocated_value(16, 0x8298, -0x10) == 0x8288);
  CHECK(mingw::relocated_value(32, 0x40718c, 0x10000000 - 0x40718c) == 0x10000000);
  CHECK(mingw::relocated_value(64, 0x1400082a0, 0x10000008 - 0x1400082a0LL) == 0x10000008);
  CHECK_FALSE(mingw::relocated_value(12, 0, 0));
  // The addend: 32-bit targets on a 32-bit program and 64-bit ones on a 64-bit one only.
  CHECK(mingw::v2_addend(32, 4, 0x40719c, 0x407190) == 12);
  CHECK(mingw::v2_addend(32, 4, 0x40718c, 0x407190) == -4);
  CHECK(mingw::v2_addend(32, 4, 0x80000000, 0x7fffffff) == 1);
  CHECK(mingw::v2_addend(32, 8, 0x400082ac, 0x1400082a0) == 0);
  CHECK(mingw::v2_addend(64, 8, 0x1400082b0, 0x1400082a0) == 16);
  CHECK(mingw::v2_addend(64, 4, 0x1400082b0, 0x1400082a0) == 0);
  CHECK(mingw::v2_addend(16, 4, 0x8298, 0x407188) == 0);
  CHECK(mingw::adjustment_text(8) == "+0x8");
  CHECK(mingw::adjustment_text(-0x14) == "-0x14");
  CHECK(mingw::adjustment_text(INT64_MIN) == "-0x8000000000000000");
}

// The Graph menu's pieces that need no program (the graphs themselves are checked against
// Ghidra's by tools/oracle/graphs/program-graph-check.py): edge types, Code Flow's code, and the
// order of attributes.

TEST_CASE("the Graph menu's edge types are the flow types' names, as ProgramGraphType fixes them up") {
  CHECK(program_graph_edge_type("CONDITIONAL_JUMP") == "Conditional Jump");
  CHECK(program_graph_edge_type("FALL_THROUGH") == "Fall Through");
  CHECK(program_graph_edge_type("READ_WRITE_IND") == "Read Write Ind");
  CHECK(program_graph_edge_type("DATA") == "Data");
  // EXTERNAL_REF's name is EXTERNAL.
  CHECK(program_graph_edge_type("EXTERNAL_REF") == "External");
  CHECK(program_graph_edge_type("EXTERNAL") == "External");
  // Those Ghidra leaves without a type: its constants map CALL_OVERRIDE_UNCONDITIONAL
  // three times over, and leave the rest out.
  CHECK(program_graph_edge_type("JUMP_OVERRIDE_UNCONDITIONAL") == "Jump Override Unconditional");
  CHECK(program_graph_edge_type("CALLOTHER_OVERRIDE_CALL") == "Callother Override Call");
  CHECK(program_graph_edge_type("CALL_TERMINATOR") == "Call Terminator");
  CHECK(program_graph_edge_type("FLOW") == "Flow");
}

TEST_CASE("a Code Flow vertex lines its operands up past the longest mnemonic, as adjustCode does") {
  // A block of hello's, as Ghidra's graph has it.
  const std::vector<std::string> init{"ENDBR64", "SUB RSP,0x8", "MOV RAX,qword ptr [0x00103fe8]", "TEST RAX,RAX", "JZ 0x00101016"};
  CHECK(program_graph_code(init, 10) == "ENDBR64\nSUB   RSP,0x8\nMOV   RAX,qword ptr [0x00103fe8]\nTEST  RAX,RAX\nJZ    0x00101016");
  // Max Code Lines Displayed: then "...", even when that was the last (Ghidra's count); 0 is all.
  CHECK(program_graph_code(init, 2) == "ENDBR64\nSUB  RSP,0x8\n...");
  CHECK(program_graph_code(init, 5) == program_graph_code(init, 10) + "\n...");
  CHECK(program_graph_code(init, 0) == program_graph_code(init, 10));
  CHECK(program_graph_code(init, -1) == program_graph_code(init, 10));
  // Only a line's first space is widened; mnemonics alone stay as they are.
  CHECK(program_graph_code({"RET", "NOP"}, 10) == "RET\nNOP");
  CHECK(program_graph_code({"CALL dword ptr [EAX]", "RET"}, 10) == "CALL  dword ptr [EAX]\nRET");
  CHECK(program_graph_code({}, 10).empty());
  // A space that starts the text isn't moved; one that starts a later line is.
  CHECK(program_graph_code({" x", "ab c"}, 10) == " x\nab  c");
  CHECK(program_graph_code({"ab c", " x"}, 10) == "ab  c\n    x");
}

TEST_CASE("graph attributes come in the order Java's HashMap gives them") {
  using Attributes = std::vector<std::pair<std::string, std::string>>;
  const auto keys = [](std::vector<std::string> in) {
    Attributes attributes;
    for (std::string& k : in) attributes.emplace_back(std::move(k), "v");
    java_hash_order(attributes);
    std::vector<std::string> out;
    for (const auto& [k, v] : attributes) out.push_back(k);
    return out;
  };
  using Keys = std::vector<std::string>;
  // What Java 26's HashMap iterates, as BlockGraphTask and DataReferenceGraph set them.
  CHECK(keys({"Name", "VertexType", "Symbols", "Code"}) == Keys{"Symbols", "Code", "Name", "VertexType"});
  CHECK(keys({"Name", "Address", "DataType", "VertexType", "Color"}) == Keys{"Address", "Color", "DataType", "Name", "VertexType"});
  CHECK(keys({"Source", "EdgeType", "Symbol", "Weight"}) == Keys{"Symbol", "EdgeType", "Source", "Weight"});
  // One bucket ("Aa" and "BB" hash alike): in the order they were put.
  CHECK(keys({"BB", "Aa"}) == Keys{"BB", "Aa"});
  CHECK(keys({"Aa", "BB"}) == Keys{"Aa", "BB"});
  // Past twelve, the table doubles.
  CHECK(keys({"xA", "xB", "xC", "xD", "xE", "xF", "xG", "xH", "xI", "xJ", "xK", "xL"}) ==
        Keys{"xH", "xI", "xJ", "xK", "xL", "xA", "xB", "xC", "xD", "xE", "xF", "xG"});
  CHECK(keys({"xA", "xB", "xC", "xD", "xE", "xF", "xG", "xH", "xI", "xJ", "xK", "xL", "xM"}) ==
        Keys{"xA", "xB", "xC", "xD", "xE", "xF", "xG", "xH", "xI", "xJ", "xK", "xL", "xM"});
  CHECK(keys({"k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11", "k12"}) ==
        Keys{"k0", "k1", "k2", "k3", "k4", "k5", "k11", "k6", "k10", "k7", "k8", "k12", "k9"});
}

// The block models' pieces that need no program: the cache they keep blocks in, Ghidra's names
// for them, Partitioned Code's partition of a subroutine's graph, and Scoped Flow's dominance.

namespace {

struct Kept {
  int id = 0;
  int key = 0;  ///< equal keys are equal blocks
};
struct SameKey {
  bool operator()(const Kept& a, const Kept& b) const { return a.key == b.key; }
};

std::vector<int> ids(const std::vector<const Kept*>& kept) {
  std::vector<int> out;
  for (const Kept* k : kept) out.push_back(k->id);
  return out;
}

using Edges = std::vector<std::pair<int, int>>;

}  // namespace

// --- Display as Graph's type graph and the Data Graph ------------------------------------------

TEST_CASE("the type graph is TypeGraphTask's: composites by name, held or pointed to, each pair one edge that's weighed") {
  using namespace geryon;
  using edit::TypeSpec;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "types", edit::ArchiveKind::File, profile);
  REQUIRE_MESSAGE(editor, (editor ? "" : editor.error().message));
  edit::Editor& e = **editor;
  std::int64_t leaf = 0, root = 0, holder = 0, root_t = 0, padded = 0, derived = 0;
  REQUIRE(e.step("Make types", [&]() -> Result<void> {
    auto integer = e.parse_type("int");
    auto character = e.parse_type("char");
    if (!integer || !character) return fail(Errc::Internal, "no int");
    const auto define = [&](edit::TypeDefinition d) -> std::int64_t {
      auto id = e.define_type(d);
      return id ? *id : 0;
    };
    edit::TypeDefinition l;
    l.name = "leaf";
    l.members = {{*integer, 0, std::nullopt, "v", "", std::nullopt}};
    leaf = define(l);
    edit::TypeDefinition m;
    m.name = "mid";
    m.members = {{TypeSpec::pointer(TypeSpec::stored(leaf)), 0, std::nullopt, "c", "", std::nullopt}};
    const std::int64_t mid = define(m);
    edit::TypeDefinition r;
    r.name = "root";
    r.description = "the <root> of it";
    r.members = {{TypeSpec::pointer(TypeSpec::stored(leaf)), 0, std::nullopt, "a", "", std::nullopt},
                 {TypeSpec::pointer(TypeSpec::stored(leaf)), 0, std::nullopt, "b", "", std::nullopt},
                 {TypeSpec::stored(mid), 0, std::nullopt, "m", "", std::nullopt},
                 {TypeSpec::array(TypeSpec::stored(leaf), 2), 0, std::nullopt, "arr", "", std::nullopt},
                 {TypeSpec::pointer(TypeSpec::pointer(TypeSpec::stored(leaf))), 0, std::nullopt, "pp", "", std::nullopt}};
    root = define(r);
    // Two of one name, in two categories.
    edit::TypeDefinition t1, t2;
    t1.category = {"x"};
    t2.category = {"y"};
    t1.name = t2.name = "T";
    t1.members = t2.members = {{*integer, 0, std::nullopt, "i", "", std::nullopt}};
    const std::int64_t x = define(t1), y = define(t2);
    edit::TypeDefinition h;
    h.name = "holder";
    h.members = {{TypeSpec::pointer(TypeSpec::stored(x)), 0, std::nullopt, "p", "", std::nullopt}, {TypeSpec::stored(y), 0, std::nullopt, "q", "", std::nullopt}};
    holder = define(h);
    edit::TypeDefinition td;
    td.what = edit::DefinedType::What::Typedef;
    td.name = "root_t";
    td.target = TypeSpec::stored(root);
    root_t = define(td);
    edit::TypeDefinition pad;
    pad.name = "padded";
    pad.members = {{*character, 0, 0, "c", "", std::nullopt}, {*integer, 0, 4, "i", "the int", std::nullopt}};
    padded = define(pad);
    // A C++ class as DWARF has one: its base a super_ member, its vtable pointer _vptr.
    edit::TypeDefinition base, cls;
    base.name = "Base";
    base.members = {{*integer, 0, std::nullopt, "b", "", std::nullopt}};
    const std::int64_t base_id = define(base);
    cls.name = "Derived";
    cls.members = {{TypeSpec::stored(base_id), 0, std::nullopt, "super_Base", "", std::nullopt},
                   {TypeSpec::pointer(TypeSpec::pointer(*integer)), 0, std::nullopt, "_vptr.Derived", "", std::nullopt}};
    derived = define(cls);
    return {};
  }));
  const program::DataTypeManager& types = e.types();
  // Each edge as "id from>to key=value…", by " | ".
  const auto ends = [](const graph::AttributedGraph& g) {
    std::string out;
    for (graph::EdgeId i = 0; i < g.edges.size(); ++i) {
      const graph::Edge& edge = g.graph.edge(i);
      out += (i == 0 ? "" : " | ") + g.edges[i].id + " " + g.vertices[edge.from].id + ">" + g.vertices[edge.to].id;
      for (const auto& [k, v] : g.edges[i].attributes) out += " " + k + "=" + v;
    }
    return out;
  };
  const TypeGraphOptions ghidra = TypeGraphOptions::ghidra();
  const graph::AttributedGraph g = type_graph(types, root, ghidra);
  CHECK(g.name == "Graph of Type: root");
  CHECK(g.type == "Data Graph");
  REQUIRE(g.vertices.size() == 3);
  CHECK(g.vertices[0].id == "root");
  CHECK(g.vertices[1].id == "leaf");
  CHECK(g.vertices[2].id == "mid");
  // Two pointers and a pointer to a pointer to leaf: one edge, weighed 3; the array left out; mid
  // walked when its edge is new.
  CHECK(ends(g) == "1 root>leaf EdgeType=Reference Weight=3 | 2 root>mid EdgeType=Composite | 3 mid>leaf EdgeType=Reference");
  // A typedef is looked through, its own name in the title.
  const graph::AttributedGraph t = type_graph(types, root_t, ghidra);
  CHECK(t.name == "Graph of Type: root_t");
  CHECK(t.vertices.size() == 3);
  CHECK(type_graph_offered(types, root_t));
  CHECK_FALSE(type_graph_offered(types, types.listed_named("/padded")->components[1].type));
  // Same-named types are one vertex; the pair's last edge type wins.
  const graph::AttributedGraph merged = type_graph(types, holder, ghidra);
  CHECK(merged.vertices.size() == 2);
  CHECK(ends(merged) == "1 holder>T EdgeType=Composite Weight=2");
  // Geryon's additions: kept apart by category, arrays followed, edges named by their fields
  // (attributes, as ever, in the order Java's HashMap has them).
  const graph::AttributedGraph apart = type_graph(types, holder, TypeGraphOptions{});
  REQUIRE(apart.vertices.size() == 3);
  CHECK(apart.vertices[1].id == "/x/T");
  CHECK(apart.vertices[2].id == "/y/T");
  CHECK(ends(apart) == "1 /holder>/x/T Field=p EdgeType=Reference | 2 /holder>/y/T Field=q EdgeType=Composite");
  const graph::AttributedGraph more = type_graph(types, root, TypeGraphOptions{});
  CHECK(ends(more) == "1 /root>/leaf Field=a, b, arr, pp EdgeType=Reference Weight=4 | 2 /root>/mid Field=m EdgeType=Composite | 3 /mid>/leaf Field=c EdgeType=Reference");
  // The class hierarchy: a base class, and the vtable.
  TypeGraphOptions classes;
  classes.class_hierarchy = true;
  CHECK(ends(type_graph(types, derived, classes)) == "1 /Derived>/Base Field=super_Base EdgeType=Inherits | 2 /Derived>/Derived::vtable Field=_vptr.Derived EdgeType=Vtable");
  CHECK(ends(type_graph(types, derived, TypeGraphOptions{})) == "1 /Derived>/Base Field=super_Base EdgeType=Composite");
  TypeGraphOptions shallow;
  shallow.max_depth = 1;
  CHECK(type_graph(types, root, shallow).vertices.size() == 3);
  CHECK(type_graph(types, root, shallow).edges.size() == 2);

  // The tooltip: the comment, escaped; the name, length and alignment; the members, a composite a
  // link; the padding of an unpacked structure; its packing.
  const std::string tip = composite_tooltip_html(types, root);
  CHECK(tip.starts_with("<html>&#47;*<BR>&nbsp;*&nbsp;the &lt;root&gt; of it<BR>&nbsp;*&#47;<BR><BR><TT>struct&nbsp;root&nbsp;</TT><BR>"));
  CHECK(tip.find("<!-- LINK CONTENT=\"datatype:/" + std::to_string(types.universal_id()) + "?uid=" + std::to_string(types.find(leaf)->universal_id) +
                 "&name=leaf\" -->leaf<!-- /LINK -->&nbsp;*") != std::string::npos);
  CHECK(tip.ends_with("</TABLE>}<TT>&nbsp;pack(disabled)</TT><BR></html>"));
  const std::string pad_tip = composite_tooltip_html(types, padded);
  CHECK(pad_tip.find("<TD COLSPAN=3><FONT COLOR=\"#808080\">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;-- 3 undefined bytes at offset 0x1 --</FONT></TD>") != std::string::npos);
  CHECK(pad_tip.find("<DIV STYLE='margin-left: 10px;'>Length: 8 (0x8)&nbsp;&nbsp;Alignment: ") != std::string::npos);
  CHECK(pad_tip.find("&nbsp;i</TD><TD ALIGN=LEFT VALIGN=TOP>&nbsp;the&nbsp;int&nbsp;</TD>") != std::string::npos);
  CHECK(friendly_encode_html("  a\tb <é>") == "a&nbsp;&nbsp;&nbsp;b&nbsp;&lt;&#xE9;&gt;");
  CHECK(escape_html("a <é>\n") == "a &lt;&#xE9;&gt;\n");
}

namespace {

/// A made-up program for the Data Graph, as DegController reads one.
class FakeData final : public DataGraphReader {
 public:
  explicit FakeData(const geryon::program::AddressSpace& s) : s_(s) {}
  [[nodiscard]] geryon::program::Address at(std::uint64_t o) const { return {&s_, o}; }
  void unit(std::uint64_t start, std::uint64_t last, bool instruction = false) { units_[at(start)] = {at(start), at(last), instruction}; }
  void item(std::uint64_t top, std::vector<int> path, std::uint64_t address, int length, int components, bool pointer = false,
            std::optional<std::uint64_t> value = std::nullopt, bool array = false) {
    Item it;
    it.address = at(address);
    it.length = length;
    it.components = components;
    it.pointer = pointer;
    it.array = array;
    if (value) it.value_address = at(*value);
    it.name = path.empty() ? std::string() : "f" + std::to_string(path.back());
    it.type_name = array ? "int[]" : pointer ? "pointer" : "int";
    items_[{at(top), std::move(path)}] = it;
  }
  void ref(std::optional<std::uint64_t> from, std::uint64_t to, std::string type) {
    const Ref r{from ? at(*from) : geryon::program::Address{}, at(to), std::move(type)};
    if (r.from.valid()) from_[r.from].push_back(r);
    to_[r.to].push_back(r);
  }
  /// A big array at `top`, its elements made up as they're asked for.
  void big_array(std::uint64_t top, int count) {
    big_top_ = at(top);
    big_count_ = count;
    unit(top, top + static_cast<std::uint64_t>(count) - 1);
    item(top, {}, top, count, count, false, std::nullopt, true);
  }

  std::optional<Unit> unit_containing(geryon::program::Address a) const override {
    if (!a.valid() || units_.empty()) return std::nullopt;
    auto it = units_.upper_bound(a);
    if (it == units_.begin()) return std::nullopt;
    --it;
    if (a > it->second.last) return std::nullopt;
    return it->second;
  }
  std::optional<Item> item(geryon::program::Address top, const std::vector<int>& path, bool) const override {
    if (top == big_top_ && path.size() == 1 && path[0] >= 0 && path[0] < big_count_) {
      Item it;
      it.address = geryon::program::Address{top.space, top.offset + static_cast<std::uint64_t>(path[0])};
      it.name = "[" + std::to_string(path[0]) + "]";
      return it;
    }
    const auto it = items_.find({top, path});
    if (it == items_.end()) return std::nullopt;
    return it->second;
  }
  std::vector<Item> children(geryon::program::Address top, const std::vector<int>& path, bool text) const override {
    std::vector<Item> out;
    for (int i = 0;; ++i) {
      std::vector<int> p = path;
      p.push_back(i);
      auto it = item(top, p, text);
      if (!it) break;
      out.push_back(*it);
    }
    return out;
  }
  std::vector<Ref> references_from(geryon::program::Address a) const override {
    const auto it = from_.find(a);
    return it != from_.end() ? it->second : std::vector<Ref>{};
  }
  std::vector<Ref> references_to(geryon::program::Address a) const override {
    const auto it = to_.find(a);
    return it != to_.end() ? it->second : std::vector<Ref>{};
  }
  std::vector<geryon::program::Address> referenced(geryon::program::Address first, geryon::program::Address last) const override {
    std::vector<geryon::program::Address> out;
    for (auto it = to_.lower_bound(first); it != to_.end() && it->first <= last; ++it) out.push_back(it->first);
    return out;
  }
  std::string label(geryon::program::Address a) const override { return "L_" + std::to_string(a.offset); }
  std::string code_label(geryon::program::Address a) const override { return "code_" + std::to_string(a.offset); }
  std::string address_text(geryon::program::Address a) const override { return std::to_string(a.offset); }
  std::uint64_t type_hash(geryon::program::Address a) const override { return hashes_.contains(a) ? hashes_.at(a) : 0; }
  std::map<geryon::program::Address, std::uint64_t> hashes_;
  std::map<geryon::program::Address, Unit> units_;

 private:
  const geryon::program::AddressSpace& s_;
  std::map<std::pair<geryon::program::Address, std::vector<int>>, Item> items_;
  std::map<geryon::program::Address, std::vector<Ref>> from_, to_;
  geryon::program::Address big_top_;
  int big_count_ = 0;
};

}  // namespace

TEST_CASE("the Data Graph explores as DegController does: leaves' references and pointers, to and inside, a pair one edge") {
  using geryon::program::Address;
  const auto space = ram(64);
  FakeData d(space);
  // A structure at 0x100: a pointer to 0x200, an int that refers to 0x300, an array whose
  // elements refer to code and to nowhere.
  d.unit(0x100, 0x10f);
  d.item(0x100, {}, 0x100, 16, 3);
  d.item(0x100, {0}, 0x100, 8, 0, true, 0x200);
  d.item(0x100, {1}, 0x108, 4, 0);
  d.item(0x100, {2}, 0x10c, 4, 2, false, std::nullopt, true);
  d.item(0x100, {2, 0}, 0x10c, 2, 0);
  d.item(0x100, {2, 1}, 0x10e, 2, 0);
  d.ref(0x108, 0x300, "DATA");
  d.ref(0x10c, 0x400, "READ");
  d.ref(0x10e, 0x9999, "DATA");
  // A pointer at 0x200 into the structure; an undefined byte at 0x300; an instruction at 0x400
  // that reads the structure; the structure exported (an entry point's reference).
  d.unit(0x200, 0x207);
  d.item(0x200, {}, 0x200, 8, 0, true, 0x104);
  d.ref(0x200, 0x104, "DATA");
  d.unit(0x300, 0x300);
  d.item(0x300, {}, 0x300, 1, 0);
  d.unit(0x400, 0x403, true);
  d.ref(0x400, 0x100, "READ");
  d.ref(std::nullopt, 0x100, "EXTERNAL_REF");

  // From inside the structure, the outermost data.
  CHECK_FALSE(DataExploration::start(d, d.at(0x400)));
  auto g = DataExploration::start(d, d.at(0x108));
  REQUIRE(g);
  CHECK(g->vertices()[static_cast<std::size_t>(g->root())].address == d.at(0x100));
  const auto at = [&](std::uint64_t o) { return g->find(d.at(o)); };
  // Add All Outgoing: every leaf's references, and the pointer's value; nothing for what no code
  // unit holds; code a vertex too.
  const std::vector<int> added = g->add_all_outgoing(d, g->root(), 1);
  CHECK(added.size() == 3);
  REQUIRE(at(0x200) >= 0);
  REQUIRE(at(0x400) >= 0);
  CHECK(g->vertices()[static_cast<std::size_t>(at(0x400))].code);
  CHECK(g->vertices()[static_cast<std::size_t>(at(0x300))].source == g->root());
  const int pointer_edge = g->edge_between(g->root(), at(0x200));
  REQUIRE(pointer_edge >= 0);
  REQUIRE(g->edges()[static_cast<std::size_t>(pointer_edge)].refs.size() == 1);
  CHECK(g->edges()[static_cast<std::size_t>(pointer_edge)].refs[0].type == "POINTER");
  CHECK(g->edges()[static_cast<std::size_t>(pointer_edge)].refs[0].from_path == std::vector<int>{0});
  CHECK(g->edges()[static_cast<std::size_t>(g->edge_between(g->root(), at(0x400)))].refs[0].from_path == std::vector<int>{2, 0});
  // Again: nothing new.
  CHECK(g->add_all_outgoing(d, g->root(), 1).empty());
  // One row's: the pointer at 0x200 into the structure, an edge back to it.
  CHECK(g->add_outgoing(d, at(0x200), {}).empty());
  CHECK(g->edge_between(at(0x200), g->root()) >= 0);
  // Add All Incoming: to its start and inside it, each from the code unit holding it; the entry
  // point's from none, which Ghidra throws on.
  CHECK(g->add_all_incoming(d, g->root(), 1).empty());
  CHECK(g->edge_between(at(0x400), g->root()) >= 0);
  CHECK(g->ghidra_fails() == std::optional<std::string>("no code unit at Entry Point"));
  CHECK(g->edges().size() == 5);
  // Delete: what was reached from it goes with it; the root never.
  const int gone = at(0x200);
  g->remove({g->root(), gone});
  CHECK(at(0x200) == -1);
  CHECK(g->live_vertices() == 3);
  CHECK(g->edge_between(g->root(), gone) == -1);
  CHECK(g->edge_between(g->root(), at(0x300)) >= 0);

  // Two levels deep: what the first level's data refers to as well.
  auto deep = DataExploration::start(d, d.at(0x100));
  REQUIRE(deep);
  CHECK(deep->add_all_outgoing(d, deep->root(), 2).size() == 3);
  const int back = deep->edge_between(deep->find(d.at(0x200)), deep->root());
  REQUIRE(back >= 0);
  CHECK(deep->edges()[static_cast<std::size_t>(back)].refs[0].to == d.at(0x104));
  // Another root: the sources found again from it.
  const int p = deep->find(d.at(0x200));
  deep->set_root(p);
  CHECK(deep->root() == p);
  CHECK(deep->vertices()[0].source == p);
  CHECK(deep->vertices()[static_cast<std::size_t>(deep->find(d.at(0x300)))].source == 0);
  CHECK(deep->descendants(0).size() == 2);
  // The program changed: the undefined byte is gone, a type changed under 0x200.
  d.units_.erase(d.at(0x300));
  d.hashes_[d.at(0x200)] = 7;
  CHECK(deep->refresh(d, false));
  CHECK(deep->find(d.at(0x300)) == -1);
  CHECK(deep->refresh(d, true));
  CHECK(deep->live_vertices() == 1);

  // Where an incoming reference's row is: the innermost item starting there.
  CHECK(DataExploration::path_at(d, d.at(0x100), d.at(0x10e)) == std::vector<int>{2, 1});
  CHECK(DataExploration::path_at(d, d.at(0x100), d.at(0x100)).empty());
  CHECK(DataExploration::path_at(d, d.at(0x100), d.at(0x101)).empty());

  // Rows: the item, then what's open; an array of more than 100 in groups of 100, of 100 groups.
  CHECK(data_rows(d, d.at(0x100), {}).size() == 1);
  const std::vector<DataRow> open = data_rows(d, d.at(0x100), {DataRowKey{}, DataRowKey{{2}}});
  REQUIRE(open.size() == 6);
  CHECK(open[1].outgoing);
  CHECK(open[3].expandable);
  CHECK(open[5].key.path == std::vector<int>{2, 1});
  CHECK(open[5].indent == 2);
  // A pointer to nothing in the program (a null one) has nowhere to go.
  d.unit(0x500, 0x507);
  d.item(0x500, {}, 0x500, 8, 0, true, 0);
  CHECK_FALSE(data_rows(d, d.at(0x500), {})[0].outgoing);
  CHECK(data_rows(d, d.at(0x200), {})[0].outgoing);
  d.big_array(0x1000, 250);
  const std::vector<DataRow> groups = data_rows(d, d.at(0x1000), {DataRowKey{}});
  REQUIRE(groups.size() == 4);
  CHECK(groups[1].name == "[0 - 99]");
  CHECK(groups[3].name == "[200 - 249]");
  CHECK(data_rows(d, d.at(0x1000), {DataRowKey{}, DataRowKey{{}, 200, 50}}).size() == 54);
  d.big_array(0x100000, 25000);
  const std::vector<DataRow> big = data_rows(d, d.at(0x100000), {DataRowKey{}, DataRowKey{{}, 0, 10000}});
  REQUIRE(big.size() == 1 + 3 + 100);
  CHECK(big[1].name == "[0 - 9999]");
  CHECK(big[2].name == "[0 - 99]");
  CHECK(big[103].name == "[20000 - 24999]");
}

TEST_CASE("the block cache keeps the blocks over an address in the order they came, as AddressObjectMap") {
  using geryon::program::Address;
  const auto space = ram(64), other = ram(16);
  const auto at = [&](std::uint64_t offset) { return Address{&space, offset}; };
  const Kept a{1, 1}, b{2, 2}, c{3, 1}, d{4, 4}, e{5, 5};
  BlockCache<Kept, SameKey> cache;
  cache.add(&a, at(0x10), at(0x1f));
  cache.add(&b, at(0x18), at(0x27));
  CHECK(ids(cache.at(at(0x12))) == std::vector<int>{1});
  CHECK(ids(cache.at(at(0x18))) == std::vector<int>{1, 2});
  CHECK(ids(cache.at(at(0x1f))) == std::vector<int>{1, 2});
  CHECK(ids(cache.at(at(0x20))) == std::vector<int>{2});
  CHECK(cache.at(at(0x28)).empty());
  CHECK(cache.at(at(0x0f)).empty());
  CHECK(cache.first(at(0x1a)) == &a);
  // One equal to a block already there isn't added where that one is, but is elsewhere.
  cache.add(&c, at(0x10), at(0x30));
  CHECK(ids(cache.at(at(0x12))) == std::vector<int>{1});
  CHECK(ids(cache.at(at(0x20))) == std::vector<int>{2, 3});
  CHECK(ids(cache.at(at(0x2c))) == std::vector<int>{3});
  // A set of ranges, gaps between them left as they were.
  geryon::program::AddressSet set;
  set.add(at(0x40), at(0x41));
  set.add(at(0x50), at(0x50));
  cache.add(&d, set);
  CHECK(ids(cache.at(at(0x41))) == std::vector<int>{4});
  CHECK(cache.at(at(0x42)).empty());
  CHECK(cache.first(at(0x50)) == &d);
  // The end of a space, and another space's same offsets.
  cache.add(&e, Address{&other, 0xfff0}, Address{&other, 0xffff});
  CHECK(cache.first(Address{&other, 0xffff}) == &e);
  CHECK(cache.at(Address{&other, 0x12}).empty());
  CHECK(cache.first(at(0xfff0)) == nullptr);
}

TEST_CASE("the block models go by Ghidra's names, as the block model service lists them") {
  CHECK(block_model_names() == std::vector<std::string_view>{"Simple Block", "Basic Block", "Multiple Entry", "Overlapped Code", "Isolated Entry", "Partitioned Code"});
  // The default first, then the rest by name.
  CHECK(subroutine_model_names() == std::vector<std::string_view>{"Multiple Entry", "Isolated Entry", "Overlapped Code", "Partitioned Code"});
  CHECK(service_block_model_names() == std::vector<std::string_view>{"Simple Block"});
  CHECK(is_subroutine_model("Partitioned Code"));
  CHECK_FALSE(is_subroutine_model("Basic Block"));
  CHECK_FALSE(is_subroutine_model("Partitioned"));
}

TEST_CASE("Partitioned Code splits a subroutine where what two ways in reach meets") {
  const auto parts = [](int n, const Edges& edges, std::vector<bool> tagged) {
    std::vector<std::pair<std::vector<int>, int>> out;
    for (const Partition& p : partition_graph(n, edges, std::move(tagged))) out.emplace_back(p.vertices, p.entry);
    return out;
  };
  using Parts = std::vector<std::pair<std::vector<int>, int>>;
  // 0 and 2 both reach 3: 3 is a way in of its own, and what it reaches goes with it.
  CHECK(parts(5, {{0, 1}, {1, 3}, {2, 3}, {3, 4}}, {true, false, true, false, false}) == Parts{{{0, 1}, 0}, {{2}, 2}, {{3, 4}, 3}});
  // A loop nothing reaches, hanging off what's reached, stays with it.
  CHECK(parts(4, {{0, 1}, {2, 3}, {3, 2}, {3, 1}}, {true, false, false, false}) == Parts{{{0, 1, 2, 3}, 0}});
  // A source that wasn't a way in: no entry (Ghidra makes one up at the lowest address).
  CHECK(parts(2, {{0, 1}}, {false, false}) == Parts{{{0, 1}, -1}});
  // Splitting goes on until nothing is reached two ways: here, the whole loop.
  CHECK(parts(4, {{0, 1}, {1, 2}, {2, 1}, {3, 2}}, {true, false, false, true}) == Parts{{{0}, 0}, {{1}, 1}, {{2}, 2}, {{3}, 3}});
}

TEST_CASE("Scoped Flow selects what a block dominates, or post-dominates, as Ghidra's dominance does") {
  const auto scoped = [](int n, const Edges& edges, int from, int entry, bool forward, const char* fails) {
    std::optional<std::string> failed;
    std::vector<int> out = scoped_flow_vertices(n, edges, from, entry, forward, &failed);
    CHECK(failed == (fails != nullptr ? std::optional<std::string>(fails) : std::nullopt));
    return out;
  };
  using V = std::vector<int>;
  const Edges diamond{{0, 1}, {0, 2}, {1, 3}, {2, 3}};
  CHECK(scoped(4, diamond, 0, 0, true, nullptr) == V{0, 1, 2, 3});
  CHECK(scoped(4, diamond, 1, 0, true, nullptr) == V{1});
  CHECK(scoped(4, diamond, 3, 0, false, nullptr) == V{0, 1, 2, 3});
  CHECK(scoped(4, diamond, 1, 0, false, nullptr) == V{1});
  const Edges loop{{0, 1}, {1, 2}, {2, 1}, {2, 3}};
  CHECK(scoped(4, loop, 1, 0, true, nullptr) == V{1, 2, 3});
  CHECK(scoped(4, loop, 2, 0, false, nullptr) == V{0, 1, 2});
  CHECK(scoped(4, loop, 1, 0, false, nullptr) == V{0, 1});
  // Two sources: a root before both, as Ghidra's dummy.
  CHECK(scoped(4, {{0, 2}, {1, 2}, {2, 3}}, 2, 0, true, nullptr) == V{2, 3});
  CHECK(scoped(4, {{0, 2}, {1, 2}, {2, 3}}, 0, 0, true, nullptr) == V{0});

  // Where Ghidra throws. The entry a loop's target, and nothing dead: no source; the entry is
  // the root.
  const Edges entry_loop{{0, 1}, {1, 0}, {1, 2}};
  CHECK(scoped(3, entry_loop, 0, 0, true, "no source") == V{0, 1, 2});
  CHECK(scoped(3, entry_loop, 1, 0, true, "no source") == V{1, 2});
  CHECK(scoped(3, entry_loop, 2, 0, false, "no source") == V{0, 1, 2});
  CHECK(scoped(1, {{0, 0}}, 0, 0, true, "no source") == V{0});
  // No way out: forward is as it would be; reverse has nothing to work back from.
  const Edges endless{{0, 1}, {1, 2}, {2, 1}};
  CHECK(scoped(3, endless, 1, 0, true, "no sink") == V{1, 2});
  CHECK(scoped(3, endless, 1, 0, false, "no sink") == V{1});
  // A loop nothing reaches: it's left out.
  const Edges stray{{0, 1}, {2, 3}, {3, 2}, {3, 1}};
  CHECK(scoped(4, stray, 0, 0, true, "unreachable") == V{0, 1});
  CHECK(scoped(4, stray, 2, 0, true, "unreachable") == V{2});
  // Dead code the only source, the entry a loop's target: the entry joins the roots.
  CHECK(scoped(4, {{0, 1}, {1, 0}, {2, 3}}, 0, 0, true, "unreachable") == V{0, 1});
}

namespace {

namespace calls = geryon::analysis::calls;
using geryon::program::Address;
using geryon::program::Function;

/// A made-up program for the call API, read as a Reader reads one: functions (their bodies all
/// instructions), references in the order they were made, call instructions, defined data and
/// symbols.
class Fake final : public calls::Reader {
 public:
  Fake() {
    ram_.name = "ram";
    ram_.bits = 32;
    ext_.name = "EXTERNAL";
    ext_.type = geryon::program::SpaceType::External;
    ext_.bits = 32;
  }
  [[nodiscard]] Address at(std::uint64_t offset) const { return {&ram_, offset}; }
  [[nodiscard]] Address ext(std::uint64_t offset) const { return {&ext_, offset}; }

  const Function& add(const std::string& name, std::uint64_t first, std::uint64_t last) {
    Function& f = functions_.emplace_back();
    f.id = static_cast<std::int64_t>(functions_.size());
    f.entry = at(first);
    f.body = {{at(first), at(last)}};
    for (std::uint64_t o = first; o <= last; ++o) code_.insert(o);
    names_[f.id] = name;
    return f;
  }
  const Function& add_external(const std::string& name, std::uint64_t offset, const std::string& library) {
    Function& f = functions_.emplace_back();
    f.id = static_cast<std::int64_t>(functions_.size());
    f.entry = ext(offset);
    f.external = true;
    names_[f.id] = name;
    libraries_[f.id] = library;
    return f;
  }
  void thunk(const Function& t, const Function& target) {
    for (Function& f : functions_) {
      if (f.id == t.id) f.thunked = target.id;
    }
  }
  void ref(std::uint64_t from, Address to, const std::string& type, int op = 0, bool primary = true) {
    const auto [it, fresh] = types_.try_emplace(type, static_cast<int>(types_.size()));
    refs_.push_back({at(from), to, op, it->second, primary});
    const geryon::program::FlowTypeInfo info = geryon::program::flow_type_info(type);
    calls::Ref& r = refs_.back();
    r.call = info.call;
    r.jump = info.jump;
    r.computed = info.computed;
    r.flow = geryon::program::is_flow_ref_type(type);
    r.write = geryon::program::is_write_ref_type(type);
  }
  void call_at(std::uint64_t a) { call_instructions_.insert(a); }
  void data(std::uint64_t start, std::uint64_t length, bool pointer, bool string = false) {
    data_[start] = {length, pointer, string};
    for (std::uint64_t o = start; o < start + length; ++o) code_.erase(o);
  }
  void exported(std::uint64_t a) { exports_.push_back(at(a)); }

  [[nodiscard]] std::vector<const Function*> functions() const override {
    std::vector<const Function*> out;
    for (const Function& f : functions_) out.push_back(&f);
    return out;
  }
  [[nodiscard]] const Function* function(std::int64_t id) const override {
    for (const Function& f : functions_) {
      if (f.id == id) return &f;
    }
    return nullptr;
  }
  [[nodiscard]] const Function* function_at(Address a) const override {
    for (const Function& f : functions_) {
      if (f.entry == a) return &f;
    }
    return nullptr;
  }
  [[nodiscard]] const Function* function_containing(Address a) const override {
    for (const Function& f : functions_) {
      for (const auto& [first, last] : f.body) {
        if (a.space == first.space && first <= a && a <= last) return &f;
      }
    }
    return nullptr;
  }
  [[nodiscard]] std::vector<const Function*> thunks_of(const Function& target) const override {
    std::vector<const Function*> out;
    for (const Function& f : functions_) {
      if (f.thunked == target.id) out.push_back(&f);
    }
    return out;
  }
  [[nodiscard]] std::string name(const Function& f, bool full) const override {
    const auto lib = libraries_.find(f.id);
    return full && lib != libraries_.end() ? lib->second + "::" + names_.at(f.id) : names_.at(f.id);
  }
  [[nodiscard]] std::string library(const Function& f) const override {
    const auto lib = libraries_.find(f.id);
    return lib != libraries_.end() ? lib->second : std::string();
  }
  [[nodiscard]] std::vector<Address> exports() const override { return exports_; }
  void references_from(Address first, Address last, const std::function<bool(const calls::Ref&)>& visit) const override {
    std::vector<calls::Ref> sorted;
    for (const calls::Ref& r : refs_) {
      if (r.from.space == first.space && first <= r.from && r.from <= last) sorted.push_back(r);
    }
    std::ranges::stable_sort(sorted, {}, &calls::Ref::from);
    for (const calls::Ref& r : sorted) {
      if (!visit(r)) return;
    }
  }
  [[nodiscard]] std::vector<calls::Ref> references_to(Address a) const override {
    std::vector<calls::Ref> out;
    for (const calls::Ref& r : refs_) {
      if (r.to == a) out.push_back(r);
    }
    return out;
  }
  [[nodiscard]] std::optional<calls::Ref> primary_reference(Address a, int op) const override {
    for (const calls::Ref& r : refs_) {
      if (r.from == a && r.op == op && r.primary) return r;
    }
    return std::nullopt;
  }
  [[nodiscard]] bool is_call_instruction(Address a) const override { return a.space == &ram_ && call_instructions_.contains(a.offset); }
  [[nodiscard]] bool in_instruction(Address a) const override { return a.space == &ram_ && code_.contains(a.offset); }
  [[nodiscard]] std::optional<Data> data_at(Address a) const override {
    const auto it = data_.find(a.offset);
    if (a.space != &ram_ || it == data_.end()) return std::nullopt;
    return Data{a, it->second.pointer};
  }
  [[nodiscard]] std::optional<Data> data_containing(Address a) const override {
    if (a.space != &ram_) return std::nullopt;
    for (const auto& [start, d] : data_) {
      if (start <= a.offset && a.offset < start + d.length) return Data{at(start), d.pointer};
    }
    return std::nullopt;
  }
  [[nodiscard]] bool has_string(Address start) const override {
    const auto it = data_.find(start.offset);
    return start.space == &ram_ && it != data_.end() && it->second.string;
  }
  [[nodiscard]] std::optional<Symbol> primary_symbol(Address a) const override {
    if (const Function* f = function_at(a)) return Symbol{names_.at(f->id), true};
    return std::nullopt;
  }

 private:
  struct Defined {
    std::uint64_t length = 0;
    bool pointer = false, string = false;
  };
  geryon::program::AddressSpace ram_, ext_;
  std::deque<Function> functions_;
  std::map<std::int64_t, std::string> names_, libraries_;
  std::map<std::string, int> types_;
  std::vector<calls::Ref> refs_;
  std::set<std::uint64_t> call_instructions_, code_;
  std::map<std::uint64_t, Defined> data_;
  std::vector<Address> exports_;
};

/// main calls helper twice, puts through its thunk, exit through a pointer (an import's), takes
/// callback's address and tail-jumps to tail; helper calls main and itself; a vtable holds
/// callback; main reads a string and writes a global.
struct Sample {
  Fake p;
  const Function& main = p.add("main", 0x1000, 0x10ff);
  const Function& helper = p.add("helper", 0x2000, 0x20ff);
  const Function& puts_thunk = p.add("puts", 0x3000, 0x3005);
  const Function& callback = p.add("callback", 0x4000, 0x40ff);
  const Function& tail = p.add("tail", 0x4100, 0x41ff);
  const Function& puts = p.add_external("puts", 0x10, "libc.so.6");
  const Function& exit = p.add_external("exit", 0x20, "libc.so.6");
  Sample() {
    p.thunk(puts_thunk, puts);
    for (const std::uint64_t a : {0x1010, 0x1020, 0x1030, 0x1040, 0x2010, 0x2020}) p.call_at(a);
    p.ref(0x1010, helper.entry, "UNCONDITIONAL_CALL");
    p.ref(0x1020, helper.entry, "UNCONDITIONAL_CALL");
    p.ref(0x1030, puts_thunk.entry, "UNCONDITIONAL_CALL");
    p.ref(0x1040, p.at(0x5000), "COMPUTED_CALL");
    p.ref(0x1050, callback.entry, "DATA", 1);
    p.ref(0x1060, p.at(0x6000), "READ", 1);
    p.ref(0x1070, p.at(0x8000), "WRITE", 0);
    p.ref(0x10f0, tail.entry, "UNCONDITIONAL_JUMP");
    p.ref(0x2010, main.entry, "UNCONDITIONAL_CALL");
    p.ref(0x2020, helper.entry, "UNCONDITIONAL_CALL");
    p.ref(0x3000, puts.entry, "COMPUTED_CALL_TERMINATOR");
    p.data(0x5000, 4, true);
    p.ref(0x5000, exit.entry, "DATA");
    p.data(0x6000, 6, false, true);
    p.data(0x7000, 4, true);
    p.ref(0x7000, callback.entry, "DATA");
  }
};

std::vector<std::string> names(const Fake& p, const std::vector<calls::Call>& list, bool callers) {
  std::vector<std::string> out;
  for (const calls::Call& c : list) {
    const Function* f = callers ? c.caller : c.callee;
    out.push_back(f != nullptr ? p.name(*f, false) : "-");
  }
  return out;
}

using Names = std::vector<std::string>;

}  // namespace

TEST_CASE("callers and callees: calls, thunks folded or not, pointers, tail jumps and addresses taken") {
  Sample s;
  const Fake& p = s.p;
  // By default: calls, computed calls and calls through pointers, externals, thunks folded.
  const std::vector<calls::Call> out = calls::callees(p, s.main);
  CHECK(names(p, out, false) == Names{"helper", "puts", "exit"});
  CHECK(out[0].count() == 2);
  CHECK(out[1].callee == &s.puts);
  CHECK(out[1].sites.front().via == &s.puts_thunk);
  CHECK(out[2].only(calls::Kind::Pointer));
  CHECK(out[2].sites.front().to == p.at(0x5000));  // the call's reference, to the pointer
  // Each kind a filter of its own.
  calls::Filter all;
  all.tail_jumps = all.address_taken = true;
  CHECK(names(p, calls::callees(p, s.main, all), false) == Names{"helper", "puts", "exit", "callback", "tail"});
  calls::Filter no_externals;
  no_externals.externals = false;
  CHECK(names(p, calls::callees(p, s.main, no_externals), false) == Names{"helper"});
  // Not folding: the thunk is called, and its one call is what it thunks.
  calls::Filter literal;
  literal.fold_thunks = false;
  CHECK(names(p, calls::callees(p, s.main, literal), false) == Names{"helper", "puts", "exit"});
  CHECK(calls::callees(p, s.main, literal)[1].callee == &s.puts_thunk);
  const std::vector<calls::Call> link = calls::callees(p, s.puts_thunk, literal);
  REQUIRE(link.size() == 1);
  CHECK((link[0].callee == &s.puts && link[0].only(calls::Kind::Thunk) && link[0].sites[0].from == p.at(0x3000)));
  // Folding, a thunk's jump on isn't a call.
  CHECK(calls::callees(p, s.puts_thunk).empty());

  // Callers, by their first calls; the thunk's own jump isn't one.
  CHECK(names(p, calls::callers(p, s.helper), true) == Names{"main", "helper"});
  const std::vector<calls::Call> of_puts = calls::callers(p, s.puts);
  CHECK(names(p, of_puts, true) == Names{"main"});
  CHECK(of_puts[0].sites[0].from == p.at(0x1030));
  CHECK(names(p, calls::callers(p, s.puts, literal), true) == Names{"puts"});  // its thunk
  // Through the pointer, found from the pointer's reference.
  const std::vector<calls::Call> of_exit = calls::callers(p, s.exit);
  REQUIRE(of_exit.size() == 1);
  CHECK((of_exit[0].caller == &s.main && of_exit[0].only(calls::Kind::Pointer)));
  // An address taken: by main's code, and by the vtable, which no function holds.
  CHECK(calls::callers(p, s.callback).empty());
  CHECK(names(p, calls::callers(p, s.callback, all), true) == Names{"main", "-"});
  CHECK(names(p, calls::callers(p, s.tail, all), true) == Names{"main"});
  CHECK(calls::callers(p, s.tail, all)[0].only(calls::Kind::Jump));

  // Both ways agree: every callee's callers have the caller. (An import's thunk whose address is
  // taken isn't the import's address taken, either way.)
  s.p.ref(0x1058, s.puts_thunk.entry, "DATA", 1);
  for (const Function* f : p.functions()) {
    for (const calls::Call& c : calls::callees(p, *f, all)) {
      const std::vector<calls::Call> back = calls::callers(p, *c.callee, all);
      CHECK(std::ranges::any_of(back, [&](const calls::Call& b) { return b.caller == f && b.count() == c.count(); }));
    }
  }
}

TEST_CASE("call tree children are Ghidra's: unified, calls only, external through a pointer, dead ends") {
  Sample s;
  Fake& p = s.p;
  p.call_at(0x1080);
  p.ref(0x1080, p.at(0x9000), "UNCONDITIONAL_CALL");  // a call to nothing known: a dead end
  const auto shown = [&](const calls::TreeChildren& c) {
    std::vector<std::string> out;
    for (const calls::TreeNode& n : c.nodes) {
      const char* kind = n.kind == calls::NodeKind::External ? "ext " : n.kind == calls::NodeKind::DeadEnd ? "dead " : "";
      out.push_back(kind + n.name + "@" + n.source.str() + (n.call ? "" : " (ref)"));
    }
    return out;
  };
  // Ghidra's defaults: one node per function (helper's two calls one node), calls only (the
  // address taken and the jump left out), exit through the pointer as an external node.
  calls::TreeChildren out = calls::outgoing_children(p, s.main);
  CHECK(shown(out) == Names{"helper@ram:1010", "puts@ram:1030", "ext exit@ram:1040", "dead 00009000@ram:1080"});
  CHECK(out.nodes[0].sites == std::vector<Address>{p.at(0x1010), p.at(0x1020)});
  CHECK_FALSE(out.ghidra_fails);
  // Non-calls and duplicates allowed.
  calls::TreeOptions everything;
  everything.filter_non_calls = everything.filter_duplicates = false;
  CHECK(shown(calls::outgoing_children(p, s.main, everything)) ==
        Names{"helper@ram:1010", "helper@ram:1020", "puts@ram:1030", "ext exit@ram:1040", "callback@ram:1050 (ref)", "dead 00009000@ram:1080",
              "tail@ram:10f0 (ref)"});
  // A thunk's child is what it thunks, through a reference that isn't a call: Filter Non-calls
  // hides it, as Ghidra does.
  CHECK(calls::outgoing_children(p, s.puts_thunk).nodes.empty());
  CHECK(shown(calls::outgoing_children(p, s.puts_thunk, everything)) == Names{"ext puts@ram:3000 (ref)"});
  // Filter Thunks: the thunk shown as its target.
  calls::TreeOptions no_thunks;
  no_thunks.filter_thunks = true;
  CHECK(shown(calls::outgoing_children(p, s.main, no_thunks))[1] == "ext puts@ram:1030");

  // Incoming: the callers, and the thunks (with Filter Thunks, the thunks' callers instead).
  CHECK(shown(calls::incoming_children(p, s.helper)) == Names{"main@ram:1010", "helper@ram:2020"});
  CHECK(shown(calls::incoming_children(p, s.puts)) == Names{"puts@ram:3000"});
  CHECK(shown(calls::incoming_children(p, s.puts, no_thunks)) == Names{"main@ram:1030"});
  CHECK(calls::incoming_root_name(p, s.helper) == "Incoming References - helper");

  // A call and a reference from one address: the call is kept, and a non-call sorts first.
  p.call_at(0x1090);
  p.ref(0x1090, s.callback.entry, "DATA", 1);
  p.ref(0x1090, s.callback.entry, "UNCONDITIONAL_CALL", 0);
  p.ref(0x1090, s.tail.entry, "DATA", 2);
  const Names mixed = shown(calls::outgoing_children(p, s.main, everything));
  CHECK(std::ranges::find(mixed, "callback@ram:1090") != mixed.end());
  CHECK(std::ranges::find(mixed, "callback@ram:1090 (ref)") == mixed.end());
  const auto at = std::ranges::find(mixed, "tail@ram:1090 (ref)");
  CHECK((at != mixed.end() && at + 1 != mixed.end() && *(at + 1) == "callback@ram:1090"));

  // A call through a pointer that refers to nothing: Ghidra throws there.
  p.call_at(0x10a0);
  p.data(0x5100, 4, true);
  p.ref(0x10a0, p.at(0x5100), "COMPUTED_CALL");
  out = calls::outgoing_children(p, s.main);
  CHECK(out.ghidra_fails.has_value());
  // Unify Functions keeps one dead end of a node's: Ghidra's map of nodes by function has them
  // all under no function.
  const auto dead = std::ranges::find_if(out.nodes, [](const calls::TreeNode& n) { return n.kind == calls::NodeKind::DeadEnd; });
  REQUIRE(dead != out.nodes.end());
  CHECK(dead->sites == std::vector<Address>{p.at(0x1080), p.at(0x10a0)});
  const Names apart = shown(calls::outgoing_children(p, s.main, everything));
  CHECK(std::ranges::find(apart, "dead 00005100@ram:10a0") != apart.end());

  CHECK(calls::tree_function(p, p.at(0x1012)) == &s.main);
  CHECK(calls::popup_tree_function(p, p.at(0x1010)) == &s.helper);
  CHECK(calls::in_path({&s.main, &s.helper}, &s.main));
}

TEST_CASE("the Function Call Graph's sets and its bow tie, level by level") {
  Sample s;
  const Fake& p = s.p;
  // getCalledFunctions: call references to an entry only (not through the pointer).
  CHECK(calls::called_functions(p, s.main) == std::vector<const Function*>{&s.helper, &s.puts_thunk});
  CHECK(calls::calling_functions(p, s.main) == std::vector<const Function*>{&s.helper});
  CHECK(calls::calling_functions(p, s.puts) == std::vector<const Function*>{&s.puts_thunk});
  const calls::BowTie tie = calls::bow_tie(p, s.main, 2, 2);
  // helper calls main and is called by it: a caller, since callers are placed first.
  CHECK(tie.callers == std::vector<std::vector<const Function*>>{{&s.helper}, {}});
  CHECK(tie.callees == std::vector<std::vector<const Function*>>{{&s.puts_thunk}, {&s.puts}});
  CHECK(tie.too_many_callers.empty());
}

TEST_CASE("the explorer's graph: depths apart, +N more, libraries, recursion and data") {
  Sample s;
  const Fake& p = s.p;
  calls::GraphRequest request;
  request.center = s.main.entry;
  request.options.per_vertex = 1;
  std::optional<calls::CallGraph> g = calls::build_call_graph(p, request);
  REQUIRE(g);
  const auto vertex = [&](const Function& f) { return g->vertex_of(f.entry); };
  // helper is a caller (callers come first) and so not a new callee; puts is the next; exit is cut.
  CHECK(g->vertices.size() == 3);
  CHECK(g->vertices[vertex(s.helper)].level == -1);
  CHECK(g->vertices[vertex(s.puts)].level == 1);
  CHECK(g->vertices[g->center].more_callees == 1);
  CHECK(g->vertices[g->center].callees == 3);
  // main and helper call each other: one recursion.
  REQUIRE(g->recursion.size() == 1);
  CHECK(g->recursion[0].size() == 2);
  // Shown further, and the caller opened as well (a caller opens callers only).
  request.opened[s.main.entry].more_callees = 1;
  request.opened[s.helper.entry].callers = true;
  g = calls::build_call_graph(p, request);
  REQUIRE(g);
  CHECK(g->vertices.size() == 4);
  CHECK(g->vertices[g->center].more_callees == 0);
  CHECK(g->vertices[vertex(s.helper)].callers_open);
  // Each edge a call, with its count; the edge back from helper to main touches the center.
  std::size_t to_helper = 0;
  for (std::size_t e = 0; e < g->edges.size(); ++e) {
    const geryon::graph::Edge& edge = g->graph.edge(static_cast<geryon::graph::EdgeId>(e));
    if (edge.from == g->center && edge.to == vertex(s.helper)) to_helper = g->edges[e].call.count();
  }
  CHECK(to_helper == 2);
  // Externals as their library; the globals and strings main uses.
  request = {};
  request.center = s.main.entry;
  request.options.group_externals = true;
  request.options.data = true;
  g = calls::build_call_graph(p, request);
  REQUIRE(g);
  std::size_t libraries = 0, strings = 0, globals = 0;
  for (const calls::CallGraph::Vertex& v : g->vertices) {
    libraries += v.kind == calls::CallGraph::Vertex::Kind::Library ? 1 : 0;
    strings += v.kind == calls::CallGraph::Vertex::Kind::Data && v.string ? 1 : 0;
    globals += v.kind == calls::CallGraph::Vertex::Kind::Data && !v.string ? 1 : 0;
  }
  CHECK(libraries == 1);
  CHECK(strings == 1);
  CHECK(globals == 1);
  // A thunk at the center is its target, folding.
  request = {};
  request.center = s.puts_thunk.entry;
  g = calls::build_call_graph(p, request);
  REQUIRE(g);
  CHECK(g->vertices[g->center].function == &s.puts);
  CHECK_FALSE(calls::build_call_graph(p, calls::GraphRequest{p.at(0x1234), {}, {}}));
}

TEST_CASE("data uses: a function's strings and globals, not its calls or code") {
  Sample s;
  const std::vector<calls::DataUse> uses = calls::data_uses(s.p, s.main);
  REQUIRE(uses.size() == 2);
  CHECK((uses[0].address == s.p.at(0x6000) && uses[0].string && uses[0].sites == std::vector<Address>{s.p.at(0x1060)}));
  CHECK((uses[1].address == s.p.at(0x8000) && !uses[1].string));
  CHECK(calls::data_uses(s.p, s.main, true, false).size() == 1);
}

TEST_CASE("the path finder: waypoints, exclusions, depth and shortest, and what reaches from an export") {
  Fake p;
  const Function& a = p.add("a", 0x100, 0x1ff);
  const Function& b = p.add("b", 0x200, 0x2ff);
  const Function& c = p.add("c", 0x300, 0x3ff);
  const Function& d = p.add("d", 0x400, 0x4ff);
  const Function& e = p.add("e", 0x500, 0x5ff);
  std::uint64_t site = 0;
  const auto call = [&](const Function& from, const Function& to) {
    p.ref(from.entry.offset + 0x10 + site++, to.entry, "UNCONDITIONAL_CALL");
  };
  call(a, b);
  call(a, c);
  call(b, c);
  call(b, d);
  call(c, d);
  call(d, e);
  call(e, b);  // a cycle: b d e
  p.exported(0x100);
  p.exported(0x300);
  const calls::CallIndex index = calls::CallIndex::build(p);
  CHECK(index.graph().edge_count() == 7);
  const auto paths = [&](calls::PathQuery q) {
    std::vector<std::string> out;
    for (const auto& path : calls::find_paths(index, q).paths) {
      std::string text;
      for (const Function* f : path) text += p.name(*f, false);
      out.push_back(text);
    }
    return out;
  };
  const auto between = [](const Function& from, const Function& to) {
    calls::PathQuery q;
    q.from = &from;
    q.to = &to;
    return q;
  };
  calls::PathQuery q = between(a, d);
  CHECK(paths(q) == Names{"abd", "acd", "abcd"});  // fewest calls first
  q.shortest = true;
  CHECK(paths(q) == Names{"abd", "acd"});
  q.shortest = false;
  q.through = {&c};
  CHECK(paths(q) == Names{"acd", "abcd"});
  q.through = {};
  q.excluded = {&b};
  CHECK(paths(q) == Names{"acd"});
  q.excluded = {};
  q.max_depth = 2;
  CHECK(paths(q) == Names{"abd", "acd"});
  q.max_depth = 12;
  q.max_paths = 1;
  const calls::PathResult one = calls::find_paths(index, q);
  CHECK((one.paths.size() == 1 && one.cut));
  // Through the cycle and back: b to b isn't a path, nor is anything met twice.
  CHECK(paths(between(e, c)) == Names{"ebc"});
  CHECK(paths(between(d, a)).empty());
  CHECK(paths(between(a, a)) == Names{"a"});
  // From the exports: c in one call, a in two.
  std::vector<std::string> reached;
  for (const auto& path : calls::paths_from_exports(index, d).paths) {
    std::string text;
    for (const Function* f : path) text += p.name(*f, false);
    reached.push_back(text);
  }
  CHECK(reached == Names{"cd", "abd"});
}

TEST_CASE("a symbol store's compressed PDB is read from what it holds, unpacked; one holding another file is refused") {
  namespace fs = std::filesystem;
  namespace pdb = geryon::analysis::pdb;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const fs::path corpus = env != nullptr ? fs::path(env) : fs::path(std::getenv("HOME")) / "geryon-corpus";
  const fs::path file = corpus / "bin/pe-pdb/i686-pc-windows-msvc/dll/pe_pdb_dll.pdb";
  if (!fs::exists(file)) return;
  const auto ids = pdb::pdb_identifiers(file);
  REQUIRE(ids.has_value());
  const pdb::SymbolFileInfo info{"pe_pdb_dll.pdb", *ids};
  // A level 1 store whose one file for it is compressed: <name>/<GUID><age>/pe_pdb_dll.pd_.
  const geryon::test::TempDir d;
  const fs::path store = d.path() / "store";
  fs::create_directories(store / "000admin");
  std::ofstream(store / "pingme.txt") << "";
  const fs::path where = store / "pe_pdb_dll.pdb" / info.unique_dir_name();
  fs::create_directories(where);
  std::ofstream(where / "pe_pdb_dll.pd_") << "MSCF";
  pdb::SymbolSearch search;
  search.storage = store.string();
  // Nothing to unpack it with: refused, and why.
  pdb::set_cab_unpacker(nullptr);
  std::string why;
  CHECK_FALSE(pdb::find_pdb(info, search, &why).has_value());
  CHECK(why.find("can't be unpacked") != std::string::npos);
  // Unpacked: the search gives what it holds.
  fs::create_directories(d.path() / "cache");
  fs::copy_file(file, d.path() / "cache" / "pe_pdb_dll.pdb");
  fs::path asked;
  pdb::set_cab_unpacker([&](const fs::path& cab) -> geryon::Result<fs::path> {
    asked = cab;
    return d.path() / "cache" / "pe_pdb_dll.pdb";
  });
  const auto found = pdb::find_pdb(info, search, &why);
  REQUIRE(found.has_value());
  CHECK(*found == d.path() / "cache" / "pe_pdb_dll.pdb");
  CHECK(asked == where / "pe_pdb_dll.pd_");
  // A CAB that holds some other file isn't the one it's named for.
  pdb::set_cab_unpacker([&](const fs::path&) -> geryon::Result<fs::path> { return d.path() / "cache" / "other.pdb"; });
  why.clear();
  CHECK_FALSE(pdb::find_pdb(info, search, &why).has_value());
  CHECK(why.find("not the file it's named for") != std::string::npos);
  pdb::set_cab_unpacker(nullptr);
}

TEST_CASE("JNI names, descriptors and the interface table, as the JNI specification has them") {
  using jni::demangle;
  using jni::parse_descriptor;
  const auto add = demangle("Java_corpus_Natives_add");
  REQUIRE(add);
  CHECK(add->class_name == "corpus.Natives");
  CHECK(add->method == "add");
  CHECK_FALSE(add->arguments);
  // An overload's arguments after "__"; "_1" '_', "_2" ';', "_3" '[', "_0xxxx" a UTF-16 unit.
  const auto scale = demangle("Java_corpus_Natives_scale__D_3I");
  REQUIRE(scale);
  CHECK(scale->method == "scale");
  CHECK(scale->arguments == "D[I");
  const auto strings = demangle("Java_a_b_C_m__Ljava_lang_String_2_3Ljava_lang_Object_2");
  REQUIRE(strings);
  CHECK(strings->class_name == "a.b.C");
  CHECK(strings->arguments == "Ljava/lang/String;[Ljava/lang/Object;");
  CHECK(demangle("Java_corpus_Natives_under_1score")->method == "under_score");
  CHECK(demangle("Java_corpus_Natives_00024Inner_value")->class_name == "corpus.Natives$Inner");
  CHECK(demangle("Java_p_C_caf_000e9")->method == "caf\xc3\xa9");
  CHECK(demangle("Java_Foo__1bar")->method == "_bar");  // a default package's class
  CHECK(demangle("Java_C_m__")->arguments == "");        // an overload with none
  CHECK_FALSE(demangle("Java_add"));                     // a class and a method at least
  CHECK_FALSE(demangle("Java__C_m"));
  CHECK_FALSE(demangle("Java_C_m_0zz12"));
  CHECK_FALSE(demangle("Java_C_m_00a"));
  CHECK_FALSE(demangle("JNI_OnLoad"));

  const auto m = parse_descriptor("(ZBCSIJFD[ILjava/lang/String;Ljava/lang/Class;[[Ljava/lang/Object;)V");
  REQUIRE(m);
  std::vector<std::string> jni, java;
  for (const auto& t : m->parameters) {
    jni.push_back(t.jni);
    java.push_back(t.java);
  }
  CHECK(jni == std::vector<std::string>{"jboolean", "jbyte", "jchar", "jshort", "jint", "jlong", "jfloat", "jdouble", "jintArray", "jstring", "jclass", "jobjectArray"});
  CHECK(java.back() == "java.lang.Object[][]");
  CHECK(m->result->jni == "void");
  CHECK(parse_descriptor("()Ljava/lang/Throwable;")->result->jni == "jthrowable");
  CHECK(parse_descriptor("D[I", true)->parameters.size() == 2);
  CHECK_FALSE(parse_descriptor("D[I", true)->result);
  CHECK_FALSE(parse_descriptor("(V)V"));
  CHECK_FALSE(parse_descriptor("(I"));
  CHECK_FALSE(parse_descriptor("(I)VV"));
  CHECK_FALSE(parse_descriptor("(L;)V"));
  CHECK_FALSE(parse_descriptor("([V)V"));
  CHECK_FALSE(parse_descriptor("I)V"));

  // JNINativeInterface_ from index 4: GetVersion 4, FindClass 6, the call families, GetFieldID 94,
  // GetStaticMethodID 113, NewString 163, RegisterNatives 215, GetObjectRefType 232, and the last,
  // IsVirtualThread 234.
  const std::vector<std::string>& env = jni::native_interface();
  REQUIRE(env.size() == 231);
  const auto at = [&](std::size_t index) { return env.at(index - 4); };
  CHECK(at(4) == "jint GetVersion(JNIEnv *env)");
  CHECK(at(6).starts_with("jclass FindClass("));
  CHECK(at(33).starts_with("jmethodID GetMethodID("));
  CHECK(at(34).starts_with("jobject CallObjectMethod("));
  CHECK(at(63).starts_with("void CallVoidMethodA("));
  CHECK(at(64).starts_with("jobject CallNonvirtualObjectMethod("));
  CHECK(at(94).starts_with("jfieldID GetFieldID("));
  CHECK(at(95).starts_with("jobject GetObjectField("));
  CHECK(at(104).starts_with("void SetObjectField("));
  CHECK(at(113).starts_with("jmethodID GetStaticMethodID("));
  CHECK(at(143).starts_with("void CallStaticVoidMethodA("));
  CHECK(at(144).starts_with("jfieldID GetStaticFieldID("));
  CHECK(at(162).starts_with("void SetStaticDoubleField("));
  CHECK(at(163).starts_with("jstring NewString("));
  CHECK(at(171).starts_with("jsize GetArrayLength("));
  CHECK(at(175).starts_with("jbooleanArray NewBooleanArray("));
  CHECK(at(183).starts_with("jboolean *GetBooleanArrayElements("));
  CHECK(at(214).starts_with("void SetDoubleArrayRegion("));
  CHECK(at(215).starts_with("jint RegisterNatives("));
  CHECK(at(228) == "jboolean ExceptionCheck(JNIEnv *env)");
  CHECK(at(232).starts_with("jobjectRefType GetObjectRefType("));
  CHECK(at(234).starts_with("jboolean IsVirtualThread("));
  const std::vector<std::string>& vm = jni::invoke_interface();
  REQUIRE(vm.size() == 5);
  CHECK(vm[3] == "jint GetEnv(JavaVM *vm, JNIEnv **penv, jint version)");
}

TEST_CASE("addresses come out of a HashMap in Java's order, its tree bins too (JavaHashOrder)") {
  // What java.util.HashMap iterates for GenericAddress keys in "ram": 300 added, 40 of them in one
  // bin (a tree once the table has 64 slots, split as it grows), then some taken out of the tree
  // and some not. The order is what HashOrder.java printed on JDK 26.
  const geryon::program::AddressSpace ram{.name = "ram"};
  struct Op {
    bool add;
    std::uint64_t offset;
  };
  const std::vector<Op> ops = {{true, 0x180001000}, {true, 0x140000018}, {true, 0x140000030}, {true, 0x140000048}, {true, 0x140000060}, {true, 0x140000078}, {true, 0x140000090}, {true, 0x180001100}, {true, 0x1400000a8}, {true, 0x1400000c0}, {true, 0x1400000d8}, {true, 0x1400000f0}, {true, 0x140000108}, {true, 0x140000120}, {true, 0x180001200}, {true, 0x140000138}, {true, 0x140000150}, {true, 0x140000168}, {true, 0x140000180}, {true, 0x140000198}, {true, 0x1400001b0}, {true, 0x180001300}, {true, 0x1400001c8}, {true, 0x1400001e0}, {true, 0x1400001f8}, {true, 0x140000210}, {true, 0x140000228}, {true, 0x140000240}, {true, 0x180001400}, {true, 0x140000258}, {true, 0x140000270}, {true, 0x140000288}, {true, 0x1400002a0}, {true, 0x1400002b8}, {true, 0x1400002d0}, {true, 0x180001500}, {true, 0x1400002e8}, {true, 0x140000318}, {true, 0x140000330}, {true, 0x140000348}, {true, 0x140000360}, {true, 0x140000378}, {true, 0x180001600}, {true, 0x140000390}, {true, 0x1400003a8}, {true, 0x1400003c0}, {true, 0x1400003d8}, {true, 0x1400003f0}, {true, 0x140000408}, {true, 0x180001700}, {true, 0x140000420}, {true, 0x140000438}, {true, 0x140000450}, {true, 0x140000468}, {true, 0x140000480}, {true, 0x140000498}, {true, 0x180001800}, {true, 0x1400004b0}, {true, 0x1400004c8}, {true, 0x1400004e0}, {true, 0x1400004f8}, {true, 0x140000510}, {true, 0x140000528}, {true, 0x180001900}, {true, 0x140000540}, {true, 0x140000558}, {true, 0x140000570}, {true, 0x140000588}, {true, 0x1400005a0}, {true, 0x1400005b8}, {true, 0x180001a00}, {true, 0x1400005d0}, {true, 0x1400005e8}, {true, 0x140000618}, {true, 0x140000630}, {true, 0x140000648}, {true, 0x140000660}, {true, 0x180001b00}, {true, 0x140000678}, {true, 0x140000690}, {true, 0x1400006a8}, {true, 0x1400006c0}, {true, 0x1400006d8}, {true, 0x1400006f0}, {true, 0x180001c00}, {true, 0x140000708}, {true, 0x140000720}, {true, 0x140000738}, {true, 0x140000750}, {true, 0x140000768}, {true, 0x140000780}, {true, 0x180001d00}, {true, 0x140000798}, {true, 0x1400007b0}, {true, 0x1400007c8}, {true, 0x1400007e0}, {true, 0x1400007f8}, {true, 0x140000810}, {true, 0x180001e00}, {true, 0x140000828}, {true, 0x140000840}, {true, 0x140000858}, {true, 0x140000870}, {true, 0x140000888}, {true, 0x1400008a0}, {true, 0x180001f00}, {true, 0x1400008b8}, {true, 0x1400008d0}, {true, 0x1400008e8}, {true, 0x140000918}, {true, 0x140000930}, {true, 0x140000948}, {true, 0x180002000}, {true, 0x140000960}, {true, 0x140000978}, {true, 0x140000990}, {true, 0x1400009a8}, {true, 0x1400009c0}, {true, 0x1400009d8}, {true, 0x180002100}, {true, 0x1400009f0}, {true, 0x140000a08}, {true, 0x140000a20}, {true, 0x140000a38}, {true, 0x140000a50}, {true, 0x140000a68}, {true, 0x180002200}, {true, 0x140000a80}, {true, 0x140000a98}, {true, 0x140000ab0}, {true, 0x140000ac8}, {true, 0x140000ae0}, {true, 0x140000af8}, {true, 0x180002300}, {true, 0x140000b10}, {true, 0x140000b28}, {true, 0x140000b40}, {true, 0x140000b58}, {true, 0x140000b70}, {true, 0x140000b88}, {true, 0x180002400}, {true, 0x140000ba0}, {true, 0x140000bb8}, {true, 0x140000bd0}, {true, 0x140000be8}, {true, 0x140000c18}, {true, 0x140000c30}, {true, 0x180002500}, {true, 0x140000c48}, {true, 0x140000c60}, {true, 0x140000c78}, {true, 0x140000c90}, {true, 0x140000ca8}, {true, 0x140000cc0}, {true, 0x180002600}, {true, 0x140000cd8}, {true, 0x140000cf0}, {true, 0x140000d08}, {true, 0x140000d20}, {true, 0x140000d38}, {true, 0x140000d50}, {true, 0x180002700}, {true, 0x140000d68}, {true, 0x140000d80}, {true, 0x140000d98}, {true, 0x140000db0}, {true, 0x140000dc8}, {true, 0x140000de0}, {true, 0x180002800}, {true, 0x140000df8}, {true, 0x140000e10}, {true, 0x140000e28}, {true, 0x140000e40}, {true, 0x140000e58}, {true, 0x140000e70}, {true, 0x180002900}, {true, 0x140000e88}, {true, 0x140000ea0}, {true, 0x140000eb8}, {true, 0x140000ed0}, {true, 0x140000ee8}, {true, 0x140000f18}, {true, 0x180002a00}, {true, 0x140000f30}, {true, 0x140000f48}, {true, 0x140000f60}, {true, 0x140000f78}, {true, 0x140000f90}, {true, 0x140000fa8}, {true, 0x180002b00}, {true, 0x140000fc0}, {true, 0x140000fd8}, {true, 0x140000ff0}, {true, 0x140001008}, {true, 0x140001020}, {true, 0x140001038}, {true, 0x180002c00}, {true, 0x140001050}, {true, 0x140001068}, {true, 0x140001080}, {true, 0x140001098}, {true, 0x1400010b0}, {true, 0x1400010c8}, {true, 0x180002d00}, {true, 0x1400010e0}, {true, 0x1400010f8}, {true, 0x140001110}, {true, 0x140001128}, {true, 0x140001140}, {true, 0x140001158}, {true, 0x180002e00}, {true, 0x140001170}, {true, 0x140001188}, {true, 0x1400011a0}, {true, 0x1400011b8}, {true, 0x1400011d0}, {true, 0x1400011e8}, {true, 0x180002f00}, {true, 0x140001218}, {true, 0x140001230}, {true, 0x140001248}, {true, 0x140001260}, {true, 0x140001278}, {true, 0x140001290}, {true, 0x180003000}, {true, 0x1400012a8}, {true, 0x1400012c0}, {true, 0x1400012d8}, {true, 0x1400012f0}, {true, 0x140001308}, {true, 0x140001320}, {true, 0x180003100}, {true, 0x140001338}, {true, 0x140001350}, {true, 0x140001368}, {true, 0x140001380}, {true, 0x140001398}, {true, 0x1400013b0}, {true, 0x180003200}, {true, 0x1400013c8}, {true, 0x1400013e0}, {true, 0x1400013f8}, {true, 0x140001410}, {true, 0x140001428}, {true, 0x140001440}, {true, 0x180003300}, {true, 0x140001458}, {true, 0x140001470}, {true, 0x140001488}, {true, 0x1400014a0}, {true, 0x1400014b8}, {true, 0x1400014d0}, {true, 0x180003400}, {true, 0x1400014e8}, {true, 0x140001518}, {true, 0x140001530}, {true, 0x140001548}, {true, 0x140001560}, {true, 0x140001578}, {true, 0x180003500}, {true, 0x140001590}, {true, 0x1400015a8}, {true, 0x1400015c0}, {true, 0x1400015d8}, {true, 0x1400015f0}, {true, 0x140001608}, {true, 0x180003600}, {true, 0x140001620}, {true, 0x140001638}, {true, 0x140001650}, {true, 0x140001668}, {true, 0x140001680}, {true, 0x140001698}, {true, 0x180003700}, {true, 0x1400016b0}, {true, 0x1400016c8}, {true, 0x1400016e0}, {true, 0x1400016f8}, {true, 0x140001710}, {true, 0x140001728}, {true, 0x140001740}, {true, 0x140001758}, {true, 0x140001770}, {true, 0x140001788}, {true, 0x1400017a0}, {true, 0x1400017b8}, {true, 0x1400017d0}, {true, 0x1400017e8}, {true, 0x140001818}, {true, 0x140001830}, {true, 0x140001848}, {true, 0x140001860}, {true, 0x140001878}, {true, 0x140001890}, {true, 0x1400018a8}, {true, 0x1400018c0}, {true, 0x1400018d8}, {true, 0x1400018f0}, {true, 0x140001908}, {true, 0x140001920}, {false, 0x180001000}, {false, 0x180001300}, {false, 0x180001600}, {false, 0x180001900}, {false, 0x180001c00}, {false, 0x180001f00}, {false, 0x180002200}, {false, 0x180002500}, {false, 0x180002800}, {false, 0x180002b00}, {false, 0x180002e00}, {false, 0x180003100}, {false, 0x180003400}, {false, 0x180003700}, {false, 0x140000018}, {false, 0x140000090}, {false, 0x140000108}, {false, 0x140000180}, {false, 0x1400001f8}, {false, 0x140000270}, {false, 0x1400002e8}, {false, 0x140000378}, {false, 0x1400003f0}, {false, 0x140000468}, {false, 0x1400004e0}, {false, 0x140000558}, {false, 0x1400005d0}, {false, 0x140000660}, {false, 0x1400006d8}, {false, 0x140000750}, {false, 0x1400007c8}, {false, 0x140000840}, {false, 0x1400008b8}, {false, 0x140000948}, {false, 0x1400009c0}, {false, 0x140000a38}, {false, 0x140000ab0}, {false, 0x140000b28}, {false, 0x140000ba0}, {false, 0x140000c30}, {false, 0x140000ca8}, {false, 0x140000d20}, {false, 0x140000d98}, {false, 0x140000e10}, {false, 0x140000e88}, {false, 0x140000f18}, {false, 0x140000f90}, {false, 0x140001008}, {false, 0x140001080}, {false, 0x1400010f8}, {false, 0x140001170}, {false, 0x1400011e8}, {false, 0x140001278}, {false, 0x1400012f0}, {false, 0x140001368}, {false, 0x1400013e0}, {false, 0x140001458}, {false, 0x1400014d0}, {false, 0x140001560}, {false, 0x1400015d8}, {false, 0x140001650}, {false, 0x1400016c8}, {false, 0x140001740}, {false, 0x1400017b8}, {false, 0x140001848}, {false, 0x1400018c0}};
  const std::vector<std::uint64_t> expected = {0x140000618, 0x140000c18, 0x140001218, 0x140001818, 0x140000210, 0x140000810, 0x140001410, 0x140000408, 0x140000a08, 0x140001608, 0x180002400, 0x180001a00, 0x180001200, 0x180001e00, 0x180001800, 0x180002000, 0x180002c00, 0x180002a00, 0x180003600, 0x180003000, 0x180003200, 0x180002600, 0x180001400, 0x140000438, 0x140001038, 0x140001638, 0x140000030, 0x140000630, 0x140001230, 0x140001830, 0x140000228, 0x140000828, 0x140000e28, 0x140001428, 0x140000420, 0x140000a20, 0x140001020, 0x140001620, 0x140000258, 0x140000858, 0x140000e58, 0x140000450, 0x140000a50, 0x140001050, 0x140000048, 0x140000648, 0x140000c48, 0x140001248, 0x140000240, 0x140000e40, 0x140001440, 0x140000078, 0x140000678, 0x140000c78, 0x140001878, 0x140000870, 0x140000e70, 0x140001470, 0x140000a68, 0x140001068, 0x140001668, 0x140000060, 0x140000c60, 0x140001260, 0x140001860, 0x140000498, 0x140000a98, 0x140001098, 0x140001698, 0x140000690, 0x140000c90, 0x140001290, 0x140001890, 0x140000288, 0x140000888, 0x140001488, 0x140000480, 0x140000a80, 0x140001680, 0x1400002b8, 0x140000eb8, 0x1400014b8, 0x1400004b0, 0x1400010b0, 0x1400016b0, 0x1400000a8, 0x1400006a8, 0x1400012a8, 0x1400018a8, 0x1400002a0, 0x1400008a0, 0x140000ea0, 0x1400014a0, 0x1400000d8, 0x140000cd8, 0x1400012d8, 0x1400018d8, 0x1400002d0, 0x1400008d0, 0x140000ed0, 0x1400004c8, 0x140000ac8, 0x1400010c8, 0x1400000c0, 0x1400006c0, 0x140000cc0, 0x1400012c0, 0x1400004f8, 0x140000af8, 0x1400016f8, 0x1400000f0, 0x1400006f0, 0x140000cf0, 0x1400018f0, 0x1400008e8, 0x140000ee8, 0x1400014e8, 0x140000ae0, 0x1400010e0, 0x1400016e0, 0x140000318, 0x140000918, 0x140001518, 0x140000510, 0x140000b10, 0x140001110, 0x140001710, 0x140000708, 0x140000d08, 0x140001308, 0x140001908, 0x180001d00, 0x180001100, 0x180001b00, 0x180002900, 0x180003500, 0x180003300, 0x180002100, 0x180002d00, 0x180002f00, 0x180002300, 0x180002700, 0x180001500, 0x180001700, 0x140000138, 0x140000738, 0x140000d38, 0x140001338, 0x140000330, 0x140000930, 0x140000f30, 0x140001530, 0x140000528, 0x140001128, 0x140001728, 0x140000120, 0x140000720, 0x140001320, 0x140001920, 0x140000b58, 0x140001158, 0x140001758, 0x140000150, 0x140000d50, 0x140001350, 0x140000348, 0x140000f48, 0x140001548, 0x140000540, 0x140000b40, 0x140001140, 0x140000978, 0x140000f78, 0x140001578, 0x140000570, 0x140000b70, 0x140001770, 0x140000168, 0x140000768, 0x140000d68, 0x140000360, 0x140000960, 0x140000f60, 0x140000198, 0x140000798, 0x140001398, 0x140000390, 0x140000990, 0x140001590, 0x140000588, 0x140000b88, 0x140001188, 0x140001788, 0x140000780, 0x140000d80, 0x140001380, 0x1400005b8, 0x140000bb8, 0x1400011b8, 0x1400001b0, 0x1400007b0, 0x140000db0, 0x1400013b0, 0x1400003a8, 0x1400009a8, 0x140000fa8, 0x1400015a8, 0x1400005a0, 0x1400011a0, 0x1400017a0, 0x1400003d8, 0x1400009d8, 0x140000fd8, 0x140000bd0, 0x1400011d0, 0x1400017d0, 0x1400001c8, 0x140000dc8, 0x1400013c8, 0x1400003c0, 0x140000fc0, 0x1400015c0, 0x1400007f8, 0x140000df8, 0x1400013f8, 0x1400009f0, 0x140000ff0, 0x1400015f0, 0x1400005e8, 0x140000be8, 0x1400017e8, 0x1400001e0, 0x1400007e0, 0x140000de0};
  classes::JavaHashOrder order;
  for (const Op& op : ops) {
    if (op.add) {
      order.add({&ram, op.offset});
    } else {
      order.remove({&ram, op.offset});
    }
  }
  std::vector<std::uint64_t> got;
  for (const geryon::program::Address a : order.keys()) got.push_back(a.offset);
  CHECK(got == expected);
}
