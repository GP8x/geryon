// Overlays and coverage: the layers, the coverage readers, matching a file's modules to a program,
// the set expressions, frontier blocks, and what the coverage fuzzers found.

#include <doctest/doctest.h>

#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

#include "fuzz/coverage_fuzz.hh"
#include "fuzz/trial_program.hh"
#include "geryon/analysis/coverage.hh"
#include "geryon/analysis/overlays.hh"
#include "geryon/formats/coverage.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "minimal_elf.hh"

using namespace geryon;
namespace fc = geryon::formats::coverage;
namespace cov = geryon::analysis::coverage;
namespace ov = geryon::analysis::overlays;
using program::Address;

namespace {

std::vector<std::byte> bytes_of(std::string_view text) {
  std::vector<std::byte> out(text.size());
  std::memcpy(out.data(), text.data(), text.size());
  return out;
}

/// drcov's binary BB table records.
void add_blocks(std::vector<std::byte>& out, std::initializer_list<std::array<std::uint32_t, 3>> blocks) {
  for (const auto& [start, size, module] : blocks) {
    const std::uint8_t r[8] = {static_cast<std::uint8_t>(start), static_cast<std::uint8_t>(start >> 8), static_cast<std::uint8_t>(start >> 16),
                               static_cast<std::uint8_t>(start >> 24), static_cast<std::uint8_t>(size), static_cast<std::uint8_t>(size >> 8),
                               static_cast<std::uint8_t>(module), static_cast<std::uint8_t>(module >> 8)};
    for (std::uint8_t b : r) out.push_back(static_cast<std::byte>(b));
  }
}

struct Spaces {
  program::AddressSpace ram, other;
  Spaces() {
    ram.name = "ram";
    other.name = "OTHER";
    other.type = program::SpaceType::Other;
    other.unique = 1;
  }
  Address at(std::uint64_t offset) const { return {&ram, offset}; }
};

std::vector<std::byte> read_file(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return bytes_of(text);
}

}  // namespace

TEST_CASE("drcov logs read in versions 2 and 3, every module table layout, binary and text BB tables") {
  // Version 2 on Linux: id, base, end, entry, path.
  std::vector<std::byte> v2 = bytes_of(
      "DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 2\nColumns: id, base, end, entry, path\n"
      " 0, 0x0000aaaab0000000, 0x0000aaaab0100000, 0x0000aaaab0001000, /usr/bin/bash\n"
      " 1, 0x0000ffff80000000, 0x0000ffff80200000, 0x0000000000000000, /lib/aarch64-linux-gnu/libc.so.6\nBB Table: 3 bbs\n");
  add_blocks(v2, {{0x1000, 16, 0}, {0x2000, 4, 1}, {0x1010, 8, 0}});
  auto f = fc::read_drcov(v2);
  REQUIRE(f);
  CHECK(f->version == 2);
  CHECK(f->flavor == "drcov");
  CHECK(f->module_table_version == 2);
  REQUIRE(f->modules.size() == 2);
  CHECK(f->modules[0].name == "bash");
  CHECK(f->modules[0].base == 0xaaaab0000000);
  CHECK(f->modules[1].name == "libc.so.6");
  REQUIRE(f->blocks.size() == 3);
  CHECK(f->blocks[0].offset == 0x1000);
  CHECK(f->blocks[0].size == 16);
  CHECK(f->blocks[1].module == 1);
  CHECK(f->warnings.empty());
  CHECK(fc::detect(v2) == fc::Format::Drcov);

  // Windows' columns (a checksum and a timestamp), CRLF, and a comma in the path.
  std::vector<std::byte> windows = bytes_of(
      "DRCOV VERSION: 2\r\nDRCOV FLAVOR: drcov\r\nModule Table: version 2, count 1\r\nColumns: id, base, end, entry, checksum, timestamp, path\r\n"
      " 0, 0x00400000, 0x00450000, 0x00401000, 0x0003a1b2, 0x5e8f9a10, C:\\Tools\\target, v2.exe\r\nBB Table: 1 bbs\r\n");
  add_blocks(windows, {{0x1000, 5, 0}});
  f = fc::read_drcov(windows);
  REQUIRE(f);
  CHECK(f->modules[0].path == "C:\\Tools\\target, v2.exe");
  CHECK(f->modules[0].name == "target, v2.exe");
  CHECK(f->blocks.size() == 1);

  // Version 3, module table version 5: segments with containing ids, offsets and preferred bases.
  std::vector<std::byte> v3 = bytes_of(
      "DRCOV VERSION: 3\nDRCOV FLAVOR: drcov-64\nModule Table: version 5, count 3\n"
      "Columns: id, containing_id, start, end, entry, offset, preferred_base, path\n"
      " 0, 0, 0x0000555555554000, 0x0000555555556000, 0x0000555555555040, 0x00000000, 0x0000000000000000, /opt/bigcfg\n"
      " 1, 0, 0x0000555555556000, 0x0000555555558000, 0x0000555555555040, 0x00002000, 0x0000000000000000, /opt/bigcfg\n"
      " 2, 2, 0x00007ffff7dc0000, 0x00007ffff7f80000, 0x0000000000000000, 0x00000000, 0x0000000000000000, /usr/lib/libc.so.6\nBB Table: 2 bbs\n");
  add_blocks(v3, {{0x1040, 9, 0}, {0x10, 6, 1}});
  f = fc::read_drcov(v3);
  REQUIRE(f);
  CHECK(f->version == 3);
  CHECK(f->module_table_version == 5);
  CHECK(f->modules[1].containing_id == 0);
  CHECK(f->modules[1].offset == 0x2000);
  CHECK(fc::family_of(*f, 1) == 0);
  CHECK(fc::family_of(*f, 2) == 2);

  // The old module table: "Module Table: N", id, size and path.
  std::vector<std::byte> v1 = bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: 1\n 0, 1048576, /bin/true\nBB Table: 1 bbs\n");
  add_blocks(v1, {{0x10, 4, 0}});
  f = fc::read_drcov(v1);
  REQUIRE(f);
  CHECK(f->module_table_version == 1);
  CHECK(f->modules[0].end == 1048576);
  CHECK_FALSE(f->modules[0].mapped);

  // The BB table as text, a block of a module the table doesn't have left out with a warning.
  f = fc::read_drcov(bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n"
                              " 0, 0x400000, 0x401000, 0x400100, /tmp/a.out\nBB Table: 2 bbs\nmodule id, start, size:\n"
                              "module[  0]: 0x0000000000000100,  12\nmodule[  7]: 0x0000000000000200,   8\n"));
  REQUIRE(f);
  REQUIRE(f->blocks.size() == 1);
  CHECK(f->blocks[0].offset == 0x100);
  CHECK(f->blocks[0].size == 12);
  REQUIRE(f->warnings.size() == 1);
  CHECK(f->warnings[0] == "1 block names a module the module table doesn't have");
}

TEST_CASE("a drcov log's counts don't decide what's read, and what's wrong is said") {
  // A BB table that claims 2^64-1 records holds two: those two, and a warning.
  std::vector<std::byte> huge = bytes_of(
      "DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n"
      " 0, 0x400000, 0x401000, 0x400100, /tmp/a.out\nBB Table: 18446744073709551615 bbs\n");
  add_blocks(huge, {{0x100, 4, 0}, {0x104, 4, 0}});
  auto f = fc::read_drcov(huge);
  REQUIRE(f);
  CHECK(f->claimed_blocks == ~std::uint64_t{0});
  CHECK(f->blocks.size() == 2);
  REQUIRE_FALSE(f->warnings.empty());
  CHECK(f->warnings[0] == "the BB table says it holds 18446744073709551615 blocks; the file has 2");
  // A module table that claims four billion modules and has one.
  auto bad = fc::read_drcov(bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 4000000000\n"
                                     "Columns: id, base, end, entry, path\n 0, 0x400000, 0x401000, 0x400100, /tmp/a.out\nBB Table: 0 bbs\n"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 6: the module table says it holds 4000000000 modules; it has 1");
  bad = fc::read_drcov(bytes_of("DRCOV VERSION: 4\nDRCOV FLAVOR: drcov\n"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "drcov version 4 isn't one Geryon reads: versions 2 and 3 are");
  bad = fc::read_drcov(bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 2\nColumns: id, base, end, entry, path\n"
                                " 0, 0x400000, 0x401000, 0x400100, /tmp/a\n 0, 0x500000, 0x501000, 0x500100, /tmp/b\nBB Table: 0 bbs\n"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 6: module id 0 appears twice");
  bad = fc::read_drcov(bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n 0, 0x400000\n"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 5: a module has 2 of the table's 5 columns");
  bad = fc::read_drcov(bytes_of("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n"
                                " 0, 0x400000, 0x401000, 0x400100, /tmp/a.out\n"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "the file ends before its BB table");
  bad = fc::read_drcov(bytes_of("hello"));
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "not a drcov log: it doesn't start with \"DRCOV VERSION:\"");
}

TEST_CASE("module+offset text and address lists read a line each, comments and sizes too") {
  auto f = fc::read_module_offsets("# a comment\n; another\nboombox.exe+3a06\nboombox.exe+0x3a10\n\nlibstdc++.so.6+0x1a2b 12\nlibc.so.6+1000,4\n");
  REQUIRE(f);
  CHECK(f->format == fc::Format::ModuleOffsets);
  REQUIRE(f->modules.size() == 3);
  CHECK(f->modules[1].name == "libstdc++.so.6");
  REQUIRE(f->blocks.size() == 4);
  CHECK(f->blocks[0].offset == 0x3a06);
  CHECK(f->blocks[0].size == 0);
  CHECK(f->blocks[1].module == 0);
  CHECK(f->blocks[2].size == 12);
  CHECK(f->blocks[3].offset == 0x1000);
  CHECK(f->blocks[3].size == 4);
  CHECK(fc::detect(bytes_of("# header\nbash+0x10\n")) == fc::Format::ModuleOffsets);
  auto bad = fc::read_module_offsets("bash+0x10\nbash+\n");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 2: an offset isn't a hex number: \"\"");

  f = fc::read_addresses("0x401000\n401010 16\n# comment\nram:00401020\nram:0x401030, 0x20\n");
  REQUIRE(f);
  REQUIRE(f->blocks.size() == 4);
  CHECK(f->blocks[0].offset == 0x401000);
  CHECK(f->blocks[0].space == -1);
  CHECK(f->blocks[1].size == 16);
  CHECK(f->blocks[2].space == 0);
  CHECK(f->blocks[3].size == 0x20);
  REQUIRE(f->spaces.size() == 1);
  CHECK(f->spaces[0] == "ram");
  CHECK(fc::detect(bytes_of("0x401000\n")) == fc::Format::Addresses);
  CHECK_FALSE(fc::detect(bytes_of("# nothing\n\n")).has_value());
  bad = fc::read_addresses("0x1ffffffffffffffff\n");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 1: an address isn't a hex number: \"0x1ffffffffffffffff\"");
}

TEST_CASE("a Tenet trace reads as coverage: each instruction's program counter, once, slid to the image base") {
  // Tenet's form: a line an instruction, the registers that changed and the memory touched.
  const std::string trace = "rax=0x1,rip=0x401000,mr=0x7fff0010:41414141\nrip=0x401004\nrbx=0x2,RIP=0x401000\nrcx=0x3\nrip=0x401010,mw=0x7fff0018:00\n";
  auto f = fc::read_tenet(trace);
  REQUIRE(f);
  CHECK(f->format == fc::Format::Tenet);
  CHECK(f->pc_register == "rip");
  CHECK_FALSE(f->slide.has_value());
  REQUIRE(f->blocks.size() == 3);  // 0x401000 once
  CHECK(f->blocks[0].offset == 0x401000);
  CHECK(f->blocks[1].offset == 0x401004);
  CHECK(f->blocks[2].offset == 0x401010);
  CHECK(f->blocks[0].size == 0);
  REQUIRE(f->warnings.size() == 1);  // the line without rip, which TenetLoader skips
  CHECK(fc::detect(bytes_of(trace)) == fc::Format::Tenet);
  CHECK(fc::read(bytes_of(trace))->format == fc::Format::Tenet);
  // A slide: the offsets from it, which go at the program's image base.
  f = fc::read_tenet("slide=0x555555554000\npc=0x555555555120,x0=0x1\npc=0x555555555124\n");
  REQUIRE(f);
  REQUIRE(f->slide == 0x555555554000ULL);
  CHECK(f->pc_register == "pc");
  REQUIRE(f->blocks.size() == 2);
  CHECK(f->blocks[0].offset == 0x1120);
  // The program's program counter, named.
  f = fc::read_tenet("r0=0x10,pc=0x8000\nr15=0x8004,pc=0x8004\n", "PC");
  REQUIRE(f);
  CHECK(f->blocks.size() == 2);
  auto bad = fc::read_tenet("rax=0x1\n");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "no line of the trace has rip, eip, pc or ip: say which register is the program counter");
  bad = fc::read_tenet("rip=0x401000\nhello\n");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message == "line 2: expected name=0x… pairs, not \"hello\"");
  CHECK(fc::format_by_name("tenet") == fc::Format::Tenet);
  CHECK(fc::format_name(fc::Format::Tenet) == "tenet");
}

TEST_CASE("a coverage file's modules match the program by name, a choice where more than one could") {
  fc::File f;
  f.format = fc::Format::Drcov;
  const auto module = [&](std::int64_t id, std::string path, std::int64_t containing = -1) {
    fc::Module m;
    m.id = id;
    m.containing_id = containing;
    m.path = path;
    m.name = path.substr(path.find_last_of('/') + 1);
    m.mapped = true;
    f.modules.push_back(m);
  };
  module(0, "/usr/bin/bash", 0);
  module(1, "/usr/bin/bash", 0);
  module(2, "/lib/libc.so.6", 2);
  module(3, "/tmp/BASH", 3);
  f.blocks = {{0x10, 4, 0, -1}, {0x20, 4, 1, -1}, {0x30, 4, 2, -1}, {0x40, 4, 3, -1}};
  const std::vector<std::string> names{"bash"};
  cov::Matching m = cov::match_modules(f, names);
  REQUIRE(m.candidates.size() == 3);
  CHECK(m.chosen == 1);
  CHECK(m.candidates[0].module == 0);
  CHECK(m.candidates[0].segments == std::vector<std::size_t>{0, 1});
  CHECK(m.candidates[0].likeness == cov::Likeness::Exact);
  CHECK(m.candidates[0].blocks == 2);
  CHECK(m.candidates[1].likeness == cov::Likeness::Caseless);
  CHECK(m.candidates[2].likeness == cov::Likeness::None);
  // Named only for case, the two are a choice; for neither, every module is one to choose by hand.
  m = cov::match_modules(f, std::vector<std::string>{"Bash"});
  CHECK(m.chosen == 2);
  m = cov::match_modules(f, std::vector<std::string>{"bash.exe"});
  CHECK(m.chosen == 2);
  CHECK(m.candidates[0].likeness == cov::Likeness::Similar);
  m = cov::match_modules(f, std::vector<std::string>{"zsh"});
  CHECK(m.chosen == 0);
  CHECK(m.candidates.size() == 3);
  CHECK(cov::match_modules(fc::File{}, names).candidates.empty());
}

TEST_CASE("a coverage file's blocks become the program's addresses, from its image base, and what didn't match is said") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200, 0x401000, 0x100), "coverage-test", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    const listing::ListingModel& model = manager.model();
    const program::Program& p = model.program();
    const std::vector<std::string> names = cov::program_names(p);
    REQUIRE_FALSE(names.empty());
    CHECK(names[0] == p.name());
    const Address base = p.image_base();
    REQUIRE(base.valid());
    REQUIRE(base.offset <= 0x400000);
    const std::uint32_t text = static_cast<std::uint32_t>(0x400000 - base.offset);
    // Its own module's blocks, a block past its memory, another module's and one of no size.
    std::string table = "DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 2\nColumns: id, base, end, entry, path\n"
                        " 0, 0x0000555555554000, 0x0000555555600000, 0x0000555555555040, /opt/" +
                        p.name() + "\n 1, 0x00007ffff7dc0000, 0x00007ffff7f80000, 0x0000000000000000, /usr/lib/libc.so.6\nBB Table: 5 bbs\n";
    std::vector<std::byte> log = bytes_of(table);
    add_blocks(log, {{text + 0x10, 8, 0}, {text + 0x40, 0, 0}, {text + 0x10000, 4, 0}, {0x500, 2, 1}, {0x600, 2, 1}});
    auto file = fc::read(log);
    REQUIRE(file);
    const cov::Matching matching = cov::match_modules(*file, names);
    REQUIRE(matching.chosen == 1);
    auto mapped = cov::map_to_program(*file, matching.candidates[0].module, model);
    REQUIRE(mapped);
    CHECK(mapped->module == "/opt/" + p.name());
    CHECK(mapped->blocks == 3);
    CHECK(mapped->outside == 1);
    program::AddressSet want;
    want.add(Address{base.space, 0x400010}, Address{base.space, 0x400017});
    want.add(Address{base.space, 0x400040});
    CHECK(mapped->addresses == want);
    REQUIRE(mapped->unmatched.size() == 1);
    CHECK(mapped->unmatched[0].module == "/usr/lib/libc.so.6");
    CHECK(mapped->unmatched[0].blocks == 2);
    CHECK(mapped->report() == std::vector<std::string>{"3 blocks of /opt/" + p.name(), "1 block falls outside the program's memory",
                                                       "2 blocks of /usr/lib/libc.so.6 aren't this program's"});
    CHECK_FALSE(cov::map_to_program(*file, std::nullopt, model));
    // An address list is the program's addresses as they are; a space it doesn't have is said.
    file = fc::read_addresses("0x400100 4\nnosuch:400104\n0x900000\n");
    REQUIRE(file);
    mapped = cov::map_to_program(*file, std::nullopt, model);
    REQUIRE(mapped);
    program::AddressSet listed;
    listed.add(Address{base.space, 0x400100}, Address{base.space, 0x400103});
    CHECK(mapped->addresses == listed);
    CHECK(mapped->spaces == 1);
    CHECK(mapped->outside == 1);
    // A Tenet trace with a slide lands at the image base; one without is the program's own.
    file = fc::read_tenet("slide=0x555555554000\nrip=0x" + [&] {
      char b[32];
      std::snprintf(b, sizeof b, "%llx", 0x555555554000ULL + (0x400100 - base.offset));
      return std::string(b);
    }() + "\n");
    REQUIRE(file);
    mapped = cov::map_to_program(*file, std::nullopt, model);
    REQUIRE(mapped);
    CHECK(mapped->blocks == 1);
    CHECK(mapped->addresses.contains(Address{base.space, 0x400100}));
    file = fc::read_tenet("rip=0x400104\n");
    REQUIRE(file);
    mapped = cov::map_to_program(*file, std::nullopt, model);
    REQUIRE(mapped);
    CHECK(mapped->addresses.contains(Address{base.space, 0x400104}));
  });
}

TEST_CASE("set expressions bind as Python's set operators, nest to a limit and say where they're wrong") {
  auto e = fc::parse_expression("(A|B)-C");
  REQUIRE(e);
  CHECK(e->names() == std::vector<std::string>{"A", "B", "C"});
  CHECK(e->text() == "(A | B) - C");
  CHECK(e->nodes.back().op == fc::Expression::Op::Difference);
  // - binds tighter than &, & than ^, ^ than |; each from left to right.
  e = fc::parse_expression("A|B-C&D^E");
  REQUIRE(e);
  CHECK(e->text() == "A | B - C & D ^ E");
  CHECK(e->nodes.back().op == fc::Expression::Op::Union);
  e = fc::parse_expression("A-B-C");
  REQUIRE(e);
  CHECK(e->text() == "A - B - C");
  e = fc::parse_expression("A-(B-C)");
  REQUIRE(e);
  CHECK(e->text() == "A - (B - C)");
  e = fc::parse_expression(" 'run 1' & * ^ \"x'y\" ");
  REQUIRE(e);
  CHECK(e->names() == std::vector<std::string>{"run 1", "x'y"});
  CHECK(e->text() == "\"run 1\" & * ^ \"x'y\"");
  CHECK(fc::quoted_name("run.2") == "run.2");
  CHECK_FALSE(fc::plain_name("a-b"));

  const auto error = [](std::string_view text) {
    auto r = fc::parse_expression(text);
    return r ? std::string("no error") : r.error().message;
  };
  CHECK(error("") == "the expression is empty");
  CHECK(error("A|") == "at 3: expected a name, * or '(' at the end");
  CHECK(error("A B") == "at 3: expected an operator (| & - ^) or the end, not 'B'");
  CHECK(error("(A|B") == "at 5: expected ')'");
  CHECK(error("A|'B") == "at 3: a name opened with ' isn't closed");
  CHECK(error("A|''") == "at 3: a quoted name is empty");
  CHECK(error("A+B") == "at 2: expected an operator (| & - ^) or the end, not '+'");
  CHECK(error(std::string(64, '(') + "A" + std::string(64, ')')) == "no error");
  CHECK(error(std::string(65, '(') + "A" + std::string(65, ')')) == "at 65: the parentheses nest more than 64 deep");
  std::string chain = "A";
  for (int i = 0; i < 1000; ++i) chain += "|A";
  CHECK(error(chain) == "no error");
  CHECK(error(std::string(5000, 'A')) == "the expression is longer than 4096 characters");

  // Over address sets.
  const Spaces s;
  std::map<std::string, program::AddressSet, std::less<>> sets;
  sets["A"].add(s.at(0x10), s.at(0x1f));
  sets["B"].add(s.at(0x18), s.at(0x2f));
  sets["C"].add(s.at(0x1c), s.at(0x1d));
  const auto lookup = [&](std::string_view name) -> const program::AddressSet* {
    const auto it = sets.find(name);
    return it == sets.end() ? nullptr : &it->second;
  };
  const auto all = [&] {
    program::AddressSet u;
    for (const auto& [name, set] : sets) u.add(set);
    return u;
  };
  const auto value = [&](std::string_view text) {
    auto parsed = fc::parse_expression(text);
    REQUIRE(parsed);
    auto v = fc::evaluate<program::AddressSet>(*parsed, lookup, all);
    REQUIRE(v);
    return *v;
  };
  program::AddressSet want;
  want.add(s.at(0x10), s.at(0x1b));
  want.add(s.at(0x1e), s.at(0x2f));
  CHECK(value("(A|B)-C") == want);
  program::AddressSet both;
  both.add(s.at(0x18), s.at(0x1f));
  CHECK(value("A&B") == both);
  program::AddressSet either;
  either.add(s.at(0x10), s.at(0x17));
  either.add(s.at(0x20), s.at(0x2f));
  CHECK(value("A^B") == either);
  CHECK(value("*") == value("A|B|C"));
  CHECK(value("A|B-C") == value("A|(B-C)"));
  auto parsed = fc::parse_expression("A|Z");
  REQUIRE(parsed);
  auto missing = fc::evaluate<program::AddressSet>(*parsed, lookup, all);
  REQUIRE_FALSE(missing);
  CHECK(missing.error().message == "there's no coverage set named Z");
}

TEST_CASE("frontier blocks are covered blocks with a successor that isn't") {
  const Spaces s;
  // 0 -> 1 -> 3, 0 -> 2 -> 3: 0 and 1 covered, 2 and 3 not.
  analysis::FlowGraph g;
  for (int i = 0; i < 4; ++i) {
    g.graph.add_vertex();
    analysis::CodeBlock b;
    b.first = s.at(0x100 + 0x10 * static_cast<std::uint64_t>(i));
    b.last = s.at(0x10f + 0x10 * static_cast<std::uint64_t>(i));
    b.starts = {b.first};
    g.blocks.push_back(b);
  }
  for (const auto& [from, to] : {std::pair{0, 1}, {0, 2}, {1, 3}, {2, 3}}) g.graph.add_edge(static_cast<graph::Vertex>(from), static_cast<graph::Vertex>(to));
  program::AddressSet covered;
  covered.add(s.at(0x100), s.at(0x103));
  covered.add(s.at(0x118), s.at(0x118));
  const cov::BlockCoverage c = cov::block_coverage(g, covered);
  CHECK(c.covered == std::vector<bool>{true, true, false, false});
  // Block 0 leads to 2, which didn't run; 1 to 3, which didn't either.
  CHECK(c.frontier == std::vector<bool>{true, true, false, false});
  covered.add(s.at(0x130), s.at(0x13f));
  const cov::BlockCoverage d = cov::block_coverage(g, covered);
  CHECK(d.frontier == std::vector<bool>{true, false, false, false});
  cov::FunctionCoverage none;
  CHECK(none.percent(true) == 0);
  none.blocks = 4;
  none.covered_blocks = 1;
  CHECK(none.percent(true) == 25);
}

TEST_CASE("overlay layers draw from the lowest order up, sets and values marked by strength") {
  const Spaces s;
  ov::Stack stack;
  ov::Layer search;
  search.id = "search";
  search.order = 70;
  search.addresses.add(s.at(0x10), s.at(0x1f));
  ov::Layer coverage;
  coverage.id = "coverage";
  coverage.order = 50;
  coverage.addresses.add(s.at(0x18), s.at(0x40));
  ov::Layer heat;
  heat.id = "heat";
  heat.order = 20;
  heat.on = false;
  heat.values[s.at(0x10)] = {s.at(0x17), 10};
  heat.values[s.at(0x18)] = {s.at(0x1f), 40};
  heat.values[s.at(0x30)] = {s.at(0x3f), 0};
  stack.put(search);
  stack.put(coverage);
  ov::Layer& h = stack.put(heat);
  const std::uint64_t before = stack.generation();
  std::vector<std::string> order;
  for (const ov::Layer* l : stack.ordered(true)) order.push_back(l->id);
  CHECK(order == std::vector<std::string>{"heat", "coverage", "search"});
  CHECK(stack.ordered().size() == 2);
  // Over 0x18: the coverage below the search hits, the heat map off.
  std::vector<ov::Stack::Mark> marks = stack.marks(s.at(0x18), s.at(0x18));
  REQUIRE(marks.size() == 2);
  CHECK(marks[0].layer->id == "coverage");
  CHECK(marks[1].layer->id == "search");
  CHECK(marks[1].strength == 1);
  CHECK(stack.marks(s.at(0x18), s.at(0x18), {"search"}).size() == 1);
  h.on = true;
  const std::uint64_t revision = h.revision;
  stack.touched(h);
  CHECK(stack.generation() > before);
  CHECK(h.revision == revision + 1);
  marks = stack.marks(s.at(0x12), s.at(0x12));
  REQUIRE(marks.size() == 2);
  CHECK(marks[0].layer->id == "heat");
  CHECK(marks[0].strength == doctest::Approx(0.25));
  CHECK(stack.marks(s.at(0x1a), s.at(0x1a))[0].strength == doctest::Approx(1.0));
  // A range of value 0 marks nothing: only the coverage does there.
  CHECK(stack.marks(s.at(0x31), s.at(0x31)).size() == 1);
  CHECK(h.value_at(s.at(0x1c)) == 40);
  CHECK_FALSE(h.value_at(s.at(0x20)).has_value());
  h.log_scale = true;
  stack.touched(h);
  CHECK(h.strength_of(10) == doctest::Approx(std::log1p(10.0) / std::log1p(40.0)));
  h.max_value = 80;
  CHECK(h.strength_of(40) == doctest::Approx(std::log1p(40.0) / std::log1p(80.0)));
  // A function: its own value, else the strongest mark over its body.
  program::Function f;
  f.entry = s.at(0x10);
  f.body = {{s.at(0x10), s.at(0x1f)}};
  h.log_scale = false;
  h.max_value = 0;
  stack.touched(h);
  CHECK(h.function_strength(f) == doctest::Approx(1.0));
  h.function_values[f.entry] = 20;
  stack.touched(h);
  CHECK(h.function_strength(f) == doctest::Approx(0.5));
  CHECK(stack.function_marks(f).size() == 3);
  // Moved up one: above the coverage, the orders spaced again.
  CHECK(stack.move("heat", 1));
  order.clear();
  for (const ov::Layer* l : stack.ordered(true)) order.push_back(l->id);
  CHECK(order == std::vector<std::string>{"coverage", "heat", "search"});
  CHECK(stack.find("search")->order == 30);
  CHECK_FALSE(stack.move("search", 1));
  CHECK_FALSE(stack.move("nothing", 1));
  // Put again by its id, it replaces; removed, it's gone.
  ov::Layer again;
  again.id = "search";
  again.order = 5;
  stack.put(again);
  CHECK(stack.ordered(true).front()->id == "search");
  CHECK(stack.ordered(true).size() == 3);
  CHECK(stack.remove("search"));
  CHECK_FALSE(stack.remove("search"));
  CHECK(stack.find("search") == nullptr);
}

TEST_CASE("what the coverage fuzzers found reads without harm") {
  // tests/fuzz/regressions/{drcov,modoff,addresses,coverage_expr}_fuzz, as the fuzzers read them.
  const std::pair<const char*, test::CoverageFuzz> harnesses[] = {{"drcov_fuzz", test::CoverageFuzz::Drcov},
                                                                  {"modoff_fuzz", test::CoverageFuzz::ModuleOffsets},
                                                                  {"addresses_fuzz", test::CoverageFuzz::Addresses},
                                                                  {"coverage_expr_fuzz", test::CoverageFuzz::Expression}};
  std::size_t inputs = 0;
  for (const auto& [dir, kind] : harnesses) {
    for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / dir)) {
      INFO(file.path().string());
      const std::vector<std::byte> data = read_file(file.path());
      (void)test::coverage_fuzz_one(kind, reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
      ++inputs;
    }
  }
  CHECK(inputs >= 30);
  // Some of them, as they read.
  const auto drcov = [](const char* name) { return fc::read_drcov(read_file(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "drcov_fuzz" / name)); };
  auto f = drcov("bb-count-huge");
  REQUIRE(f);
  CHECK(f->blocks.size() == 2);
  CHECK(f->warnings.size() == 1);
  CHECK_FALSE(drcov("bb-count-overflow"));
  CHECK_FALSE(drcov("module-count-huge"));
  f = drcov("bom-and-blank-lines");
  REQUIRE(f);
  CHECK(f->blocks.size() == 1);
  f = drcov("v3-segments");
  REQUIRE(f);
  CHECK(f->modules.size() == 3);
}
