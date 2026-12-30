// The Search panel's searches: the Bytes mode's formats, its filters and
// steps over a corpus program, and how results combine.

#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <bit>
#include <format>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>

#include "geryon/copy/checksums.hh"
#include "geryon/copy/formats.hh"
#include "geryon/db/database.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "geryon/analysis/table_search.hh"
#include "geryon/search/assembly.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/charset_rank.hh"
#include "geryon/search/charsets.hh"
#include "geryon/search/search.hh"
#include "geryon/search/instructions.hh"
#include "geryon/search/references.hh"
#include "geryon/search/scalars.hh"
#include "geryon/search/strings.hh"
#include "geryon/search/text.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "ghidra_fixture.hh"

using namespace geryon;
using namespace geryon::search;

namespace {

ByteQuery query(ByteFormat format, std::string text) {
  ByteQuery q;
  q.format = format;
  q.text = std::move(text);
  return q;
}

BytePattern must(const ByteQuery& q, bool big = false) {
  auto p = parse(q, big);
  REQUIRE_MESSAGE(p, (p ? "" : p.error().message));
  return *p;
}

std::vector<std::uint8_t> bytes(std::initializer_list<int> v) {
  std::vector<std::uint8_t> out;
  for (int b : v) out.push_back(static_cast<std::uint8_t>(b));
  return out;
}

}  // namespace

TEST_CASE("hex is bytes as written, with Ghidra's conveniences and [bits] bytes") {
  BytePattern p = must(query(ByteFormat::Hex, "48 8b ?? 24"));
  CHECK(p.value == bytes({0x48, 0x8b, 0, 0x24}));
  CHECK(p.mask == bytes({0xff, 0xff, 0, 0xff}));
  CHECK(p.text() == "48 8b .. 24");
  // Not reversed in a little-endian program, as Ghidra's groups are.
  CHECK(must(query(ByteFormat::Hex, "12A4")).value == bytes({0x12, 0xa4}));
  CHECK(must(query(ByteFormat::Hex, "12A4"), true).value == bytes({0x12, 0xa4}));
  // An odd group's leading 0, a lone wildcard for a byte, a pasted number's marks.
  CHECK(must(query(ByteFormat::Hex, "5 E12")).value == bytes({0x05, 0x0e, 0x12}));
  CHECK(must(query(ByteFormat::Hex, "? 41")).mask == bytes({0, 0xff}));
  CHECK(must(query(ByteFormat::Hex, "0x1234, $ab 12h")).value == bytes({0x12, 0x34, 0xab, 0x12}));
  BytePattern nibble = must(query(ByteFormat::Hex, "4? .1"));
  CHECK(nibble.mask == bytes({0xf0, 0x0f}));
  CHECK(nibble.text() == "4. .1");
  BytePattern bits = must(query(ByteFormat::Hex, "[0100..11] 90"));
  CHECK(bits.value == bytes({0x43, 0x90}));
  CHECK(bits.mask == bytes({0xf3, 0xff}));
  CHECK(bits.text() == "[0100..11] 90");
  CHECK(parse(query(ByteFormat::Hex, "4z"), false).error().code == Errc::Parse);
  CHECK(parse(query(ByteFormat::Hex, "[0100"), false).error().code == Errc::InvalidArgument);
  CHECK(parse(query(ByteFormat::Hex, "?? .."), false).error().message == "every bit is a wildcard: that's every byte");
  CHECK(parse(query(ByteFormat::Hex, "  "), false).error().code == Errc::InvalidArgument);
}

TEST_CASE("binary is a byte a group, short groups padded high, wildcards where they're written") {
  CHECK(must(query(ByteFormat::Binary, "1111 0000")).value == bytes({0x0f, 0x00}));
  BytePattern two = must(query(ByteFormat::Binary, "11"));
  CHECK(two.value == bytes({0x03}));
  CHECK(two.mask == bytes({0xff}));
  // Ghidra aligns a short group's wildcards to the left (`1x` is 02 under BF); here the bit given.
  BytePattern wildcard = must(query(ByteFormat::Binary, "1x"));
  CHECK(wildcard.value == bytes({0x02}));
  CHECK(wildcard.mask == bytes({0xfe}));
  CHECK(must(query(ByteFormat::Binary, "1 .")).mask == bytes({0xff, 0xfe}));
  CHECK(must(query(ByteFormat::Binary, "111.00.0")).mask == bytes({0xed}));
  CHECK(parse(query(ByteFormat::Binary, "101010101"), false).error().message == "a byte has eight bits at most: 101010101");
  CHECK(parse(query(ByteFormat::Binary, "102"), false).error().message == "'2' isn't a bit");
}

TEST_CASE("values are numbers of a size and sign, in the program's byte order or one chosen") {
  ByteQuery q = query(ByteFormat::Value, "513 3");
  q.size = 2;
  CHECK(must(q).value == bytes({0x01, 0x02, 0x03, 0x00}));
  CHECK(must(q, true).value == bytes({0x02, 0x01, 0x00, 0x03}));
  q.big_endian = false;
  CHECK(must(q, true).value == bytes({0x01, 0x02, 0x03, 0x00}));
  q.text = "40000";
  CHECK(parse(q, false).error().message == "Number must be in the range [-32768, 32767]");
  q.is_signed = false;
  CHECK(must(q).value == bytes({0x40, 0x9c}));
  q.text = "-1";
  CHECK(parse(q, false).error().message == "Negative numbers not allowed for unsigned values");
  q.text = "0x10 -";
  q.is_signed = true;
  CHECK(parse(q, false).error().code == Errc::InvalidArgument);
  q.text = "0x10";
  CHECK(must(q).value == bytes({0x10, 0x00}));
  // Sixteen bytes take all 128 bits (Ghidra keeps 64).
  q.size = 16;
  q.text = "-1";
  CHECK(must(q).value == std::vector<std::uint8_t>(16, 0xff));
  q.is_signed = false;
  q.text = "340282366920938463463374607431768211455";
  CHECK(must(q).value == std::vector<std::uint8_t>(16, 0xff));
  q.text = "340282366920938463463374607431768211456";
  CHECK(parse(q, false).error().message == "Number must be in the range [0, 340282366920938463463374607431768211455]");
  q.size = 3;
  CHECK(parse(q, false).error().code == Errc::Parse);
}

TEST_CASE("floats and doubles in Java's syntax, shown as Java's Double.toString shows them") {
  CHECK(must(query(ByteFormat::Float, "3.14")).value == bytes({0xc3, 0xf5, 0x48, 0x40}));
  CHECK(must(query(ByteFormat::Double, "3.14")).value == bytes({0x1f, 0x85, 0xeb, 0x51, 0xb8, 0x1e, 0x09, 0x40}));
  CHECK(must(query(ByteFormat::Float, "3.14"), true).value == bytes({0x40, 0x48, 0xf5, 0xc3}));
  CHECK(must(query(ByteFormat::Double, "0x1p3")).value == must(query(ByteFormat::Double, "8")).value);
  CHECK(must(query(ByteFormat::Float, "1.5f")).value == must(query(ByteFormat::Float, "+1.5")).value);
  CHECK(must(query(ByteFormat::Float, "-Infinity")).value == bytes({0, 0, 0x80, 0xff}));
  CHECK(parse(query(ByteFormat::Float, "-"), false).error().code == Errc::InvalidArgument);
  CHECK(parse(query(ByteFormat::Float, "1e"), false).error().code == Errc::InvalidArgument);
  CHECK(parse(query(ByteFormat::Float, "1.2.3"), false).error().code == Errc::Parse);
  CHECK(parse(query(ByteFormat::Float, "inf"), false).error().code == Errc::Parse);

  CHECK(java_double(static_cast<double>(3.14F)) == "3.140000104904175");
  CHECK(java_double(1e10) == "1.0E10");
  CHECK(java_double(std::numeric_limits<double>::denorm_min()) == "4.9E-324");
  CHECK(java_double(100) == "100.0");
  CHECK(java_double(0.001) == "0.001");
  CHECK(java_double(1e-4) == "1.0E-4");
  CHECK(java_double(1e7) == "1.0E7");
  CHECK(java_double(9999999.0) == "9999999.0");
  CHECK(java_double(-123.456) == "-123.456");
  CHECK(java_double(-0.0) == "-0.0");
  CHECK(java_double(std::nan("")) == "NaN");
  CHECK(java_double(-std::numeric_limits<double>::infinity()) == "-Infinity");
  CHECK(java_double(std::numeric_limits<double>::max()) == "1.7976931348623157E308");
}

TEST_CASE("strings in any charset, ASCII letters folded as Ghidra folds them, with escapes") {
  BytePattern hi = must(query(ByteFormat::String, "Hi!"));
  CHECK(hi.value == bytes({0x48, 0x49, 0x21}));
  CHECK(hi.mask == bytes({0xdf, 0xdf, 0xff}));
  ByteQuery q = query(ByteFormat::String, "A");
  q.charset = "UTF-16";
  CHECK(must(q).value == bytes({0x41, 0x00}));
  CHECK(must(q).mask == bytes({0xdf, 0xff}));
  CHECK(must(q, true).value == bytes({0x00, 0x41}));
  q.case_sensitive = true;
  CHECK(must(q).mask == bytes({0xff, 0xff}));
  // US-ASCII writes what it can't as "?"; UTF-8 writes it.
  CHECK(must(query(ByteFormat::String, "é")).value == bytes({0x3f}));
  q = query(ByteFormat::String, "é");
  q.charset = "UTF-8";
  CHECK(must(q).value == bytes({0xc3, 0xa9}));
  q = query(ByteFormat::String, "日");
  q.charset = "Shift_JIS";
  CHECK(must(q).value == bytes({0x93, 0xfa}));
  q = query(ByteFormat::String, "\\x41\\n\\q");
  q.escapes = true;
  q.case_sensitive = true;
  CHECK(must(q).value == bytes({0x41, 0x0a, '\\', 'q'}));
  q.charset = "nothing-like-it";
  CHECK(parse(q, false).error().message == "no charset named nothing-like-it");
  // Leading and trailing spaces are searched for, not trimmed.
  CHECK(must(query(ByteFormat::String, " a ")).value.size() == 3);
}

TEST_CASE("a regular expression's mistakes say where") {
  auto bad = parse(query(ByteFormat::Regex, "a(b"), false);
  REQUIRE_FALSE(bad);
  CHECK(bad.error().code == Errc::Parse);
  CHECK(bad.error().message.find("at character") != std::string::npos);
  CHECK(must(query(ByteFormat::Regex, "\\x48.")).is_regex());
}

TEST_CASE("a match's value is what its format reads in its bytes") {
  ByteQuery q = query(ByteFormat::Value, "");
  q.size = 2;
  CHECK(match_value(q, bytes({0xff, 0xff, 0x05, 0x00}), false) == "-1, 5");
  q.is_signed = false;
  CHECK(match_value(q, bytes({0xff, 0xff, 0x05, 0x00}), false) == "65535, 5");
  CHECK(match_value(q, bytes({0x00, 0x05}), true) == "5");
  CHECK(match_value(query(ByteFormat::Float, ""), bytes({0xc3, 0xf5, 0x48, 0x40}), false) == "3.140000104904175");
  q = query(ByteFormat::String, "");
  q.charset = "UTF-16";
  CHECK(match_value(q, bytes({'h', 0, 'i', 0}), false) == "hi");
  CHECK(match_value(query(ByteFormat::Hex, ""), bytes({1, 2}), false).empty());
}

TEST_CASE("combining results goes by start address, the longer match kept") {
  const auto at = [](std::uint64_t offset, std::uint64_t length) {
    Match m;
    m.address = program::Address{nullptr, offset};
    m.length = length;
    return m;
  };
  const std::vector<Match> a = {at(1, 1), at(2, 4), at(3, 1)}, b = {at(2, 8), at(3, 1), at(4, 1)};
  const auto starts = [](const std::vector<Match>& v) {
    std::vector<std::uint64_t> out;
    for (const Match& m : v) out.push_back(m.address.offset * 10 + m.length);
    return out;
  };
  CHECK(starts(combine(a, b, Combine::Union)) == std::vector<std::uint64_t>{11, 28, 31, 41});
  CHECK(starts(combine(a, b, Combine::Intersect)) == std::vector<std::uint64_t>{28, 31});
  CHECK(starts(combine(a, b, Combine::Xor)) == std::vector<std::uint64_t>{11, 41});
  CHECK(starts(combine(a, b, Combine::AMinusB)) == std::vector<std::uint64_t>{11});
  CHECK(starts(combine(a, b, Combine::BMinusA)) == std::vector<std::uint64_t>{41});
  CHECK(starts(combine(a, b, Combine::Replace)) == starts(b));
}

namespace {

/// A corpus program, read in place.
struct Opened {
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;

  [[nodiscard]] bool open(const std::string& project_name, const std::string& path) {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770" / (project_name + ".gpr");
    if (!install || !std::filesystem::exists(gpr)) return false;
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path(path);
    auto found = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(found);
    auto db = db::Database::open(found->data_dir, {});
    REQUIRE(db);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*db), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE(listed);
    model = std::move(*listed);
    return true;
  }

  std::vector<Match> all(const ByteQuery& q, const Scope& scope, std::size_t max = 100000, bool* more = nullptr) {
    auto s = find_bytes(*program, model.get(), q, scope, max);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    if (more != nullptr) *more = (*s)->results().more;
    return (*s)->results().matches;
  }
};

/// The first run of at least `n` zero bytes in loaded memory.
std::optional<program::Address> zeros(const program::Program& p, std::size_t n) {
  for (const program::AddressSet::Range& r : p.loaded_and_initialized().ranges()) {
    std::size_t run = 0;
    for (std::uint64_t o = r.first.offset; o <= r.last.offset; ++o) {
      const program::Address a{r.first.space, o};
      const program::MemoryBlock* b = p.block_at(a);
      std::byte v{};
      if (b == nullptr || !p.read_block(*b, o - b->start.offset, std::span(&v, 1))) {
        run = 0;
        continue;
      }
      run = v == std::byte{0} ? run + 1 : 0;
      if (run == n) return program::Address{r.first.space, o - n + 1};
    }
  }
  return std::nullopt;
}

}  // namespace

TEST_CASE("the Bytes mode over a program: regions, overlaps, filters, the limit, next and previous") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  const program::Program& p = *o.program;

  // A run of eight zeros: "00 00" overlaps (seven starts), a regular expression doesn't (four).
  const std::optional<program::Address> run = zeros(p, 8);
  REQUIRE(run);
  Scope eight;
  eight.within.emplace();
  eight.within->add(*run, program::Address{run->space, run->offset + 7});
  CHECK(o.all(query(ByteFormat::Hex, "00 00"), eight).size() == 7);
  CHECK(o.all(query(ByteFormat::Regex, "\\x00\\x00"), eight).size() == 4);
  // A match runs past the scope's end, as Ghidra's may: only where it starts is in scope.
  Scope last_two = eight;
  last_two.within.emplace();
  last_two.within->add(program::Address{run->space, run->offset + 6}, program::Address{run->space, run->offset + 7});
  CHECK(o.all(query(ByteFormat::Hex, "00"), last_two).size() == 2);

  // A debug section is in the OTHER space: searched with Other or All, not Loaded.
  Scope loaded, all;
  all.regions = Regions::All;
  Scope other;
  other.regions = Regions::Other;
  const program::MemoryBlock* debug = nullptr;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (debug == nullptr && b.initialized() && !b.start.space->is_loaded() && b.length >= 8) debug = &b;
  }
  REQUIRE(debug != nullptr);
  std::vector<std::byte> head(8);
  REQUIRE(p.read_block(*debug, 0, head));
  std::string hex;
  for (std::byte v : head) hex += std::format("{:02x} ", static_cast<int>(v));
  const ByteQuery elf = query(ByteFormat::Hex, hex);
  const std::vector<Match> in_other = o.all(elf, other);
  CHECK(std::ranges::any_of(in_other, [&](const Match& m) { return m.address == debug->start; }));
  for (const Match& m : in_other) CHECK_FALSE(m.address.space->is_loaded());
  CHECK(o.all(elf, all).size() == o.all(elf, loaded).size() + in_other.size());

  // The limit: max matches kept, and whether there were more.
  bool more = false;
  const std::vector<Match> capped = o.all(query(ByteFormat::Hex, "00"), loaded, 5, &more);
  CHECK(capped.size() == 5);
  CHECK(more);
  CHECK(capped.front().bytes == bytes({0}));
  more = true;
  (void)o.all(query(ByteFormat::Hex, "00 00"), eight, 7, &more);
  CHECK_FALSE(more);

  // Alignment, and the code unit filter: only instructions.
  ByteQuery aligned = query(ByteFormat::Hex, "00");
  aligned.alignment = 8;
  for (const Match& m : o.all(aligned, loaded, 2000)) CHECK(m.address.offset % 8 == 0);
  ByteQuery code = query(ByteFormat::Hex, "00");
  code.defined_data = false;
  code.undefined_data = false;
  const std::vector<Match> in_code = o.all(code, loaded);
  REQUIRE_FALSE(in_code.empty());
  for (const Match& m : in_code) CHECK(o.model->is_instruction(*o.model->containing(m.address)));
  CHECK(in_code.size() < o.all(query(ByteFormat::Hex, "00"), loaded).size());
  code.instructions = false;
  CHECK(find_bytes(p, o.model.get(), code, loaded, 10).error().message == "choose at least one of instructions, defined data and undefined data");
  code.instructions = true;
  CHECK(find_bytes(p, nullptr, code, loaded, 10).error().code == Errc::InvalidArgument);

  // Next from an address is at or after it; previous at or before it; none past the ends.
  const std::vector<Match> every = o.all(query(ByteFormat::Hex, "c3"), loaded);
  REQUIRE(every.size() >= 3);
  auto next = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, every[1].address, true);
  REQUIRE(next);
  REQUIRE(*next);
  CHECK((*next)->address == every[1].address);
  next = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, program::Address{every[1].address.space, every[1].address.offset + 1}, true);
  CHECK((*next)->address == every[2].address);
  auto previous = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, program::Address{every[2].address.space, every[2].address.offset - 1}, false);
  REQUIRE(*previous);
  CHECK((*previous)->address == every[1].address);
  previous = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, every.front().address, false);
  CHECK((*previous)->address == every.front().address);
  previous = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, program::Address{every.front().address.space, every.front().address.offset - 1}, false);
  CHECK_FALSE(*previous);
  next = find_next(p, o.model.get(), query(ByteFormat::Hex, "c3"), loaded, program::Address{every.back().address.space, every.back().address.offset + 1}, true);
  CHECK_FALSE(*next);

  // A search a slice at a time gets what it gets run straight through.
  auto stepped = find_bytes(p, o.model.get(), query(ByteFormat::Hex, "00"), all, 100000);
  REQUIRE(stepped);
  int steps = 0;
  while ((*stepped)->step(std::chrono::milliseconds(0))) ++steps;
  CHECK(steps > 0);
  CHECK((*stepped)->percent() == 100);
  CHECK((*stepped)->results().matches.size() == o.all(query(ByteFormat::Hex, "00"), all).size());
}

TEST_CASE("a text query is checked before it runs") {
  TextQuery q;
  CHECK(check(q).error().message == "Enter something to look for");
  q.text = "**";
  CHECK(check(q).error().message == "The pattern needs something besides wildcards");
  q.text = "?";
  CHECK(check(q));
  q.text = "a(";
  q.match = TextMatch::Regex;
  CHECK(check(q).error().code == Errc::Parse);
  q.match = TextMatch::Contains;
  CHECK(check(q));
  q.fields = TextFields{false, false, false, false, false};
  CHECK(check(q).error().message == "Choose at least one field to look in");
  q.source = TextSource::Displayed;
  CHECK(check(q));
}

TEST_CASE("the Text mode over a program: fields, match kinds, order and the limit") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& model = *o.model;
  const auto run = [&](TextQuery q, std::size_t max = 100000, Scope scope = {}) {
    auto s = find_text(model, q, scope, max);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    return (*s)->results();
  };
  TextQuery q;
  q.text = "MAIN";
  q.fields = TextFields{false, false, false, false, false};
  q.fields.labels = true;
  q.fields.functions = true;
  // Any case by default; a label and the function's signature, at main's entry.
  Results found = run(q);
  const program::Function* main = nullptr;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (model.symbols().name(*f->symbol) == "main") main = f;
  }
  REQUIRE(main != nullptr);
  bool label = false, signature = false;
  for (const Match& m : found.matches) {
    if (m.address != main->entry) continue;
    label = label || (m.field == "Label" && m.text == "main");
    signature = signature || (m.field == "Function Signature" && m.text.substr(m.start, m.size) == "main");
  }
  CHECK(label);
  CHECK(signature);
  for (std::size_t i = 1; i < found.matches.size(); ++i) CHECK(found.matches[i - 1].address <= found.matches[i].address);
  q.case_sensitive = true;
  CHECK(run(q).matches.empty());
  // Exact: a whole field; whole word: not inside a longer name.
  q.case_sensitive = false;
  q.text = "main";
  q.match = TextMatch::Exact;
  for (const Match& m : run(q).matches) CHECK(m.text == "main");
  q.match = TextMatch::Glob;
  q.text = "m?in";
  CHECK(std::ranges::any_of(run(q).matches, [&](const Match& m) { return m.field == "Label" && m.text == "main"; }));

  // Mnemonics and operands: as the listing shows them, a match the mnemonic's when it starts in it.
  TextQuery code;
  code.text = "CALL";
  code.fields = TextFields{false, false, false, false, false};
  code.fields.instruction_mnemonics = true;
  const Results calls = run(code);
  REQUIRE_FALSE(calls.matches.empty());
  for (const Match& m : calls.matches) {
    CHECK(m.field == "Mnemonic");
    CHECK(model.is_instruction(m.address));
  }
  code.text = "RBP";
  code.fields.instruction_mnemonics = false;
  code.fields.instruction_operands = true;
  for (const Match& m : run(code).matches) CHECK(m.field == "Operands");
  code.text = "MOV*RBP";
  code.fields.instruction_mnemonics = true;
  const Results moves = run(code);
  REQUIRE_FALSE(moves.matches.empty());
  CHECK(moves.matches.front().field == "Mnemonic");
  CHECK(moves.matches.front().text.starts_with("MOV"));

  // The limit, and a scope.
  const Results capped = run(code, 3);
  CHECK(capped.matches.size() == 3);
  CHECK(capped.more);
  Scope here;
  here.within.emplace();
  here.within->add(moves.matches.front().address, moves.matches.front().address);
  CHECK(run(code, 100, here).matches.size() >= 1);
  for (const Match& m : run(code, 100, here).matches) CHECK(m.address == moves.matches.front().address);

  // As displayed: every field the listing lays out, the address and bytes among them.
  TextQuery shown;
  shown.text = "main";
  shown.match = TextMatch::Exact;
  shown.source = TextSource::Displayed;
  Scope entry;
  entry.within.emplace();
  entry.within->add(main->entry, main->entry);
  CHECK(std::ranges::any_of(run(shown, 100, entry).matches, [](const Match& m) { return m.field == "Label"; }));
}

TEST_CASE("scalars are values, ranges and lists, read both ways") {
  auto q = parse_scalars("0x10..0xff, -1, 5");
  REQUIRE(q);
  REQUIRE(q->ranges.size() == 3);
  CHECK(q->ranges[0].first == 16);
  CHECK(q->ranges[0].second == 255);
  CHECK(q->ranges[1].first == -1);
  CHECK(parse_scalars("0xffffffffffffffff"));
  CHECK(parse_scalars("0x10000000000000000").error().code == Errc::Parse);
  CHECK(parse_scalars("9..3").error().code == Errc::Parse);
  CHECK(parse_scalars(" , ").error().code == Errc::InvalidArgument);
  CHECK(parse_scalars("12z").error().code == Errc::Parse);
}

TEST_CASE("the Scalars and References to modes over a program") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& model = *o.model;
  const auto run = [&](const ScalarQuery& q, std::size_t max = 100000) {
    auto s = find_scalars(model, q, {}, max);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    return (*s)->results();
  };
  ScalarQuery any = *parse_scalars("-0x8000000000000000..0xffffffffffffffff");
  const Results everything = run(any);
  REQUIRE(everything.matches.size() > 10);
  for (std::size_t i = 1; i < everything.matches.size(); ++i) CHECK(everything.matches[i - 1].address <= everything.matches[i].address);
  // A value finds the rows that hold it, its signed or unsigned reading.
  const Match& first = everything.matches.front();
  ScalarQuery one = *parse_scalars(std::to_string(*first.value));
  CHECK(std::ranges::any_of(run(one).matches, [&](const Match& m) { return m.address == first.address; }));
  // Operands with references are left out unless asked for.
  ScalarQuery referenced = any;
  referenced.include_referenced = true;
  CHECK(run(referenced).matches.size() > everything.matches.size());
  // Data only: each in a defined data item.
  ScalarQuery data = any;
  data.instructions = false;
  for (const Match& m : run(data).matches) CHECK(model.defined_data_containing(m.address) != nullptr);
  const Results capped = run(any, 4);
  CHECK(capped.matches.size() == 4);
  CHECK(capped.more);
  any.instructions = any.data = false;
  CHECK_FALSE(find_scalars(model, any, {}, 10));

  // A pointer the program defines is found as a possible reference to what it points to, and
  // the reference its data makes is stored already.
  std::optional<std::pair<program::Address, program::Address>> pointer;
  for (const auto& [at, d] : model.defined_data()) {
    if (!at.space->is_loaded()) continue;
    // An eight-byte pointer into memory, its bytes its value.
    if (d.length != 8 || pointer) continue;
    if (const std::optional<program::Address> to = model.pointer_value(at); to && to->space->is_loaded() && o.program->block_at(*to) != nullptr) pointer = std::pair{at, *to};
  }
  REQUIRE(pointer);
  ReferenceQuery rq;
  rq.targets.add(pointer->second);
  auto refs = find_references(model, rq, {}, 1000);
  REQUIRE_MESSAGE(refs, (refs ? "" : refs.error().message));
  (*refs)->run();
  const auto& found = (*refs)->results().matches;
  const auto hit = std::ranges::find_if(found, [&](const Match& m) { return m.address == pointer->first; });
  REQUIRE(hit != found.end());
  CHECK(hit->to == pointer->second);
  CHECK(hit->field == "Pointer");
  CHECK(hit->value == 1);
  for (const Match& m : found) CHECK(m.to == pointer->second);
  ReferenceQuery none;
  CHECK(find_references(model, none, {}, 10).error().code == Errc::InvalidArgument);
}

TEST_CASE("the Address tables mode finds runs of pointers, on past each") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g-static/hello")) return;
  listing::ListingModel& model = *o.model;
  Scope all;
  all.regions = Regions::All;
  analysis::TableQuery q;
  auto s = analysis::find_address_tables(model, q, all, 100000);
  REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
  (*s)->run();
  const auto& tables = (*s)->results().matches;
  REQUIRE_FALSE(tables.empty());
  for (std::size_t i = 0; i < tables.size(); ++i) {
    const Match& t = tables[i];
    CHECK(*t.value >= 3);
    CHECK(o.program->block_at(*t.to) != nullptr);
    CHECK(t.length >= static_cast<std::uint64_t>(*t.value) * 8);
    // None starts inside the one before.
    if (i > 0) CHECK(tables[i - 1].address.offset + tables[i - 1].length <= t.address.offset);
  }
  q.minimum_length = 1;
  CHECK(analysis::find_address_tables(model, q, all, 10).error().message == "A table has 2 entries or more");
  q.minimum_length = 6;
  auto longer = analysis::find_address_tables(model, q, all, 100000);
  REQUIRE(longer);
  (*longer)->run();
  CHECK((*longer)->results().matches.size() <= tables.size());
  for (const Match& t : (*longer)->results().matches) CHECK(*t.value >= 6);
}

TEST_CASE("the Instructions mode: assembly with wildcards, each line's encodings one after another (WildcardAssembler)") {
  CHECK(with_choices("MOV `Q1`,`Q2[0..0x20]`", {{"Q1", "RAX"}, {"Q2", "16"}}) == "MOV RAX,0x10");
  CHECK(with_choices("MOV `!Q1`,`Q2`", {{"Q1", "RAX"}}) == "MOV RAX,`Q2`");
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& model = *o.model;
  const program::Function* main = nullptr;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (model.symbols().name(*f->symbol) == "main") main = f;
  }
  REQUIRE(main != nullptr);
  const auto run = [&](const AssemblyQuery& q) {
    auto s = find_assembly(model, q, {}, 10000);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    REQUIRE_MESSAGE((*s)->results().problem.empty(), (*s)->results().problem);
    return (*s)->results().matches;
  };
  // A prologue with its registers left open: main's, its instructions' text as the listing has it.
  AssemblyQuery prologue;
  prologue.lines = {"ENDBR64", "PUSH `Q1`", "MOV RBP,`Q2`"};
  prologue.code_only = true;
  const std::vector<Match> prologues = run(prologue);
  const auto at_main = [&](const Match& m) { return m.address == main->entry; };
  REQUIRE(std::ranges::any_of(prologues, at_main));
  for (const Match& m : prologues) {
    CHECK(m.text.starts_with("ENDBR64; PUSH "));
    CHECK(m.length == 8);
    CHECK(m.bytes.size() == 8);
  }
  // Not only in code: at least those.
  prologue.code_only = false;
  CHECK(run(prologue).size() >= prologues.size());
  // A regular expression that main's register doesn't match.
  AssemblyQuery other;
  other.lines = {"ENDBR64", "PUSH `Q1/R1[0-5]`"};
  CHECK_FALSE(std::ranges::any_of(run(other), at_main));
  // Each line's encodings, each once: a register wildcard's are its registers'.
  AssemblyQuery one;
  one.lines = {"PUSH `Q1/R.P`"};
  auto lines = assemble_lines(model, one);
  REQUIRE_MESSAGE(lines, (lines ? "" : lines.error().message));
  REQUIRE(lines->size() == 1);
  const auto push = std::ranges::find_if(lines->front(), [](const LineEncoding& e) { return e.pattern.text() == "55"; });
  REQUIRE(push != lines->front().end());
  CHECK(push->choices == std::vector<std::pair<std::string, std::string>>{{"Q1", "RBP"}});
  // A line that doesn't assemble says which; "..." and no lines aren't for this mode.
  AssemblyQuery bad;
  bad.lines = {"PUSH RBP", "FROB `Q1`"};
  auto s = find_assembly(model, bad, {}, 10);
  REQUIRE(s);
  (*s)->run();
  CHECK((*s)->results().problem.starts_with("Line 2 doesn't assemble"));
  AssemblyQuery gap;
  gap.lines = {"PUSH RBP", "...", "RET"};
  CHECK(find_assembly(model, gap, {}, 10).error().code == Errc::InvalidArgument);
  CHECK(find_assembly(model, AssemblyQuery{}, {}, 10).error().code == Errc::InvalidArgument);
}

TEST_CASE("an instruction pattern is written as Ghidra's search strings write it") {
  // TEST EAX,EAX; PUSH ESI; PUSH 0x14; POP ESI with the operands masked (a worked example).
  BytePattern p;
  p.value = bytes({0x85, 0xc0, 0x50, 0x6a, 0x00, 0x58});
  p.mask = bytes({0xff, 0xc0, 0xf8, 0xff, 0x00, 0xf8});
  CHECK(ghidra_binary(p) == "1000010111......01010...01101010........01011...");
  CHECK(ghidra_hex(p) == "85 .. 5. 6a .. 5. ");
  CHECK(yara_string(p) == "85 ?? 5? 6A ?? 5? ");
  CHECK(yara_rule(p, "name") == "\n\nrule name\n{\n\tstrings:\n\t\t$STR1 = { 85 ?? 5? 6a ?? 5?  }\n\n\tcondition:\n\t\t$STR1\n}\n");
  // As the Bytes mode's hex, it reads back the same.
  BytePattern back = must(query(ByteFormat::Hex, p.text()));
  CHECK(back.value == p.value);
  CHECK(back.mask == p.mask);
}

TEST_CASE("the Instructions mode: sequences of instruction text, and code like a selection's") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& model = *o.model;
  const program::Function* main = nullptr;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (model.symbols().name(*f->symbol) == "main") main = f;
  }
  REQUIRE(main != nullptr);
  const auto run = [&](const SequenceQuery& q) {
    auto s = find_sequence(model, q, {}, 10000);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    return (*s)->results().matches;
  };
  SequenceQuery prologue;
  prologue.lines = {"endbr64", "push rbp", "mov rbp*rsp"};
  const std::vector<Match> prologues = run(prologue);
  CHECK(std::ranges::any_of(prologues, [&](const Match& m) { return m.address == main->entry; }));
  for (const Match& m : prologues) {
    CHECK(m.text.starts_with("ENDBR64; PUSH RBP; MOV RBP"));
    CHECK(m.length >= 6);
  }
  // A gap lets instructions come between, and none.
  SequenceQuery gapped;
  gapped.lines = {"endbr64", "...", "mov rbp*rsp"};
  CHECK(run(gapped).size() >= prologues.size());
  // A glob line is the whole instruction: "push" alone isn't "PUSH RBP".
  SequenceQuery partial;
  partial.lines = {"push"};
  CHECK(run(partial).empty());
  partial.match = TextMatch::Contains;
  CHECK_FALSE(run(partial).empty());
  SequenceQuery empty;
  empty.lines = {"...", ""};
  CHECK(find_sequence(model, empty, {}, 10).error().code == Errc::InvalidArgument);

  // Main's first instructions as a pattern find main; with the operands masked, at least as much.
  program::Address last = main->entry;
  for (int i = 0; i < 4; ++i) last = *model.next_instruction(last);
  auto pattern = instruction_pattern(model, main->entry, last);
  REQUIRE_MESSAGE(pattern, (pattern ? "" : pattern.error().message));
  CHECK(pattern->rows.size() == 5);
  CHECK(pattern->rows.front().text == "ENDBR64");
  const auto found = [&](const InstructionPattern& ip) {
    auto s = find_bytes(*o.program, &model, query(ByteFormat::Hex, combined(ip).text()), {}, 10000);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    return (*s)->results().matches;
  };
  const std::vector<Match> exact = found(*pattern);
  CHECK(std::ranges::any_of(exact, [&](const Match& m) { return m.address == main->entry; }));
  InstructionPattern loose = *pattern;
  mask(loose, PatternMask::Operands);
  CHECK(found(loose).size() >= exact.size());
  CHECK(ghidra_binary(combined(loose)).find('.') != std::string::npos);
  unmask_all(loose);
  CHECK(ghidra_binary(combined(loose)) == ghidra_binary(combined(*pattern)));
  CHECK(instruction_pattern(model, main->entry, main->entry, false, 0).error().code == Errc::InvalidArgument);
}

TEST_CASE("string candidates: Ghidra's String Search matchers, each with its status") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& model = *o.model;
  const auto run = [&](const StringQuery& q, Scope scope = {}) {
    auto s = find_strings(model, q, scope, 100000);
    REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
    (*s)->run();
    return (*s)->results().matches;
  };
  StringQuery q;
  q.defined = true;
  const std::vector<Match> loaded = run(q);
  // "Hello" is defined in .rodata: found again, its status Defined.
  const auto hello = std::ranges::find_if(loaded, [](const Match& m) { return m.text.starts_with("Hello"); });
  REQUIRE(hello != loaded.end());
  CHECK(*hello->value == static_cast<std::int64_t>(StringStatus::Defined));
  CHECK(hello->field == "string");
  for (std::size_t i = 1; i < loaded.size(); ++i) CHECK(loaded[i - 1].address <= loaded[i].address);
  // The compiler's note in .comment, an OTHER block: there only with every block, and not defined.
  Scope all;
  all.regions = Regions::All;
  const std::vector<Match> everywhere = run(q, all);
  CHECK(std::ranges::any_of(everywhere, [](const Match& m) { return m.text.find("GCC: (") != std::string::npos; }));
  CHECK(std::ranges::none_of(run(q), [](const Match& m) { return m.text.find("GCC: (") != std::string::npos; }));
  // Without the defined ones, none of those come back.
  q.defined = false;
  for (const Match& m : run(q, all)) CHECK(*m.value != static_cast<std::int64_t>(StringStatus::Defined));
  // Each is at least the minimum length, terminated, and of printable ASCII.
  for (const Match& m : everywhere) {
    CHECK(m.text.size() >= 5);
    CHECK(std::ranges::all_of(m.text, [](char c) { return (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r'; }));
  }
  // A charset's scan goes a slice at a time, and finds in slices what it finds at once.
  StringQuery encoded;
  encoded.charsets = {"Shift_JIS", "UTF-16"};
  encoded.ascii = false;
  encoded.defined = true;
  const std::vector<Match> whole = run(encoded, all);
  auto sliced = find_strings(model, encoded, all, 100000);
  REQUIRE(sliced);
  int slices = 0;
  while ((*sliced)->step(std::chrono::milliseconds(0))) ++slices;
  const std::vector<Match>& parts = (*sliced)->results().matches;
  REQUIRE(parts.size() == whole.size());
  for (std::size_t i = 0; i < parts.size(); ++i) {
    CHECK(parts[i].address == whole[i].address);
    CHECK(parts[i].length == whole[i].length);
    CHECK(parts[i].text == whole[i].text);
  }
  CHECK(slices > 1);
  REQUIRE(encoded_stats(**sliced) != nullptr);
  CHECK(encoded_stats(**sliced)->total > 0);
  q.min_length = 1;
  CHECK(find_strings(model, q, {}, 10).error().code == Errc::InvalidArgument);
  q.min_length = 5;
  q.charsets = {"no-such-charset"};
  CHECK(find_strings(model, q, {}, 10).error().message == "no charset named no-such-charset");
}

TEST_CASE("Encoded Strings' filters: StringInfo's scripts, codec errors and control characters, and the trigram validator") {
  const StringInfo han = string_info(U"日本語テキスト");
  CHECK(han.scripts == std::vector<std::string>{"HAN", "KATAKANA"});
  CHECK_FALSE(han.codec_error);
  CHECK_FALSE(han.control);
  CHECK(string_info(U"tab\tand\nline").scripts == std::vector<std::string>{"COMMON", "LATIN"});
  CHECK_FALSE(string_info(U"tab\tand\nline").control);
  CHECK(string_info(U"bell\x07").control);
  CHECK(string_info(U"bad \uFFFD").codec_error);
  CHECK(string_info(U"unassigned \U000E0080").control);  // not defined in Java's Unicode
  const auto& install = test::real_ghidra();
  if (!install) return;
  const std::filesystem::path file = install->root / "Ghidra/Features/Base/data/stringngrams/StringModel.sng";
  auto model = TrigramModel::load(file);
  REQUIRE_MESSAGE(model, (model ? "" : model.error().message));
  CHECK(model->valid(U"Press any key to continue"));
  CHECK(model->valid(U"The file could not be opened"));
  CHECK_FALSE(model->valid(U"x#Qz!kP@w"));
  CHECK_FALSE(model->valid(U"ab"));  // under three code points: no trigrams
  // A trigram model reads the word model's file too, and both take text for text.
  auto words = StringModel::load(file);
  REQUIRE(words);
  CHECK(words->is_word(U"Press any key to continue"));
  CHECK_FALSE(words->is_word(U"x#Qz!kP@w"));
}

TEST_CASE("the charset picker reads bytes in each charset, the most readable reading first") {
  const std::vector<std::string>& all = program::charset_names();
  using Bytes = std::vector<std::uint8_t>;
  const auto ranked = [&](const Bytes& bytes, bool big = false) { return search::rank_charsets(bytes, all, big); };
  const auto reading = [](const std::vector<search::CharsetReading>& list, std::string_view charset) {
    const auto it = std::ranges::find(list, charset, &search::CharsetReading::charset);
    REQUIRE(it != list.end());
    return *it;
  };
  // ASCII: US-ASCII, the first of those that read it alike; two bytes at a time it isn't text.
  const Bytes hello = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64};
  auto r = ranked(hello);
  CHECK(r.front().charset == "US-ASCII");
  CHECK(r.front().text == "Hello, world");
  CHECK(r.front().score == doctest::Approx(1.0));
  CHECK(reading(r, "UTF-16LE").score < 0.2);
  // UTF-16 in either byte order, the other order marked down; trailing NULs dropped.
  const Bytes le = {0x48, 0x00, 0x65, 0x00, 0x6c, 0x00, 0x6c, 0x00, 0x6f, 0x00, 0x20, 0x00, 0x74, 0x00, 0x68, 0x00, 0x65, 0x00, 0x72, 0x00, 0x65, 0x00, 0x00, 0x00};
  r = ranked(le);
  CHECK(r.front().charset == "UTF-16");
  CHECK(r.front().text == "Hello there");
  CHECK(reading(r, "UTF-16BE").score < 0.2);
  CHECK(reading(r, "US-ASCII").unreadable > 0);
  const Bytes be = {0x00, 0x48, 0x00, 0x65, 0x00, 0x6c, 0x00, 0x6c, 0x00, 0x6f, 0x00, 0x20, 0x00, 0x74, 0x00, 0x68, 0x00, 0x65, 0x00, 0x72, 0x00, 0x65};
  CHECK(ranked(be, true).front().charset == "UTF-16");
  CHECK(ranked(be, false).front().charset == "UTF-16BE");
  // Chinese in UTF-16, though most of its units are two printable ASCII bytes.
  const Bytes zh = {0x2d, 0x4e, 0x87, 0x65, 0x57, 0x5b, 0x26, 0x7b, 0x32, 0x4e};
  r = ranked(zh);
  CHECK(r.front().charset == "UTF-16");
  CHECK(r.front().text == "\u4e2d\u6587\u5b57\u7b26\u4e32");
  CHECK(r.front().scripts == std::vector<std::string>{"HAN"});
  // UTF-8 against Latin-1 and the other way round: UTF-8 read a byte at a time is marked down.
  const Bytes cafe8 = {0x55, 0x6e, 0x20, 0x63, 0x61, 0x66, 0xc3, 0xa9, 0x2c, 0x20, 0x6d, 0x65, 0x72, 0x63, 0x69};
  r = ranked(cafe8);
  CHECK(r.front().charset == "UTF-8");
  CHECK(reading(r, "ISO-8859-1").score < 0.9);
  const Bytes cafe1 = {0x55, 0x6e, 0x20, 0x63, 0x61, 0x66, 0xe9, 0x2c, 0x20, 0x6d, 0x65, 0x72, 0x63, 0x69};
  r = ranked(cafe1);
  CHECK(r.front().charset == "ISO-8859-1");
  CHECK(r.front().text == "Un caf\u00e9, merci");
  CHECK(reading(r, "UTF-8").unreadable == 1);
  // Cyrillic: windows-1251's reading above KOI8-R's case-swapped one, ISO-8859-5's with symbols
  // in its words, and Latin-1's accented letters.
  const Bytes ru = {0xcf, 0xf0, 0xe8, 0xe2, 0xe5, 0xf2, 0x2c, 0x20, 0xcc, 0xe8, 0xf0};
  r = ranked(ru);
  CHECK(r.front().charset == "windows-1251");
  CHECK(r.front().text == "\u041f\u0440\u0438\u0432\u0435\u0442, \u041c\u0438\u0440");
  CHECK(reading(r, "KOI8-R").words == doctest::Approx(0.0));
  for (const char* other : {"KOI8-R", "ISO-8859-5", "windows-1252", "ISO-8859-1", "IBM437"}) {
    INFO(other);
    CHECK(reading(r, other).score < r.front().score);
  }
  const Bytes koi = {0xf0, 0xd2, 0xc9, 0xd7, 0xc5, 0xd4, 0x2c, 0x20, 0xed, 0xc9, 0xd2};
  CHECK(reading(ranked(koi), "KOI8-R").score > reading(ranked(koi), "windows-1251").score);
  const Bytes ru8 = {0xd0, 0x9f, 0xd1, 0x80, 0xd0, 0xb8, 0xd0, 0xb2, 0xd0, 0xb5, 0xd1, 0x82, 0x2c, 0x20, 0xd0, 0x9c, 0xd0, 0xb8, 0xd1, 0x80};
  r = ranked(ru8);
  CHECK(r.front().charset == "UTF-8");
  CHECK(reading(r, "windows-1251").own_bytes < 0.5);
  // Japanese: kanji and kana are one script; Shift_JIS reads it whole, EUC-JP doesn't.
  const Bytes sjis = {0x93, 0xfa, 0x96, 0x7b, 0x8c, 0xea, 0x82, 0xcc, 0x83, 0x65, 0x83, 0x4c, 0x83, 0x58, 0x83, 0x67};
  r = ranked(sjis);
  const search::CharsetReading shift = reading(r, "Shift_JIS");
  CHECK(shift.score == doctest::Approx(1.0));
  CHECK(shift.score == doctest::Approx(r.front().score));
  CHECK(shift.scripts.size() == 3);
  CHECK(reading(r, "EUC-JP").score < 1.0);
  // Text in each script, read as it was written (or as a charset that reads those bytes alike).
  struct Sample {
    const char* encoded_as;
    Bytes bytes;
    std::string text;
  };
  const std::vector<Sample> samples = {
    {"cp1253", Bytes{0xca, 0xe1, 0xeb, 0xe7, 0xec, 0xdd, 0xf1, 0xe1, 0x20, 0xea, 0xfc, 0xf3, 0xec, 0xe5}, "\u039a\u03b1\u03bb\u03b7\u03bc\u03ad\u03c1\u03b1 \u03ba\u03cc\u03c3\u03bc\u03b5"},
    {"cp1253", Bytes{0xc4, 0xe5, 0xed, 0x20, 0xde, 0xf4, 0xe1, 0xed, 0x20, 0xe4, 0xf5, 0xed, 0xe1, 0xf4, 0xfc, 0x20, 0xf4, 0xef, 0x20, 0xdc, 0xed, 0xef, 0xe9, 0xe3, 0xec, 0xe1, 0x20, 0xf4, 0xef, 0xf5, 0x20, 0xe1, 0xf1, 0xf7, 0xe5, 0xdf, 0xef, 0xf5}, "\u0394\u03b5\u03bd \u03ae\u03c4\u03b1\u03bd \u03b4\u03c5\u03bd\u03b1\u03c4\u03cc \u03c4\u03bf \u03ac\u03bd\u03bf\u03b9\u03b3\u03bc\u03b1 \u03c4\u03bf\u03c5 \u03b1\u03c1\u03c7\u03b5\u03af\u03bf\u03c5"},
    {"cp1256", Bytes{0xe3, 0xd1, 0xcd, 0xc8, 0xc7, 0x20, 0xc8, 0xc7, 0xe1, 0xda, 0xc7, 0xe1, 0xe3}, "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645"},
    {"cp1256", Bytes{0xca, 0xda, 0xd0, 0xd1, 0x20, 0xdd, 0xca, 0xcd, 0x20, 0xc7, 0xe1, 0xe3, 0xe1, 0xdd, 0x20, 0xe1, 0xe1, 0xdf, 0xca, 0xc7, 0xc8, 0xc9}, "\u062a\u0639\u0630\u0631 \u0641\u062a\u062d \u0627\u0644\u0645\u0644\u0641 \u0644\u0644\u0643\u062a\u0627\u0628\u0629"},
    {"cp1255", Bytes{0xf9, 0xec, 0xe5, 0xed, 0x20, 0xf2, 0xe5, 0xec, 0xed}, "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd"},
    {"cp1255", Bytes{0xec, 0xe0, 0x20, 0xf0, 0xe9, 0xfa, 0xef, 0x20, 0xec, 0xf4, 0xfa, 0xe5, 0xe7, 0x20, 0xe0, 0xfa, 0x20, 0xe4, 0xf7, 0xe5, 0xe1, 0xf5}, "\u05dc\u05d0 \u05e0\u05d9\u05ea\u05df \u05dc\u05e4\u05ea\u05d5\u05d7 \u05d0\u05ea \u05d4\u05e7\u05d5\u05d1\u05e5"},
    {"euc-kr", Bytes{0xbe, 0xc8, 0xb3, 0xe7, 0xc7, 0xcf, 0xbc, 0xbc, 0xbf, 0xe4, 0x20, 0xbc, 0xbc, 0xb0, 0xe8}, "\uc548\ub155\ud558\uc138\uc694 \uc138\uacc4"},
    {"euc-kr", Bytes{0xc6, 0xc4, 0xc0, 0xcf, 0xc0, 0xbb, 0x20, 0xbf, 0xad, 0x20, 0xbc, 0xf6, 0x20, 0xbe, 0xf8, 0xbd, 0xc0, 0xb4, 0xcf, 0xb4, 0xd9}, "\ud30c\uc77c\uc744 \uc5f4 \uc218 \uc5c6\uc2b5\ub2c8\ub2e4"},
    {"gbk", Bytes{0xce, 0xde, 0xb7, 0xa8, 0xb4, 0xf2, 0xbf, 0xaa, 0xce, 0xc4, 0xbc, 0xfe, 0xbd, 0xf8, 0xd0, 0xd0, 0xd0, 0xb4, 0xc8, 0xeb}, "\u65e0\u6cd5\u6253\u5f00\u6587\u4ef6\u8fdb\u884c\u5199\u5165"},
    {"big5", Bytes{0xb5, 0x4c, 0xaa, 0x6b, 0xb6, 0x7d, 0xb1, 0xd2, 0xc0, 0xc9, 0xae, 0xd7, 0xb6, 0x69, 0xa6, 0xe6, 0xbc, 0x67, 0xa4, 0x4a}, "\u7121\u6cd5\u958b\u555f\u6a94\u6848\u9032\u884c\u5beb\u5165"},
    {"shift_jis", Bytes{0x83, 0x74, 0x83, 0x40, 0x83, 0x43, 0x83, 0x8b, 0x82, 0xf0, 0x8a, 0x4a, 0x82, 0xaf, 0x82, 0xdc, 0x82, 0xb9, 0x82, 0xf1, 0x82, 0xc5, 0x82, 0xb5, 0x82, 0xbd}, "\u30d5\u30a1\u30a4\u30eb\u3092\u958b\u3051\u307e\u305b\u3093\u3067\u3057\u305f"},
    {"euc-jp", Bytes{0xc6, 0xfc, 0xcb, 0xdc, 0xb8, 0xec, 0xa4, 0xce, 0xa5, 0xc6, 0xa5, 0xad, 0xa5, 0xb9, 0xa5, 0xc8}, "\u65e5\u672c\u8a9e\u306e\u30c6\u30ad\u30b9\u30c8"},
    {"cp1251", Bytes{0xcd, 0xe5, 0x20, 0xf3, 0xe4, 0xe0, 0xeb, 0xee, 0xf1, 0xfc, 0x20, 0xee, 0xf2, 0xea, 0xf0, 0xfb, 0xf2, 0xfc, 0x20, 0xf4, 0xe0, 0xe9, 0xeb, 0x20, 0xe4, 0xeb, 0xff, 0x20, 0xe7, 0xe0, 0xef, 0xe8, 0xf1, 0xe8}, "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043e\u0442\u043a\u0440\u044b\u0442\u044c \u0444\u0430\u0439\u043b \u0434\u043b\u044f \u0437\u0430\u043f\u0438\u0441\u0438"},
    {"koi8-r", Bytes{0xf0, 0xd2, 0xc9, 0xd7, 0xc5, 0xd4, 0x2c, 0x20, 0xcd, 0xc9, 0xd2}, "\u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440"},
    {"cp1250", Bytes{0x5a, 0x61, 0xbf, 0xf3, 0xb3, 0xe6, 0x20, 0x67, 0xea, 0x9c, 0x6c, 0xb9, 0x20, 0x6a, 0x61, 0x9f, 0xf1}, "Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144"},
    {"latin-1", Bytes{0xa9, 0x20, 0x32, 0x30, 0x32, 0x34, 0x20, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x4c, 0x74, 0x64, 0x2e}, "\u00a9 2024 Example Ltd."},
  };
  for (const Sample& s : samples) {
    INFO(s.encoded_as);
    const auto list = ranked(s.bytes);
    CHECK(list.front().text == s.text);
  }
  // The decoder: glibc's windows-1255 and windows-1258 hold a letter back for a mark after it, and
  // compose them; Java gives each byte its character, and so does Geryon, the last one too.
  CHECK(search::charsets::code_points(search::charsets::decode("windows-1258", Bytes{0x56, 0x69, 0xea, 0xf2, 0x74})) == U"Vi\u00ea\u0323t");
  CHECK(search::charsets::decode("windows-1255", Bytes{0xf9, 0xec, 0xe5, 0xed}) == "\u05e9\u05dc\u05d5\u05dd");
  CHECK(search::charsets::decode_one("windows-1255", Bytes{0xed}) == std::optional<std::pair<char32_t, std::size_t>>(std::pair{char32_t{0x05dd}, std::size_t{1}}));
  // Nothing to read.
  r = ranked(Bytes{0, 0, 0, 0});
  CHECK(r.front().score == doctest::Approx(0.0));
  CHECK(r.front().text.empty());
}

TEST_CASE("Copy As: Ghidra's formats as Ghidra writes them, Geryon's beside them, and pasted bytes read back") {
  // Pasted text: every byte format reads back as its bytes.
  const std::vector<std::byte> abc = {std::byte{0x41}, std::byte{0x90}, std::byte{0x0a}};
  for (const char* text : {"41 90 0a", "41900a", "b'\\x41\\x90\\x0a'", "[ 0x41, 0x90, 0x0a ]", "{ 0x41, 0x90, 0x0a }", "b\"\\x41\\x90\\x0a\"",
                           "[]byte{0x41, 0x90, 0x0a}", "new byte[] { 0x41, (byte) 0x90, 0x0a }", "\\x41\\x90\\x0a", "  41 90\n0a  ", "[65, 144, 10]"}) {
    CHECK_MESSAGE(copy::parse_bytes(text) == std::optional(abc), text);
  }
  CHECK(copy::parse_bytes("b'A\\x90\\n'") == std::optional(abc));
  for (const char* text : {"", "hello", "414", "[ 0x41, ]x", "{ 0x100 }", "b'\\x4'"}) CHECK_MESSAGE(!copy::parse_bytes(text), text);

  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  listing::ListingModel& m = *o.model;
  const program::Function* main = nullptr;
  for (const program::Function& f : m.functions().all()) {
    if (f.symbol != nullptr && m.symbols().name(*f.symbol) == "main") main = &f;
  }
  REQUIRE(main != nullptr);
  copy::What at_entry;
  at_entry.cursor = main->entry;  // ENDBR64: f3 0f 1e fa
  const auto as = [&](std::string_view id, const copy::What& what) {
    auto text = copy::copy_as(m, id, what);
    REQUIRE_MESSAGE(text, (text ? "" : text.error().message));
    return *text;
  };
  CHECK(as("bytes", at_entry) == "f3 0f 1e fa");
  CHECK(as("bytes_no_spaces", at_entry) == "f30f1efa");
  CHECK(as("python_bytes", at_entry) == "b'\\xf3\\x0f\\x1e\\xfa'");
  CHECK(as("python_list", at_entry) == "[ 0xf3, 0x0f, 0x1e, 0xfa ]");
  CHECK(as("c_array", at_entry) == "{ 0xf3, 0x0f, 0x1e, 0xfa }");
  CHECK(as("java", at_entry) == "new byte[] { (byte) 0xf3, 0x0f, 0x1e, (byte) 0xfa }");
  CHECK(as("go", at_entry) == "[]byte{0xf3, 0x0f, 0x1e, 0xfa}");
  CHECK(as("base64", at_entry) == "8w8e+g==");
  CHECK(as("address", at_entry) == program::ghidra_address_string(main->entry));
  CHECK(as("address_offset", at_entry) == "main");
  copy::What inside = at_entry;
  inside.cursor = program::Address{main->entry.space, main->entry.offset + 4};
  CHECK(as("address_offset", inside) == "main + 0x4");
  CHECK(as("function_offset", inside) == "4");
  CHECK(as("imagebase_offset", at_entry) == std::format("{:x}", main->entry.offset - o.program->image_base().offset));
  const std::string file = as("file_offset", at_entry);
  CHECK(file != "<NO_OFFSET>");
  // Each copied format of bytes pastes back as them.
  for (const copy::Format& f : copy::formats()) {
    if (f.takes != copy::Takes::Bytes || f.id == "yara" || f.id == "pattern" || f.id == "pattern_commented" || f.id == "base64") continue;
    CHECK_MESSAGE(copy::parse_bytes(as(f.id, at_entry)) == std::optional(std::vector<std::byte>{std::byte{0xf3}, std::byte{0x0f}, std::byte{0x1e}, std::byte{0xfa}}), f.id);
  }
  // A selection: its bytes in order; code as the listing shows it, labels on lines of their own.
  copy::What first_two = at_entry;
  const program::Address after = m.unit_end(main->entry);
  first_two.selection.add(main->entry, m.unit_end(program::Address{after.space, after.offset + 1}));
  CHECK(as("bytes", first_two).starts_with("f3 0f 1e fa "));
  const std::string code = as("assembly", first_two);
  CHECK(code.starts_with("ENDBR64\n"));
  CHECK(code.ends_with("\n"));
  CHECK(as("code", first_two).find("ENDBR64") != std::string::npos);
  // A YARA string with addresses masked; unknown formats refused.
  CHECK(as("yara", first_two).starts_with("{ F3 0F 1E FA"));
  // A pattern with each instruction's text after it, a line each.
  const std::string commented = as("pattern_commented", first_two);
  CHECK_MESSAGE(commented.starts_with("f3 0f 1e fa  // ENDBR64\n"), commented);
  CHECK(std::ranges::count(commented, '\n') == 1);
  CHECK_FALSE(copy::copy_as(m, "nope", at_entry));
  CHECK(copy::format("bytes")->ghidra);
  CHECK_FALSE(copy::format("rust")->ghidra);
}

TEST_CASE("checksums: Ghidra's algorithms and options, the check values, and the file as imported") {
  const std::string nine = "123456789";
  const auto of = [&](std::string_view id, const copy::ChecksumOptions& o = {}, std::string_view text = "123456789") {
    auto c = copy::Checksum::make(id, o);
    REQUIRE_MESSAGE(c, (c ? "" : c.error().message));
    (*c)->update(std::as_bytes(std::span(text.data(), text.size())));
    return copy::ChecksumResult{std::string(id), (*c)->finish()}.hex();
  };
  // The catalog's check values.
  CHECK(of("crc32") == "cbf43926");
  CHECK(of("crc32c") == "e3069283");
  CHECK(of("crc64") == "995dc9bbdf1939fa");
  CHECK(of("crc16") == "bb3d");
  CHECK(of("crc16_ccitt") == "29b1");
  CHECK(of("adler32") == "091e01de");
  CHECK(of("md5") == "25f9e794323b453885f5181f1b624d0b");
  CHECK(of("sha1") == "f7c3bc1d808e04732adf679965ccc34ca7ae3441");
  CHECK(of("sha256") == "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225");
  CHECK(of("md2", {}, "") == "8350e5a3e24c153df2275c9f80692773");
  CHECK(of("md2", {}, "abc") == "da853b0d3f88d99b30283a69e6ded6bb");
  CHECK(of("md2", {}, "abcdefghijklmnopqrstuvwxyz") == "4e8ddff3650292ab5a4108c3aa47940b");
  // BasicChecksumAlgorithm: bytes, or big-endian words, summed; carries folded; complements.
  CHECK(of("checksum8") == "dd");
  CHECK(of("checksum16") == "09d4");
  copy::ChecksumOptions carry;
  carry.carry = true;
  CHECK(of("checksum16", carry) == "09d5");
  copy::ChecksumOptions ones;
  ones.ones_complement = true;
  CHECK(of("checksum8", ones) == "22");
  copy::ChecksumOptions twos;
  twos.twos_complement = true;
  CHECK(of("checksum8", twos) == "23");
  copy::ChecksumOptions little;
  little.word_order = copy::ChecksumOptions::WordOrder::Little;
  CHECK(of("checksum16", little) == "d509");  // 0x3231+0x3433+0x3635+0x3837+0x0039
  copy::ChecksumOptions xors;
  xors.xor_words = true;
  CHECK(of("checksum8", xors) == "31");
  CHECK(copy::ChecksumResult{"crc16", {0xbb, 0x3d}}.decimal() == "47933");
  CHECK_FALSE(copy::Checksum::make("nope", {}));

  // Over a program: its imported file's MD5 is the one the import kept; with no patches, the file
  // with patches (relocations put back) is the file.
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g/hello")) return;
  const program::Program& p = *o.program;
  auto original = copy::checksums(p, {"md5", "sha256", "crc32"}, {}, copy::ChecksumSource::OriginalFile);
  REQUIRE_MESSAGE(original, (original ? "" : original.error().message));
  REQUIRE(original->size() == 3);
  const std::optional<std::string> md5 = p.option("Program Information", "Executable MD5");
  REQUIRE(md5);
  CHECK((*original)[0].hex() == *md5);
  auto patched = copy::checksums(p, {"md5", "sha256", "crc32"}, {}, copy::ChecksumSource::PatchedFile);
  REQUIRE(patched);
  CHECK((*patched)[1].hex() == (*original)[1].hex());
  // Memory: all of it, or a part; every algorithm at once.
  auto memory = copy::checksums(p, {}, {}, copy::ChecksumSource::Memory);
  REQUIRE(memory);
  CHECK(memory->size() == copy::checksum_algorithms().size());
  program::AddressSet first;
  const program::AddressSet::Range r = p.loaded_and_initialized().ranges().front();
  first.add(r.first, program::Address{r.first.space, r.first.offset + 8});
  auto part = copy::checksums(p, {"md5"}, {}, copy::ChecksumSource::Memory, &first);
  REQUIRE(part);
  std::vector<std::byte> nine_bytes(9);
  REQUIRE(p.read(r.first, nine_bytes));
  auto direct = copy::Checksum::make("md5", {});
  REQUIRE(direct);
  (*direct)->update(nine_bytes);
  CHECK((*part)[0].value == (*direct)->finish());
}
