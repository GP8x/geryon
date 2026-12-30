#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "geryon/base/confine.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/decomp/cache.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/process.hh"
#include "geryon/decomp/rule_bisect.hh"
#include "geryon/decomp/structure.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/files.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::decomp;

TEST_CASE("marshal: what's encoded reads back") {
  const Ids ids(compat::profiles().back());
  Encoder e(ids);
  e.open("doc");
  e.signed_integer("id", -5);
  e.unsigned_integer("offset", 0xC000000000000001ULL);
  e.string("name", "a name");
  e.boolean("typelock", true);
  e.open("addr");
  e.close("addr");
  e.close("doc");
  Decoder d(ids, nullptr, e.bytes());
  REQUIRE(d.open("doc"));
  CHECK(d.read_signed("id") == -5);
  CHECK(d.read_unsigned("offset") == 0xC000000000000001ULL);
  CHECK(d.read_string("name") == "a name");
  CHECK(d.read_bool("typelock") == true);
  CHECK(d.peek() == ids.element("addr"));
  CHECK(d.open() == ids.element("addr"));
  d.close();
  CHECK(d.peek() == 0);
  d.close();
}

TEST_CASE("high: a block's out-edges are where the decompiler puts them, not the order they're read in") {
  const Ids ids(compat::profiles().back());
  std::vector<lang::SpaceInfo> sleigh = {
      {.name = "const", .kind = lang::SpaceInfo::Kind::Constant, .index = 0, .addr_size = 8, .word_size = 1},
      {.name = "unique", .kind = lang::SpaceInfo::Kind::Internal, .index = 1, .addr_size = 4, .word_size = 1},
      {.name = "ram", .kind = lang::SpaceInfo::Kind::Processor, .index = 2, .addr_size = 8, .word_size = 1},
  };
  auto spaces = program::AddressFactory::build(sleigh, "ram");
  REQUIRE(spaces);
  // Block 0 ends in a conditional: its false successor (out-edge 0) is block 2 and its true one
  // (out-edge 1) block 1, but block 1's in-edge comes first in the stream. A block 3 reached
  // from both, its in-edges naming their places among each source's out-edges.
  struct In {
    int end, rev;
  };
  const std::vector<std::vector<In>> in = {{}, {{0, 1}}, {{0, 0}}, {{2, 0}, {1, 0}}};
  const auto encode = [&](bool with_rev) {
    Encoder e(ids);
    e.open("ast");
    e.open("varnodes");
    e.close("varnodes");
    for (std::size_t b = 0; b < in.size(); ++b) {
      e.open("block");
      e.signed_integer("index", static_cast<std::int64_t>(b));
      e.open("rangelist");
      e.close("rangelist");
      e.close("block");
    }
    for (std::size_t b = 0; b < in.size(); ++b) {
      e.open("blockedge");
      e.signed_integer("index", static_cast<std::int64_t>(b));
      for (const In& edge : in[b]) {
        e.open("edge");
        e.signed_integer("end", edge.end);
        if (with_rev) e.signed_integer("rev", edge.rev);
        e.close("edge");
      }
      e.close("blockedge");
    }
    e.close("ast");
    return e.bytes();
  };
  const std::string bytes = encode(true);
  Decoder d(ids, spaces->get(), bytes);
  HighTree tree;
  REQUIRE(decode_tree(ids, **spaces, d, tree));
  REQUIRE(tree.blocks.size() == 4);
  CHECK(tree.blocks[0].out == std::vector<int>{2, 1});
  CHECK(tree.blocks[1].out == std::vector<int>{3});
  CHECK(tree.blocks[2].out == std::vector<int>{3});
  CHECK(tree.blocks[3].in == std::vector<int>{2, 1});
  CHECK(tree.blocks[1].in == std::vector<int>{0});

  // An edge without its place, or with one out of range, is bad input, not a crash.
  const std::string bad = encode(false);
  Decoder d2(ids, spaces->get(), bad);
  HighTree bad_tree;
  CHECK_FALSE(decode_tree(ids, **spaces, d2, bad_tree));
}

TEST_CASE("high: an op writes no constant, no input, and no varnode another op writes after it, as Java's PcodeSyntaxTree.setOutput has it") {
  const Ids ids(compat::profiles().back());
  std::vector<lang::SpaceInfo> sleigh = {
      {.name = "const", .kind = lang::SpaceInfo::Kind::Constant, .index = 0, .addr_size = 8, .word_size = 1},
      {.name = "unique", .kind = lang::SpaceInfo::Kind::Internal, .index = 1, .addr_size = 4, .word_size = 1},
      {.name = "ram", .kind = lang::SpaceInfo::Kind::Processor, .index = 2, .addr_size = 8, .word_size = 1},
  };
  auto spaces = program::AddressFactory::build(sleigh, "ram");
  REQUIRE(spaces);
  const program::AddressSpace& ram = *(*spaces)->find("ram");
  const program::AddressSpace& constant = *(*spaces)->find("const");
  Encoder e(ids);
  e.open("ast");
  e.open("varnodes");
  const auto varnode = [&](const program::AddressSpace& space, std::uint64_t offset, int ref, bool input) {
    e.open("addr");
    e.space("space", space);
    e.unsigned_integer("offset", offset);
    e.signed_integer("size", 4);
    e.unsigned_integer("ref", static_cast<std::uint64_t>(ref));
    if (input) e.boolean("input", true);
    e.close("addr");
  };
  varnode(constant, 0x10000, 1, false);
  varnode(ram, 0x2000, 2, false);
  varnode(ram, 0x3000, 3, true);
  e.close("varnodes");
  e.open("block");
  e.signed_integer("index", 0);
  e.open("rangelist");
  e.close("rangelist");
  const auto op = [&](int uniq, int output) {
    e.open("op");
    e.signed_integer("code", 1);  // COPY
    e.open("seqnum");
    e.address_attributes({&ram, 0x1000});
    e.unsigned_integer("uniq", static_cast<std::uint64_t>(uniq));
    e.close("seqnum");
    for (const int ref : {output, 1}) {
      e.open("addr");
      e.unsigned_integer("ref", static_cast<std::uint64_t>(ref));
      e.close("addr");
    }
    e.close("op");
  };
  op(1, 1);  // a constant written: no output
  op(2, 2);
  op(3, 2);  // the same varnode written again: the first op loses it
  op(4, 3);  // an input written: no output
  e.close("block");
  e.close("ast");
  const std::string bytes = e.bytes();
  Decoder d(ids, spaces->get(), bytes);
  HighTree tree;
  REQUIRE(decode_tree(ids, **spaces, d, tree));
  REQUIRE(tree.ops.size() == 4);
  CHECK(tree.ops[0].output == -1);
  CHECK(tree.ops[1].output == -1);
  CHECK(tree.ops[2].output == tree.varnode(2));
  CHECK(tree.varnodes[static_cast<std::size_t>(tree.varnode(2))].def == 2);
  CHECK(tree.ops[3].output == -1);
  CHECK(tree.varnodes[static_cast<std::size_t>(tree.varnode(3))].input);
  CHECK(tree.varnodes[static_cast<std::size_t>(tree.varnode(1))].def == -1);
}

TEST_CASE("cache: what's stored comes back, under its key, and the oldest goes first") {
  test::TempDir dir;
  const program::AddressSpace space{.name = "ram"};
  Decompiled done;
  done.output = std::string(4096, 'x');
  done.error = "a warning";
  {
    DecompileCache cache(dir.path(), cache_key({"program", "version", "options"}), 1 << 20);
    const program::Address entry{&space, 0x1000};
    CHECK_FALSE(cache.find(entry).has_value());
    cache.store(entry, done);
    auto back = cache.find(entry);
    REQUIRE(back.has_value());
    CHECK(back->output == done.output);
    CHECK(back->error == done.error);
    CHECK_FALSE(cache.find(program::Address{&space, 0x2000}).has_value());
  }
  // Another decompiler, or other options, has a key of its own.
  CHECK(cache_key({"program", "version", "options"}) != cache_key({"program", "version 2", "options"}));
  DecompileCache other(dir.path(), cache_key({"program", "version 2", "options"}), 1 << 20);
  CHECK_FALSE(other.find(program::Address{&space, 0x1000}).has_value());

  // Past the limit, it comes back under it.
  test::TempDir small;
  DecompileCache tight(small.path(), "key", 64 * 1024);
  std::mt19937 random(1);
  for (int i = 0; i < 64; ++i) {
    std::string noise(16 * 1024, '\0');
    for (char& c : noise) c = static_cast<char>(random());
    done.output = std::move(noise);
    tight.store(program::Address{&space, static_cast<std::uint64_t>(i)}, done);
  }
  std::uint64_t total = 0;
  for (const auto& file : std::filesystem::recursive_directory_iterator(small.path())) {
    if (file.is_regular_file()) total += file.file_size();
  }
  CHECK(total <= std::uint64_t{64} * 1024 + 2 * 16 * 1024);
  CHECK(tight.find(program::Address{&space, 63}).has_value());
  CHECK_FALSE(tight.find(program::Address{&space, 0}).has_value());
}

namespace {

/// A small program of the corpus and all it takes to decompile it. Skipped without one.
struct Fixture {
  std::optional<lang::LanguageRegistry> languages;
  std::optional<program::GuidNames> guids;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::filesystem::path binary;

  [[nodiscard]] bool open(std::string_view project_name = "programs-xtensa-elf-4fd76447", std::string_view path = "/programs-xtensa-elf-4fd76447/O2g/strings.o") {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770" / (std::string(project_name) + ".gpr");
    if (!install || !std::filesystem::exists(gpr)) return false;
    // Past here, it's there to be read: what stops it is a failure, not a reason to skip.
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path(std::string(path));
    auto item = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(item);
    auto opened = db::Database::open(item->data_dir, {});
    REQUIRE(opened);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto names = program::GuidNames::load(install->root);
    REQUIRE(names);
    guids = std::move(*names);
    auto read = program::Program::open(std::move(*opened), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto config = listing::ListingModel::default_config(*program);
    config.guids = &*guids;
    auto listed = listing::ListingModel::open(*program, std::move(config));
    REQUIRE(listed);
    model = std::move(*listed);
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
    }
    REQUIRE_FALSE(binary.empty());
    return true;
  }
};

using Pool = DecompilerPool;

std::vector<const program::Function*> functions_of(const listing::ListingModel& model) {
  std::vector<const program::Function*> out;
  for (const program::Function& f : model.functions().all()) {
    if (!f.external) out.push_back(&f);
  }
  return out;
}

}  // namespace

TEST_CASE("pool: every function, in parallel and confined") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 2;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const Ids ids(fixture.program->profile());
  std::mutex mutex;
  int finished = 0, with_c = 0, with_tree = 0;
  // Syntax colors as the decompiler numbers them, a plain token's left out of its markup.
  int names = 0, punctuation = 0, miscolored = 0;
  const auto functions = functions_of(*fixture.model);
  for (const program::Function* f : functions) {
    (*pool)->submit(*f, Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      const std::lock_guard<std::mutex> lock(mutex);
      ++finished;
      REQUIRE(done);
      if (done->status != Decompiled::Status::Ok) return;
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      with_c += function->lines.empty() ? 0 : 1;
      with_tree += function->tree && !function->tree->ops.empty() ? 1 : 0;
      for (const CLine& line : function->lines) {
        for (const CToken& t : line.tokens) {
          if (t.kind == CToken::Kind::FunctionName) {
            ++(t.color == syntax::kFunction ? names : miscolored);
          } else if (t.kind == CToken::Kind::Syntax && (t.text == ";" || t.text == "{" || t.text == "}")) {
            ++(t.color == syntax::kPlain ? punctuation : miscolored);
          }
        }
      }
    });
  }
  (*pool)->wait();
  CHECK(finished == static_cast<int>(functions.size()));
  CHECK(with_c > 0);
  CHECK(with_tree > 0);
  CHECK(names > 0);
  CHECK(punctuation > 0);
  CHECK(miscolored == 0);
}

TEST_CASE("pool: the decompiler's options reach it") {
  Fixture fixture;
  if (!fixture.open()) return;
  const Ids ids(fixture.program->profile());
  const auto first_c = [&](std::vector<DecompileOption> asked) {
    Pool::Options options;
    options.binary = fixture.binary;
    options.processes = 1;
    options.options = std::move(asked);
    auto pool = Pool::open(*fixture.model, options);
    REQUIRE(pool);
    std::string text;
    (*pool)->submit(*functions_of(*fixture.model).front(), Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      REQUIRE(done);
      REQUIRE(done->status == Decompiled::Status::Ok);
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      text = c_text(function->lines);
    });
    (*pool)->wait();
    return text;
  };
  const std::vector<DecompileOption> plain = {{"readonly", "on", "", ""}, {"setlanguage", "c-language", "", ""}, {"protoeval", "default", "", ""}};
  std::vector<DecompileOption> changed = plain;
  changed.insert(changed.begin() + 2, {"braceformat", "function", "same", ""});
  const std::string before = first_c(plain), after = first_c(changed);
  CHECK(before.find("\n{") != std::string::npos);
  CHECK(after.find("\n{") == std::string::npos);
  CHECK(after.find(" {\n") != std::string::npos);
}

TEST_CASE("dynamic hash: an op's input or output is found again as Ghidra's DynamicHash(op, slot) finds it (Force Union Field)" * doctest::timeout(600)) {
  // Ghidra's own hashes for every op of two programs (tests/data/decomp/README.md).
  std::ifstream in(std::filesystem::path(GERYON_TESTS_DIR) / "data/decomp/op-hashes.txt");
  REQUIRE(in);
  struct Expected {
    std::string entry, at;
    std::uint32_t time = 0;
    int code = 0, slot = 0;
    std::string hash, address;
  };
  std::vector<std::pair<std::pair<std::string, std::string>, std::vector<Expected>>> programs;
  for (std::string line; std::getline(in, line);) {
    std::istringstream words(line);
    std::string first;
    words >> first;
    if (first == "program") {
      std::string project, path;
      words >> project >> path;
      programs.push_back({{project, path}, {}});
      continue;
    }
    Expected e;
    e.entry = first;
    words >> e.at >> e.time >> e.code >> e.slot >> e.hash;
    std::getline(words >> std::ws, e.address);
    REQUIRE_FALSE(programs.empty());
    programs.back().second.push_back(e);
  }
  int checked = 0, positioned = 0, other_methods = 0;
  for (const auto& [where, expected] : programs) {
    Fixture fixture;
    if (!fixture.open(where.first, where.second)) return;
    const Ids ids(fixture.program->profile());
    Pool::Options options;
    options.binary = fixture.binary;
    options.processes = 1;
    options.options = analysis_decompile_options(true);  // new DecompileOptions()
    auto pool = Pool::open(*fixture.model, options);
    REQUIRE(pool);
    std::mutex mutex;
    std::map<std::string, std::optional<DecodedFunction>> decoded;
    for (const Expected& e : expected) decoded[e.entry];
    for (auto& [entry, out] : decoded) {
      const auto at = fixture.model->find(entry);
      REQUIRE(at);
      const program::Function* f = fixture.model->function_at(*at);
      REQUIRE(f != nullptr);
      std::optional<DecodedFunction>* slot = &out;
      (*pool)->submit(*f, Pool::Priority::Batch, [&, slot](const program::Function&, Result<Decompiled> done) {
        const std::lock_guard<std::mutex> lock(mutex);
        REQUIRE(done);
        REQUIRE(done->status == Decompiled::Status::Ok);
        auto function = decode_function(ids, fixture.program->addresses(), done->output);
        REQUIRE(function);
        *slot = std::move(*function);
      });
    }
    (*pool)->wait();
    for (const Expected& e : expected) {
      CAPTURE(e.entry);
      CAPTURE(e.at);
      CAPTURE(e.time);
      CAPTURE(e.slot);
      const std::optional<DecodedFunction>& function = decoded[e.entry];
      REQUIRE(function);
      REQUIRE(function->tree);
      const HighTree& tree = *function->tree;
      const int op = tree.op(e.time);
      REQUIRE(op >= 0);
      CHECK(tree.ops[static_cast<std::size_t>(op)].code == e.code);
      CHECK(program::ghidra_address_string(tree.ops[static_cast<std::size_t>(op)].address) == e.at);
      const DynamicHash got = op_hash(tree, op, e.slot);
      CHECK(std::format("{:x}", got.hash) == e.hash);
      CHECK((got.address ? program::ghidra_address_string(*got.address) : std::string("NO ADDRESS")) == e.address);
      ++checked;
      positioned += (got.hash >> 49) != 0 ? 1 : 0;
      other_methods += ((got.hash >> 44) & 0xf) > 4 ? 1 : 0;
    }
  }
  CHECK(checked == 520);
  CHECK(positioned > 0);      // ops that hash alike, told apart by their place
  CHECK(other_methods > 0);   // methods 5 and 6
}

TEST_CASE("process: writing to one that's gone is an error, not a signal") {
  const compat::Profile& profile = compat::profiles().back();
  const Ids ids(profile);
  const program::AddressFactory spaces;
  auto process = Process::start("/bin/true", ids, spaces, nullptr);
  REQUIRE(process);
  // It exits at once, so the pipe it read from goes. What's written must be enough to reach it.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  const std::string large(1 << 20, 'x');
  auto answer = (*process)->command("setOptions", {large});
  CHECK_FALSE(answer);
}

TEST_CASE("pool: a setup is for its function, and the process goes back after it") {
  Fixture fixture;
  if (!fixture.open()) return;
  const Ids ids(fixture.program->profile());
  const std::vector<DecompileOption> plain = {{"readonly", "on", "", ""}, {"setlanguage", "c-language", "", ""}, {"protoeval", "default", "", ""}};
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  options.options = plain;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto first_c = [&](std::shared_ptr<const DecompileSetup> setup) {
    std::string text;
    (*pool)->submit(*functions_of(*fixture.model).front(), Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      REQUIRE(done);
      REQUIRE(done->status == Decompiled::Status::Ok);
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      text = c_text(function->lines);
    }, std::move(setup));
    (*pool)->wait();
    return text;
  };
  auto changed = std::make_shared<DecompileSetup>();
  changed->options = plain;
  changed->options.insert(changed->options.begin() + 2, {"braceformat", "function", "same", ""});
  const std::string before = first_c(nullptr), with_setup = first_c(changed), after = first_c(nullptr);
  CHECK(before.find("\n{") != std::string::npos);
  CHECK(with_setup.find("\n{") == std::string::npos);
  CHECK(after == before);
  // The self-test: everything the catalog says the decompiler has, it has.
  REQUIRE((*pool)->shared() != nullptr);
  CHECK((*pool)->shared()->rejected_options.empty());
}

TEST_CASE("rule bisect: finds the rule that matters, in about log2 rounds") {
  std::vector<std::string> rules;
  for (int i = 0; i < 161; ++i) rules.push_back("rule" + std::to_string(i));
  for (const int wanted : {0, 80, 160}) {
    RuleBisect bisect(rules);
    const std::string culprit = "rule" + std::to_string(wanted);
    while (!bisect.done()) {
      const auto sets = bisect.next();
      const auto with_off = [&](const std::vector<std::string>& off) {
        return std::ranges::find(off, culprit) == off.end() ? RuleBisect::Outcome::Unchanged : RuleBisect::Outcome::Changed;
      };
      bisect.report(with_off(sets[0]), with_off(sets[1]));
    }
    REQUIRE(bisect.found().size() == 1);
    CHECK(bisect.found().front() == culprit);
    CHECK(bisect.rounds() <= 8);
  }
  // Nothing changes it: no rule is named.
  using Outcome = RuleBisect::Outcome;
  RuleBisect none(rules);
  none.report(Outcome::Unchanged, Outcome::Unchanged);
  CHECK(none.done());
  CHECK(none.found().empty());
  // Neither half finishes: nothing can be said.
  RuleBisect stuck(rules);
  stuck.report(Outcome::Failed, Outcome::Failed);
  CHECK(stuck.done());
  CHECK(stuck.found().empty());
  // A half that didn't finish gives way to one that changed it, and is searched only if the
  // other said nothing. What's found by failing alone says so.
  RuleBisect changed(rules);
  const auto second = changed.next()[1];
  changed.report(Outcome::Failed, Outcome::Changed);
  CHECK(changed.next()[0].front() == second.front());
  RuleBisect failing({"a", "b"});
  failing.report(Outcome::Failed, Outcome::Unchanged);
  REQUIRE(failing.found().size() == 1);
  CHECK(failing.found().front() == "a");
  CHECK(failing.only_failed());
}

TEST_CASE("p-code ops go by Ghidra's names, not Sleigh's") {
  // Where libsla's table has template directives, an old name, or stops short (PcodeOp.getMnemonic).
  CHECK(lang::pcode_op_name(0) == "UNIMPLEMENTED");
  CHECK(lang::pcode_op_name(1) == "COPY");
  CHECK(lang::pcode_op_name(19) == "INT_ADD");
  CHECK(lang::pcode_op_name(45) == "INVALID_OP");
  CHECK(lang::pcode_op_name(54) == "INT2FLOAT");
  CHECK(lang::pcode_op_name(56) == "TRUNC");
  CHECK(lang::pcode_op_name(60) == "MULTIEQUAL");
  CHECK(lang::pcode_op_name(61) == "INDIRECT");
  CHECK(lang::pcode_op_name(64) == "CAST");
  CHECK(lang::pcode_op_name(65) == "PTRADD");
  CHECK(lang::pcode_op_name(66) == "PTRSUB");
  CHECK(lang::pcode_op_name(71) == "ZPULL");
  CHECK(lang::pcode_op_name(73) == "LZCOUNT");
  CHECK(lang::pcode_op_name(74) == "SPULL");
  CHECK(lang::pcode_op_name(75) == "INVALID_OP");
  CHECK(lang::pcode_op_name(-1) == "INVALID_OP");
}

TEST_CASE("high: lines against lines") {
  const auto kinds = [](const std::vector<DiffLine>& lines) {
    std::string out;
    for (const DiffLine& l : lines) out += l.kind == DiffLine::Kind::Same ? '=' : l.kind == DiffLine::Kind::Removed ? '-' : '+';
    return out;
  };
  CHECK(kinds(diff_lines({"a", "b", "c"}, {"a", "b", "c"})) == "===");
  CHECK(kinds(diff_lines({"a", "b", "c"}, {"a", "x", "c"})) == "=-+=");
  CHECK(kinds(diff_lines({"a", "c"}, {"a", "b", "c"})) == "=+=");
  CHECK(kinds(diff_lines({"a", "b"}, {})) == "--");
}

TEST_CASE("pool: every simplification style gives a syntax tree") {
  Fixture fixture;
  if (!fixture.open()) return;
  const Ids ids(fixture.program->profile());
  const std::vector<DecompileOption> plain = {{"readonly", "on", "", ""}, {"setlanguage", "c-language", "", ""}, {"protoeval", "default", "", ""}};
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  options.options = plain;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  for (const compat::DecompilerRoot& root : fixture.program->profile().decompiler_roots) {
    if (root.name == "jumptable") continue;  // it's for recovering tables, and has no output of its own
    auto setup = std::make_shared<DecompileSetup>();
    setup->options = plain;
    setup->options.insert(setup->options.end() - 1, {"setaction", std::string(root.name), "", ""});
    (*pool)->submit(*functions_of(*fixture.model).front(), Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      INFO(root.name);
      REQUIRE(done);
      REQUIRE(done->status == Decompiled::Status::Ok);
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      REQUIRE(function->tree);
      CHECK_FALSE(function->tree->ops.empty());
      const HighFormat format;
      const std::string text = high_text(*function->tree, format);
      CHECK(text.starts_with("block 0"));
      for (const char* directive : {"CROSSBUILD", "DELAY_SLOT", "LABEL ", "BUILD "}) CHECK_FALSE(text.contains(directive));
      CHECK(high_json(*function->tree, format).starts_with("{\"blocks\":["));
      const auto& tree = *function->tree;
      // An operation in runs, for its colors: its name, and what each of its varnodes is.
      for (int op = 0; op < static_cast<int>(tree.ops.size()); ++op) {
        const std::vector<HighRun> runs = high_op_runs(tree, op, format);
        const auto name = std::ranges::find(runs, HighRun::Kind::Operation, &HighRun::kind);
        REQUIRE(name != runs.end());
        CHECK(name->text == lang::pcode_op_name(tree.ops[static_cast<std::size_t>(op)].code));
        for (const HighRun& run : runs) {
          CHECK((run.kind == HighRun::Kind::Number) == run.text.starts_with("0x"));
          CHECK((run.kind == HighRun::Kind::Unique) == run.text.starts_with("u0x"));
        }
      }
      for (int v = 0; v < static_cast<int>(tree.varnodes.size()); ++v) {
        if (!tree.varnodes[static_cast<std::size_t>(v)].reads.empty()) {
          CHECK_FALSE(high_slice(tree, v, true).ops.empty());
          break;
        }
      }
    }, setup);
    (*pool)->wait();
  }
}

TEST_CASE("settings: the expert settings become decompiler options, at their scope") {
  settings::Registry registry;
  REQUIRE(register_settings(registry));
  settings::Store store(registry);
  const auto has = [](const std::vector<DecompileOption>& list, const DecompileOption& wanted) {
    return std::ranges::any_of(list, [&](const DecompileOption& o) { return o.element == wanted.element && o.p1 == wanted.p1 && o.p2 == wanted.p2 && o.p3 == wanted.p3; });
  };
  const std::size_t plain = decompile_options(store).size();
  CHECK(custom_options(store, {}).empty());
  REQUIRE(store.set("decompiler.expert.rule.collect_terms", std::string("off"), settings::Scope::User));
  REQUIRE(store.set("decompiler.expert.group.casts", std::string("off"), settings::Scope::User));
  REQUIRE(store.set("decompiler.expert.option.jumpload", std::string("on"), settings::Scope::User));
  REQUIRE(store.set("decompiler.expert.root_action", std::string("normalize"), settings::Scope::User));
  const std::vector<DecompileOption> asked = decompile_options(store);
  CHECK(asked.size() == plain + 4);
  CHECK(has(asked, {"setaction", "normalize", "", ""}));
  CHECK(has(asked, {"currentaction", "normalize", "casts", "off"}));
  CHECK(has(asked, {"togglerule", "collect_terms", "off", ""}));
  CHECK(has(asked, {"jumpload", "on", "", ""}));
  CHECK(asked.back().element == "protoeval");

  // One function's own, which no other sees.
  REQUIRE(store.set("decompiler.expert.rule.earlyremoval", std::string("off"), settings::Scope::Function, "f"));
  settings::Context function;
  function.function = "f";
  CHECK(has(decompile_options(store, function), {"togglerule", "earlyremoval", "off", ""}));
  CHECK_FALSE(has(decompile_options(store), {"togglerule", "earlyremoval", "off", ""}));
  const auto custom = custom_options(store, function);
  CHECK(custom.size() == 5);
  CHECK(std::ranges::any_of(custom, [](const CustomOption& o) { return o.key == "decompiler.expert.rule.earlyremoval" && o.scope == settings::Scope::Function; }));
}

TEST_CASE("settings: which setting sends which of the decompiler's options is what is sent") {
  settings::Registry registry;
  REQUIRE(register_settings(registry));
  const settings::Store plain(registry);
  const std::vector<DecompileOption> usual = decompile_options(plain);
  const auto text = [](const DecompileOption& o) { return o.element + " " + o.p1 + " " + o.p2 + " " + o.p3; };
  const compat::Profile& profile = compat::newest_profile();
  int checked = 0;
  for (const settings::Spec* spec : registry.all()) {
    const std::string_view key = spec->key;
    const bool option = key.starts_with("decompiler.analysis.") || key.starts_with("decompiler.display.") || key.starts_with("decompiler.expert.option.") ||
                        key == catalog::kRootActionSetting || key == "decompiler.expert.prototype_evaluation";
    if (!option) continue;
    CAPTURE(spec->key);
    // Set away from its default, and see which options are sent differently.
    settings::Value other;
    if (spec->type == settings::Type::Bool) {
      other = !std::get<bool>(spec->default_value);
    } else if (spec->type == settings::Type::Enum) {
      other = *std::ranges::find_if(spec->enum_values, [&](const std::string& v) { return v != std::get<std::string>(spec->default_value); });
    } else if (spec->type == settings::Type::Int) {
      other = std::get<std::int64_t>(spec->default_value) + 1;
    } else {
      other = std::string("7");
    }
    settings::Store store(registry);
    REQUIRE(store.set(key, other, settings::Scope::User));
    std::set<std::string> before, after, changed;
    for (const DecompileOption& o : usual) before.insert(text(o));
    for (const DecompileOption& o : decompile_options(store)) after.insert(text(o));
    for (const DecompileOption& o : usual) {
      if (!after.contains(text(o))) changed.insert(o.element);
    }
    for (const DecompileOption& o : decompile_options(store)) {
      if (!before.contains(text(o))) changed.insert(o.element);
    }
    // The root action is also what the groups are switched in: only its own option counts.
    REQUIRE(!changed.empty());
    for (const std::string& element : changed) {
      const std::vector<std::string> settings_of = catalog::option_settings(element);
      CHECK_MESSAGE(std::ranges::find(settings_of, key) != settings_of.end(), element, " isn't said to be sent by ", key);
      CHECK(std::ranges::any_of(profile.decompiler_options, [&](const compat::DecompilerOption& o) { return o.name == element; }));
    }
    ++checked;
  }
  CHECK(checked > 40);
  // And nothing is said to send an option that it doesn't: each named setting is one of them.
  for (const compat::DecompilerOption& o : profile.decompiler_options) {
    for (const std::string& key : catalog::option_settings(o.name)) CHECK_MESSAGE(registry.find(key) != nullptr, key);
  }
  CHECK(catalog::option_settings("inferconstptr") == std::vector<std::string>{"decompiler.analysis.infer_constant_pointers"});
  CHECK(catalog::option_settings("extrapop") == std::vector<std::string>{"decompiler.expert.option.extrapop"});
  CHECK(catalog::option_settings("togglerule").empty());
  CHECK(catalog::rule_setting("collect_terms") == "decompiler.expert.rule.collect_terms");
  CHECK(registry.find(catalog::rule_setting("collect_terms")) != nullptr);
  CHECK(registry.find(catalog::group_setting(catalog::groups().front())) != nullptr);
}

TEST_CASE("settings: a call's overrides go after the settings' options, and only what the catalog has") {
  settings::Registry registry;
  REQUIRE(register_settings(registry));
  settings::Store store(registry);
  REQUIRE(store.set("decompiler.expert.root_action", std::string("normalize"), settings::Scope::User));
  DecompileSetup setup;
  setup.options = decompile_options(store);
  const std::size_t stored = setup.options.size();
  const auto text = [](const DecompileOption& o) { return o.element + " " + o.p1 + " " + o.p2 + " " + o.p3; };

  // Nothing asked changes nothing.
  REQUIRE(apply_overrides(setup, {}));
  CHECK(setup.options.size() == stored);
  CHECK(DecompileOverrides{}.empty());

  // Groups are switched in the root action in force: the settings' here. A rule goes by its name or its class.
  DecompileOverrides asked;
  asked.groups = {{"casts", false}};
  asked.rules = {{"collect_terms", false}, {"RuleEarlyRemoval", true}};
  asked.options = {{"inferconstptr", "off", "", ""}, {"commentinstruction", "header", "on", ""}};
  CHECK_FALSE(asked.empty());
  REQUIRE(apply_overrides(setup, asked));
  REQUIRE(setup.options.size() == stored + 5);
  CHECK(text(setup.options[stored]) == "currentaction normalize casts off");
  CHECK(text(setup.options[stored + 1]) == "togglerule collect_terms off ");
  CHECK(text(setup.options[stored + 2]) == "togglerule earlyremoval on ");
  CHECK(text(setup.options[stored + 3]) == "inferconstptr off  ");
  CHECK(text(setup.options[stored + 4]) == "commentinstruction header on ");
  CHECK(setup.style == "decompile");

  // A style of the call's own is the root action, whatever the settings picked.
  DecompileSetup styled;
  styled.options = decompile_options(store);
  DecompileOverrides style;
  style.style = "register";
  style.groups = {{"deadcode", true}};
  REQUIRE(apply_overrides(styled, style));
  CHECK(styled.style == "register");
  CHECK(std::ranges::none_of(styled.options, [](const DecompileOption& o) { return o.element == "setaction"; }));
  CHECK(text(styled.options.back()) == "currentaction register deadcode on");

  // What the catalog doesn't have is refused, and says what it was.
  const auto refused = [&](DecompileOverrides o) {
    DecompileSetup s;
    auto r = apply_overrides(s, o);
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::InvalidArgument);
    return r.error().message;
  };
  DecompileOverrides bad;
  bad.style = "guesswork";
  CHECK(refused(bad).find("not \"guesswork\"") != std::string::npos);
  CHECK(refused(bad).find("\"normalize\"") != std::string::npos);
  bad = {};
  bad.rules = {{"RuleNoSuch", true}};
  CHECK(refused(bad) == "the decompiler has no rule \"RuleNoSuch\"");
  bad = {};
  bad.groups = {{"nosuch", true}};
  CHECK(refused(bad) == "the decompiler has no group of actions \"nosuch\"");
  bad = {};
  bad.options = {{"nosuchoption", "on", "", ""}};
  CHECK(refused(bad) == "the decompiler has no option \"nosuchoption\"");
}

TEST_CASE("settings: a program's own and a function's are found where the sidecar keeps them") {
  settings::Registry registry;
  REQUIRE(register_settings(registry));
  const test::TempDir dir;
  const std::filesystem::path sidecar = dir.path() / "fixture.geryon";
  const ProgramScopes scopes = program_scopes(sidecar, "/tmp/fixture.gpr", "/folder/sample");
  CHECK(scopes.context.project == "/tmp/fixture.gpr");
  CHECK(scopes.context.program == "/tmp/fixture.gpr\n/folder/sample");
  CHECK(scopes.dir.parent_path() == sidecar / "programs");
  const program::AddressSpace ram{.name = "ram"};
  const program::Address entry{&ram, 0x401010};
  CHECK(ProgramScopes::address_key(entry) == "ram-0000000000401010");
  CHECK(scopes.of(entry).function == scopes.context.program + "\nram-0000000000401010");
  CHECK(scopes.of(entry).project == scopes.context.project);
  CHECK(scopes.function_dir("ram-0000000000401010") == scopes.dir / "functions" / "ram-0000000000401010");
  // No project to keep them in: nowhere, and nothing to read.
  CHECK(program_scopes({}, "", "/sample").dir.empty());

  // Written as the application writes them: a project's, a program's and one function's.
  const settings::Key<std::string> rule{"decompiler.expert.rule.collect_terms"};
  {
    settings::Store writer(registry);
    REQUIRE(writer.set(rule.name, std::string("off"), settings::Scope::Project, scopes.context.project));
    REQUIRE(settings::save_scope(writer, settings::Scope::Project, sidecar, scopes.context.project));
    REQUIRE(writer.set(rule.name, std::string("on"), settings::Scope::Program, scopes.context.program));
    REQUIRE(settings::save_scope(writer, settings::Scope::Program, scopes.dir, scopes.context.program));
    REQUIRE(writer.set(rule.name, std::string("off"), settings::Scope::Function, scopes.of(entry).function));
    std::filesystem::create_directories(scopes.function_dir(ProgramScopes::address_key(entry)));
    REQUIRE(settings::save_scope(writer, settings::Scope::Function, scopes.function_dir(ProgramScopes::address_key(entry)), scopes.of(entry).function));
  }
  settings::Store store(registry);
  CHECK(store.get(rule, scopes.of(entry)) == "default");
  load_project_scope(store, sidecar, scopes.context.project);
  CHECK(store.get(rule, scopes.context) == "off");
  const std::set<std::string> functions = scopes.load(store);
  CHECK(functions == std::set<std::string>{"ram-0000000000401010"});
  CHECK(store.get(rule, scopes.context) == "on");
  CHECK(store.get(rule, scopes.of(entry)) == "off");
  CHECK(store.get(rule, scopes.of(program::Address{&ram, 0x401000})) == "on");
  CHECK(store.has_layers(settings::Scope::Function, scopes.of(entry).function));
  CHECK_FALSE(store.has_layers(settings::Scope::Function, scopes.of(program::Address{&ram, 0x401000}).function));
  scopes.unload(store, functions);
  CHECK(store.get(rule, scopes.of(entry)) == "off");  // the project's, which is still there
  CHECK_FALSE(store.has_layers(settings::Scope::Function, scopes.of(entry).function));
}

TEST_CASE("pool: canceling work, and a process stopped for it comes back") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 3);
  std::mutex mutex;
  std::map<std::uint64_t, Decompiled::Status> statuses;
  std::vector<std::uint64_t> tickets;
  for (const program::Function* f : functions) {
    auto ticket = std::make_shared<std::uint64_t>(0);
    *ticket = (*pool)->submit(*f, Pool::Priority::Batch, [&, ticket](const program::Function&, Result<Decompiled> done) {
      const std::lock_guard<std::mutex> lock(mutex);
      REQUIRE(done);
      statuses[*ticket] = done->status;
    });
    tickets.push_back(*ticket);
  }
  (*pool)->cancel(tickets.back());
  (*pool)->wait();
  CHECK(statuses[tickets.back()] == Decompiled::Status::Stopped);
  CHECK(statuses[tickets.front()] == Decompiled::Status::Ok);
}

TEST_CASE("pool: the decompiler structures a graph, as the Nested Code layout asks it to") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const Ids ids(fixture.program->profile());
  const auto functions = functions_of(*fixture.model);
  REQUIRE_FALSE(functions.empty());
  const auto structure = [&](std::size_t blocks, const StructureEdges& edges) {
    std::optional<Result<graph::Structure>> got;
    const std::string encoded = encode_structure_graph(ids, blocks, edges);
    (*pool)->submit_task(
        *functions.front(), Pool::Priority::Interactive,
        [encoded](Decompiler& d, std::chrono::milliseconds timeout) { return d.structure_graph(encoded, timeout); },
        [&](const program::Function&, Result<Decompiled> done) {
          REQUIRE(done);
          if (done->status != Decompiled::Status::Ok) {
            got = fail(Errc::Internal, done->error);
            return;
          }
          got = decode_structure(ids, done->output);
        });
    (*pool)->wait();
    REQUIRE(got.has_value());
    return std::move(*got);
  };
  // Every block a leaf once, the root a plain graph.
  const auto leaves = [](const graph::Structure& s) {
    std::vector<graph::Vertex> out;
    for (const graph::Structure::Node& n : s.nodes) {
      if (n.kind == graph::Structure::Kind::Copy) out.push_back(n.vertex);
    }
    std::ranges::sort(out);
    return out;
  };
  // Each conditional's edges in Ghidra's order: the jump's target, then the fall-through.
  // An if/else: 0 branches to 2 or falls to 1, both reach 3.
  auto diamond = structure(4, {{0, 2}, {0, 1}, {1, 3}, {2, 3}});
  REQUIRE(diamond);
  CHECK(leaves(*diamond) == std::vector<graph::Vertex>{0, 1, 2, 3});
  CHECK(diamond->nodes.front().kind == graph::Structure::Kind::Graph);
  const std::string diamond_text = graph::to_text(*diamond);
  CHECK_MESSAGE(diamond_text.find("ifelse(") != std::string::npos, diamond_text);
  // A while loop: 1 jumps out to 4 or falls into its body, 2 and 3, which go back.
  auto loop = structure(5, {{0, 1}, {1, 4}, {1, 2}, {2, 3}, {3, 1}});
  REQUIRE(loop);
  CHECK(leaves(*loop) == std::vector<graph::Vertex>{0, 1, 2, 3, 4});
  const std::string loop_text = graph::to_text(*loop);
  CHECK_MESSAGE(loop_text.find("whiledo(") != std::string::npos, loop_text);
  // Children keep their parents: the tree reads back as it was written.
  for (std::size_t i = 0; i < loop->nodes.size(); ++i) {
    for (const int c : loop->nodes[i].children) CHECK(loop->nodes[static_cast<std::size_t>(c)].parent == static_cast<int>(i));
  }
  // The body first and the exit second: the test is negated, as the decompiler does to a copy
  // of a plain block (as a copy of a copy, it would die).
  auto negated = structure(5, {{0, 1}, {1, 2}, {1, 4}, {2, 3}, {3, 1}});
  REQUIRE(negated);
  CHECK(graph::to_text(*negated).find("whiledo(") != std::string::npos);
}

TEST_CASE("pool: what's asked for now goes first") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 4);
  std::mutex mutex;
  std::vector<const program::Function*> order;
  const auto note = [&](const program::Function& f, const Result<Decompiled>&) {
    const std::lock_guard<std::mutex> lock(mutex);
    order.push_back(&f);
  };
  for (const program::Function* f : functions) (*pool)->submit(*f, Pool::Priority::Batch, note);
  const program::Function* wanted = functions.back();
  (*pool)->submit(*wanted, Pool::Priority::Interactive, note);
  (*pool)->wait();
  REQUIRE(order.size() == functions.size() + 1);
  // It's behind whatever was running then, and ahead of the rest.
  const auto first = std::ranges::find(order, wanted);
  CHECK(first - order.begin() <= 2);
}

TEST_CASE("pool: a result kept from before reads nothing of the program and starts no process") {
  Fixture fixture;
  if (!fixture.open()) return;
  test::TempDir dir;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  options.cache_dir = dir.path();
  options.cache_key = cache_key({"program", "options"});
  options.cache_limit = 1 << 24;
  const auto functions = functions_of(*fixture.model);
  REQUIRE_FALSE(functions.empty());
  const auto decompile = [&](Pool& pool) {
    std::optional<Result<Decompiled>> got;
    std::mutex mutex;
    (void)pool.submit(*functions[0], Pool::Priority::Interactive, [&](const program::Function&, Result<Decompiled> done) {
      const std::lock_guard<std::mutex> lock(mutex);
      got = std::move(done);
    });
    pool.wait();
    const std::lock_guard<std::mutex> lock(mutex);
    REQUIRE(got);
    REQUIRE(*got);
    return (*got)->status;
  };
  {
    auto made = Pool::open(*fixture.model, options);
    REQUIRE(made);
    CHECK(decompile(**made) == Decompiled::Status::Ok);
    CHECK((*made)->shared() != nullptr);
  }
  // Opened again (the program reopened): the result is the cache's.
  auto again = Pool::open(*fixture.model, options);
  REQUIRE(again);
  CHECK(decompile(**again) == Decompiled::Status::Ok);
  CHECK((*again)->shared() == nullptr);
  CHECK((*again)->processes_started() == 0);
}

TEST_CASE("pool: quiesced for a change, the processes stay; what was queued or running says it stopped") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 3);
  std::mutex mutex;
  std::map<std::uint64_t, Decompiled::Status> statuses;
  const auto note = [&](std::shared_ptr<std::uint64_t> ticket) {
    return [&, ticket](const program::Function&, Result<Decompiled> done) {
      const std::lock_guard<std::mutex> lock(mutex);
      REQUIRE(done);
      statuses[*ticket] = done->status;
    };
  };
  const auto submit = [&](const program::Function& f, Pool::Priority priority) {
    auto ticket = std::make_shared<std::uint64_t>(0);
    const std::lock_guard<std::mutex> lock(mutex);
    *ticket = (*pool)->submit(f, priority, note(ticket));
    return *ticket;
  };
  // What the decompilers share is read by the first work, on its worker, not when the pool opens.
  CHECK((*pool)->shared() == nullptr);
  const std::uint64_t one = submit(*functions[0], Pool::Priority::Interactive);
  (*pool)->wait();
  CHECK(statuses[one] == Decompiled::Status::Ok);
  CHECK((*pool)->processes_started() == 1);
  const std::shared_ptr<const DecompilerShared> first = (*pool)->shared();
  CHECK(first != nullptr);

  // Idle, nothing is stopped, and the process stays through the change; what's shared is read
  // again by the next work.
  CHECK((*pool)->quiesce().empty());
  (*pool)->follow({std::make_shared<const db::Changes>()});
  CHECK((*pool)->shared() == nullptr);
  const std::uint64_t two = submit(*functions[1], Pool::Priority::Interactive);
  (*pool)->wait();
  CHECK(statuses[two] == Decompiled::Status::Ok);
  CHECK((*pool)->processes_started() == 1);
  CHECK((*pool)->shared() != nullptr);
  CHECK((*pool)->shared() != first);

  // Busy, everything is stopped and says so, and nothing runs once it returns.
  std::vector<std::uint64_t> tickets;
  for (int round = 0; round < 4; ++round) {
    for (const program::Function* f : functions) tickets.push_back(submit(*f, Pool::Priority::Batch));
  }
  const std::vector<std::uint64_t> stopped = (*pool)->quiesce();
  CHECK((*pool)->idle());
  CHECK_FALSE(stopped.empty());
  for (const std::uint64_t ticket : stopped) CHECK(statuses[ticket] == Decompiled::Status::Stopped);
  (*pool)->wait();
}

TEST_CASE("pool: work for later leaves a process free for what's asked for now, and a running process takes work first") {
  Fixture fixture;
  if (!fixture.open()) return;
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 2);
  SUBCASE("read-ahead and batches keep one process free, where that's asked for") {
    Pool::Options options;
    options.binary = fixture.binary;
    options.processes = 2;
    options.keep_one_free = true;
    auto pool = Pool::open(*fixture.model, options);
    REQUIRE(pool);
    for (int round = 0; round < 10; ++round) {
      for (const program::Function* f : functions) (*pool)->submit(*f, round % 2 == 0 ? Pool::Priority::Batch : Pool::Priority::Prefetch, {});
    }
    (*pool)->wait();
    CHECK((*pool)->processes_started() == 1);
  }
  SUBCASE("not asked for, a batch has every process") {
    Pool::Options options;
    options.binary = fixture.binary;
    options.processes = 2;
    auto pool = Pool::open(*fixture.model, options);
    REQUIRE(pool);
    // On a busy machine one process can be through the whole batch before the other is due, so the
    // batch waits for it, all but the first job: the other is due only after that.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    std::atomic<bool> first = true;
    const Pool::Task wait_for_two = [&](Decompiler&, std::chrono::milliseconds) -> Result<Decompiled> {
      if (first.exchange(false)) return Decompiled{};
      while ((*pool)->processes_started() < 2 && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(5));
      return Decompiled{};
    };
    for (int round = 0; round < 10; ++round) {
      for (const program::Function* f : functions) (*pool)->submit_task(*f, Pool::Priority::Batch, wait_for_two, {});
    }
    (*pool)->wait();
    CHECK((*pool)->processes_started() == 2);
  }
  SUBCASE("a process that's running takes what's asked for before another starts") {
    Pool::Options options;
    options.binary = fixture.binary;
    options.processes = 3;
    auto pool = Pool::open(*fixture.model, options);
    REQUIRE(pool);
    for (int round = 0; round < 10; ++round) {
      (*pool)->submit(*functions[static_cast<std::size_t>(round) % functions.size()], Pool::Priority::Interactive, {});
      (*pool)->wait();
      // Every worker waiting for the next, the one with a process among them.
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK((*pool)->processes_started() == 1);
  }
}

TEST_CASE("pool: queued work can be dropped and moved up; running work is left to finish") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 4);
  std::mutex mutex;
  std::vector<const program::Function*> order;
  std::map<const program::Function*, Decompiled::Status> statuses;
  const auto note = [&](const program::Function& f, const Result<Decompiled>& done) {
    const std::lock_guard<std::mutex> lock(mutex);
    REQUIRE(done);
    statuses[&f] = done->status;
    if (done->status != Decompiled::Status::Stopped) order.push_back(&f);
  };
  std::vector<std::uint64_t> tickets;
  for (const program::Function* f : functions) tickets.push_back((*pool)->submit(*f, Pool::Priority::Batch, note));
  // The second-to-last is dropped; the last is wanted now.
  CHECK((*pool)->cancel_queued(tickets[tickets.size() - 2]));
  (*pool)->reprioritize(tickets.back(), Pool::Priority::Interactive);
  (*pool)->wait();
  CHECK(statuses[functions[functions.size() - 2]] == Decompiled::Status::Stopped);
  REQUIRE(order.size() == functions.size() - 1);
  // It's behind whatever was running then, and ahead of the rest.
  CHECK(std::ranges::find(order, functions.back()) - order.begin() <= 2);
  // What's done can't be dropped.
  CHECK_FALSE((*pool)->cancel_queued(tickets.front()));
}

TEST_CASE("decompiler: stopped after its work was done, its process is gone, and the next decompile starts another") {
  Fixture fixture;
  if (!fixture.open()) return;
  Decompiler::Options options;
  options.binary = fixture.binary;
  auto decompiler = Decompiler::open(*fixture.model, options);
  REQUIRE(decompiler);
  const auto functions = functions_of(*fixture.model);
  REQUIRE(functions.size() >= 2);
  auto first = (*decompiler)->decompile(*functions[0], std::chrono::seconds(60));
  REQUIRE(first);
  CHECK(first->status == Decompiled::Status::Ok);
  CHECK((*decompiler)->alive());
  // A cancel that comes just too late: nothing runs, and the process is killed all the same.
  (*decompiler)->stop();
  CHECK_FALSE((*decompiler)->alive());
  auto second = (*decompiler)->decompile(*functions[1], std::chrono::seconds(60));
  REQUIRE(second);
  CHECK(second->status == Decompiled::Status::Ok);
  CHECK((*decompiler)->starts() == 2);
}

TEST_CASE("pool: a decompile past its time is given up on, and the next still works") {
  Fixture fixture;
  if (!fixture.open()) return;
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  options.timeout = std::chrono::milliseconds(1);
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const auto functions = functions_of(*fixture.model);
  std::atomic<int> gave_up = 0, finished = 0;
  for (const program::Function* f : functions) {
    (*pool)->submit(*f, Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      ++finished;
      if (done && done->status == Decompiled::Status::Timeout) ++gave_up;
    });
  }
  (*pool)->wait();
  CHECK(finished == static_cast<int>(functions.size()));
  CHECK(gave_up > 0);
}

namespace {

/// A small syntax tree by hand, as the decompiler would give it: one function's blocks, ops and
/// varnodes, with what the p-code graphs read of them.
struct HandTree {
  std::unique_ptr<program::AddressFactory> spaces;
  HighTree tree;
  HighLocals locals;
  const program::AddressSpace* ram = nullptr;
  const program::AddressSpace* reg = nullptr;
  const program::AddressSpace* constant = nullptr;
  const program::AddressSpace* unique = nullptr;
  int next_ref = 100;

  HandTree() {
    std::vector<lang::SpaceInfo> sleigh = {
        {.name = "const", .kind = lang::SpaceInfo::Kind::Constant, .index = 0, .addr_size = 8, .word_size = 1},
        {.name = "unique", .kind = lang::SpaceInfo::Kind::Internal, .index = 1, .addr_size = 4, .word_size = 1},
        {.name = "ram", .kind = lang::SpaceInfo::Kind::Processor, .index = 2, .addr_size = 4, .word_size = 1, .delay = 1},
        {.name = "register", .kind = lang::SpaceInfo::Kind::Processor, .index = 3, .addr_size = 4, .word_size = 1},
    };
    auto built = program::AddressFactory::build(sleigh, "ram");
    REQUIRE(built);
    spaces = std::move(*built);
    ram = spaces->find("ram");
    reg = spaces->find("register");
    constant = spaces->find("const");
    unique = spaces->find("unique");
  }
  program::Address at(std::uint64_t o) const { return {ram, o}; }
  int varnode(const program::AddressSpace* space, std::uint64_t offset, int size, bool input = false) {
    HighVarnode v;
    v.space = space;
    v.offset = offset;
    v.size = size;
    v.input = input;
    v.ref = next_ref++;
    tree.varnodes.push_back(v);
    const int index = static_cast<int>(tree.varnodes.size()) - 1;
    tree.varnode_by_ref.emplace(v.ref, index);
    return index;
  }
  /// A LOAD's or STORE's space, or an INDIRECT's op, as the decompiler sends them.
  int special(std::uint64_t value) {
    HighVarnode v;
    v.size = 4;
    v.special = value;
    tree.varnodes.push_back(v);
    return static_cast<int>(tree.varnodes.size()) - 1;
  }
  int block(std::uint64_t first, std::uint64_t last) {
    HighBlock b;
    b.cover.emplace_back(at(first), at(last));
    tree.blocks.push_back(b);
    return static_cast<int>(tree.blocks.size()) - 1;
  }
  void edge(int from, int to) {
    tree.blocks[static_cast<std::size_t>(from)].out.push_back(to);
    tree.blocks[static_cast<std::size_t>(to)].in.push_back(from);
  }
  int op(int block, std::uint64_t address, std::uint32_t uniq, int code, int output, std::vector<int> inputs) {
    HighOp o;
    o.address = at(address);
    o.uniq = uniq;
    o.code = code;
    o.block = block;
    o.order = static_cast<int>(tree.blocks[static_cast<std::size_t>(block)].ops.size());
    o.output = output;
    o.inputs = std::move(inputs);
    const int index = static_cast<int>(tree.ops.size());
    for (const int i : o.inputs) {
      if (i >= 0) tree.varnodes[static_cast<std::size_t>(i)].reads.push_back(index);
    }
    if (output >= 0) tree.varnodes[static_cast<std::size_t>(output)].def = index;
    tree.ops.push_back(std::move(o));
    tree.op_by_uniq.emplace(uniq, index);
    tree.blocks[static_cast<std::size_t>(block)].ops.push_back(index);
    return index;
  }
  PcodeGraphSource source() const {
    const auto* r = reg;
    return {tree, locals, *spaces,
            [r](program::Address a, int size) -> std::string {
              if (a.space != r) return {};
              if (a.offset == 0 && (size == 4 || size == 0)) return "r0";
              if (a.offset == 4 && (size == 4 || size == 0)) return "r1";
              if (a.offset == 8 && (size == 4 || size == 0)) return "r2";
              return {};
            },
            "f", {}};
  }
};

std::string attribute(const graph::AttributedGraph::Item& item, std::string_view key) { return std::string(item.get(key).value_or("-")); }

/// A function with a conditional whose true successor is its second out-edge, ops at one address
/// in another order than their block's, a repeated input, a LOAD, a STORE and an INDIRECT.
HandTree conditional_tree() {
  HandTree h;
  // Ghidra's opcodes: COPY 1, LOAD 2, STORE 3, BRANCH 4, CBRANCH 5, RETURN 10, INT_ADD 19,
  // INT_SUB 20, INDIRECT 61, MULTIEQUAL 60.
  const int b0 = h.block(0x1000, 0x1007), b1 = h.block(0x1008, 0x100f), b2 = h.block(0x1010, 0x1013), b3 = h.block(0x1014, 0x101b);
  h.edge(b0, b1);  // the fall-through, out-edge 0
  h.edge(b0, b2);  // where the CBRANCH goes, out-edge 1
  h.edge(b1, b3);
  h.edge(b2, b3);
  const int r1 = h.varnode(h.reg, 4, 4, true), r2 = h.varnode(h.reg, 8, 4, true);
  const int r0 = h.varnode(h.reg, 0, 4);
  h.op(b0, 0x1000, 1, 20, r0, {r1, r2});
  const int cond = h.varnode(h.unique, 0x10, 1);
  // At 0x1004, the INT_ADD's time (2) is after the CBRANCH's (0), the other way round in the block.
  h.op(b0, 0x1004, 2, 19, cond, {r0, r0});
  const int dest = h.varnode(h.ram, 0x1010, 1);
  h.op(b0, 0x1004, 0, 5, -1, {dest, cond});
  h.op(b1, 0x1008, 3, 3, -1, {h.special(static_cast<std::uint64_t>(static_cast<std::uint32_t>(h.ram->space_id()))), r1, r0});
  const int loaded = h.varnode(h.reg, 0, 4);
  h.op(b1, 0x100c, 4, 2, loaded, {h.special(static_cast<std::uint64_t>(static_cast<std::uint32_t>(h.ram->space_id()))), r1});
  const int indirect = h.varnode(h.reg, 0, 4);
  h.op(b2, 0x1010, 5, 61, indirect, {r0, h.special(4)});
  const int merged = h.varnode(h.reg, 0, 4);
  h.op(b3, 0x1014, 6, 60, merged, {loaded, indirect});
  h.op(b3, 0x1018, 7, 10, -1, {h.varnode(h.constant, 0, 4), merged});
  return h;
}

}  // namespace

TEST_CASE("p-code graphs: Graph Control Flow as PCodeCfgGraphTask makes it, true and false edges as Geryon adds them") {
  const HandTree h = conditional_tree();
  const PcodeGraphSource source = h.source();
  const PcodeGraph g = pcode_control_flow_graph(source, PcodeGraphOptions::ghidra(), h.at(0x1009));
  CHECK(g.graph.name == "AST Control Flow for f");
  CHECK(g.graph.type == "Pcode");
  REQUIRE(g.graph.vertices.size() == 4);
  // Each block's vertex as it's first met: block 0, then its targets, then theirs.
  CHECK(g.graph.vertices[0].id == "0");
  CHECK(g.graph.vertices[1].id == "1");
  CHECK(g.graph.vertices[2].id == "2");
  CHECK(attribute(g.graph.vertices[0], "VertexType") == "Entry");
  CHECK(attribute(g.graph.vertices[0], "Name") == "0");
  CHECK(attribute(g.graph.vertices[1], "VertexType") == "Body");
  CHECK(attribute(g.graph.vertices[3], "VertexType") == "Exit");
  // The ops in the block's order, as formatOp writes them; a LOAD's space as its constant.
  CHECK(attribute(g.graph.vertices[0], "Code") == "r0 = INT_SUB.d r1,r2\nu_10 = INT_ADD.b r0,r0\nCBRANCH ram:00001010,u_10");
  CHECK(attribute(g.graph.vertices[1], "Code").starts_with("STORE #0x"));
  CHECK(attribute(g.graph.vertices[3], "Code") == "r0 = MULTIEQUAL.d r0,r0\nRETURN #0x0,r0");
  // HashMap order: Code, Name, VertexType.
  CHECK(g.graph.vertices[0].attributes[0].first == "Code");
  REQUIRE(g.graph.edges.size() == 4);
  CHECK(g.graph.edges[0].id == "1");
  CHECK(g.graph.graph.edge(0).to == 1);
  CHECK(g.graph.edges[0].attributes.empty());
  CHECK(g.label_attribute == "Code");
  // The focus: the first block that covers the location.
  REQUIRE(g.focus);
  CHECK(g.graph.vertices[*g.focus].id == "1");
  // Max Code Lines Displayed cuts the ops, and adds "..." even when there are no more.
  PcodeGraphOptions three = PcodeGraphOptions::ghidra();
  three.max_code_lines = 3;
  const PcodeGraph cut = pcode_control_flow_graph(source, three);
  CHECK(attribute(cut.graph.vertices[0], "Code").ends_with("CBRANCH ram:00001010,u_10\n..."));
  CHECK(attribute(cut.graph.vertices[3], "Code") == "r0 = MULTIEQUAL.d r0,r0\nRETURN #0x0,r0");
  // The out-edge to where the CBRANCH goes is true, whichever place it has.
  CHECK(pcode_branch_labels(h.tree, 0) == std::vector<std::string>{"false", "true"});
  const PcodeGraph improved = pcode_control_flow_graph(source, PcodeGraphOptions{});
  CHECK(attribute(improved.graph.edges[0], "Branch") == "false");
  CHECK(attribute(improved.graph.edges[1], "Branch") == "true");
  CHECK(attribute(improved.graph.edges[2], "Branch") == "-");
  CHECK(improved.edge_type_attribute == "Branch");
  // Both to one block: one edge, its Weight 2, both labels.
  HandTree same = conditional_tree();
  same.tree.blocks[0].out = {2, 2};
  same.tree.blocks[1].in.clear();
  same.tree.blocks[2].in = {0, 0};
  const PcodeGraph both = pcode_control_flow_graph(same.source(), PcodeGraphOptions{});
  CHECK(attribute(both.graph.edges[0], "Weight") == "2");
  CHECK(attribute(both.graph.edges[0], "Branch") == "true/false");
  // Where neither starts at the destination (code moved up into the block before it), the one
  // that holds it.
  HandTree moved = conditional_tree();
  moved.tree.blocks[2].cover = {{moved.at(0x100e), moved.at(0x1013)}};
  CHECK(pcode_branch_labels(moved.tree, 0) == std::vector<std::string>{"false", "true"});
  // A relative destination (within the instruction): no labels.
  HandTree relative = conditional_tree();
  relative.tree.varnodes[static_cast<std::size_t>(relative.tree.ops[2].inputs[0])].space = relative.constant;
  CHECK(pcode_branch_labels(relative.tree, 0).empty());
  // Blocks and ops found again: by address, by address and time.
  CHECK(pcode_block_at(h.tree, h.at(0x1012)) == 2);
  CHECK(pcode_block_at(h.tree, h.at(0x2000)) == -1);
  CHECK(pcode_matching_op(h.tree, h.at(0x1004), 2) == 1);
  CHECK(pcode_matching_op(h.tree, h.at(0x1004), 9) == 1);   // the nearest time there
  CHECK(pcode_matching_op(h.tree, h.at(0x1004), 0) == 2);
  CHECK(pcode_matching_op(h.tree, h.at(0x1006), 0) == -1);
}

TEST_CASE("p-code graphs: Graph Data Flow, Combined and Selected as Ghidra's tasks make them, with Geryon's slots and labels") {
  const HandTree h = conditional_tree();
  const PcodeGraphSource source = h.source();
  // getPcodeOps: by address, then time; the CBRANCH (time 0) before the INT_ADD (time 2).
  const std::vector<int> order = pcode_ops_in_order(h.tree);
  CHECK(order == std::vector<int>{0, 2, 1, 3, 4, 5, 6, 7});
  const PcodeGraph g = pcode_data_flow_graph(source, PcodeGraphOptions::ghidra());
  CHECK(g.graph.name == "AST Data Flow Graph For f");
  CHECK(g.graph.type == "AST Graph");
  const auto vertex = [&](const PcodeGraph& p, const std::string& id) -> const graph::AttributedGraph::Item* {
    for (const auto& v : p.graph.vertices) {
      if (v.id == id) return &v;
    }
    return nullptr;
  };
  CHECK(g.graph.vertices[0].id == "ram:00001000 o 1");
  CHECK(attribute(g.graph.vertices[0], "Name") == "INT_SUB");
  CHECK(attribute(g.graph.vertices[0], "VertexType") == "Op");
  // Inputs by their reference, a written varnode by its writer's address; registers by name; an
  // input a Triangle Down.
  const auto* r1 = vertex(g, "i v 100");
  REQUIRE(r1 != nullptr);
  CHECK(attribute(*r1, "Name") == "r1");
  CHECK(attribute(*r1, "VertexType") == "Register");
  CHECK(attribute(*r1, "Shape") == "Triangle Down");
  const auto* r0 = vertex(g, "ram:00001000 v 102");
  REQUIRE(r0 != nullptr);
  CHECK(attribute(*r0, "Shape") == "-");
  const auto* cond = vertex(g, "ram:00001004 v 103");
  REQUIRE(cond != nullptr);
  CHECK(attribute(*cond, "Name") == "unique:00000010");
  CHECK(attribute(*cond, "VertexType") == "Unique");
  CHECK(vertex(g, "ram:00001004 o 0") != nullptr);
  CHECK(attribute(*vertex(g, "ram:00001008 o 3"), "Name") == "STORE ram");
  CHECK(attribute(*vertex(g, "ram:0000100c o 4"), "Name") == "LOAD ram");
  CHECK(attribute(*vertex(g, "ram:00001010 o 5"), "Name") == "INDIRECT (LOAD)");
  // The constant 0 RETURN reads.
  REQUIRE(vertex(g, "i v 108") != nullptr);
  CHECK(attribute(*vertex(g, "i v 108"), "Name") == "const:00000000");
  CHECK(attribute(*vertex(g, "i v 108"), "VertexType") == "Constant");
  // INT_ADD r0, r0: one edge, its Weight 2; every edge Default.
  int weighted = 0;
  for (const auto& e : g.graph.edges) {
    CHECK(attribute(e, "EdgeType") == "Default");
    if (attribute(e, "Weight") == "2") ++weighted;
    CHECK(attribute(e, "Slot") == "-");
  }
  CHECK(weighted == 1);
  // Slots (a - b isn't b - a), a varnode's size and label.
  const PcodeGraph improved = pcode_data_flow_graph(source, PcodeGraphOptions{});
  std::map<std::string, std::string> slots;
  for (std::size_t e = 0; e < improved.graph.edges.size(); ++e) {
    const graph::Edge& ends = improved.graph.graph.edge(static_cast<graph::EdgeId>(e));
    slots[improved.graph.vertices[ends.from].id + " > " + improved.graph.vertices[ends.to].id] = attribute(improved.graph.edges[e], "Slot");
  }
  CHECK(slots["i v 100 > ram:00001000 o 1"] == "0");
  CHECK(slots["i v 101 > ram:00001000 o 1"] == "1");
  CHECK(slots["ram:00001000 o 1 > ram:00001000 v 102"] == "out");
  CHECK(slots["ram:00001000 v 102 > ram:00001004 o 2"] == "0,1");
  CHECK(attribute(*vertex(improved, "i v 100"), "Size") == "4");
  CHECK(attribute(*vertex(improved, "i v 100"), "Label") == "r1:4");
  CHECK(improved.edge_label_attribute == "Slot");
  CHECK(improved.shape_attribute == "Shape");
  // Each vertex says what it stands for.
  REQUIRE(improved.items.size() == improved.graph.vertices.size());
  CHECK(improved.vertex_of(PcodeGraph::Item::Kind::Op, 0) == std::optional<graph::Vertex>(0));

  // Combined: the data flow, then each block's ops in its order, then block to block.
  const PcodeGraph c = pcode_combined_graph(source, PcodeGraphOptions::ghidra());
  std::vector<std::string> within, between;
  for (std::size_t e = 0; e < c.graph.edges.size(); ++e) {
    const graph::Edge& ends = c.graph.graph.edge(static_cast<graph::EdgeId>(e));
    const std::string what = c.graph.vertices[ends.from].id + " > " + c.graph.vertices[ends.to].id;
    if (attribute(c.graph.edges[e], "EdgeType") == "Within Block") within.push_back(what);
    if (attribute(c.graph.edges[e], "EdgeType") == "Between Blocks") between.push_back(what);
  }
  CHECK(within == std::vector<std::string>{"ram:00001000 o 1 > ram:00001004 o 2", "ram:00001004 o 2 > ram:00001004 o 0", "ram:00001008 o 3 > ram:0000100c o 4",
                                           "ram:00001014 o 6 > ram:00001018 o 7"});
  CHECK(between == std::vector<std::string>{"ram:00001004 o 0 > ram:00001008 o 3", "ram:00001004 o 0 > ram:00001010 o 5", "ram:0000100c o 4 > ram:00001014 o 6",
                                            "ram:00001010 o 5 > ram:00001014 o 6"});
  // Selected: the ops at one address and what they read and write.
  const PcodeGraph s = pcode_selected_graph(source, PcodeGraphOptions::ghidra(), h.at(0x1004));
  CHECK(s.graph.vertices[0].id == "ram:00001004 o 0");
  int ops = 0;
  for (const auto& v : s.graph.vertices) ops += attribute(v, "VertexType") == "Op" ? 1 : 0;
  CHECK(ops == 2);
  CHECK(s.graph.name == "AST Data Flow Graph For f");
  // A slice graph: what r1 flows into, and only that.
  const PcodeGraph forward = pcode_slice_graph(source, PcodeGraphOptions{}, {0}, true, "r1");
  CHECK(forward.graph.name == "Forward Slice of r1 in f");
  CHECK(vertex(forward, "i v 101") == nullptr);  // r2 doesn't come from r1
  CHECK(vertex(forward, "ram:00001014 o 6") != nullptr);
  const PcodeGraph backward = pcode_slice_graph(source, PcodeGraphOptions{}, {h.tree.ops[5].output}, false, "r0");
  CHECK(vertex(backward, "i v 101") != nullptr);
  CHECK(vertex(backward, "ram:0000100c o 4") == nullptr);  // the LOAD's r0 isn't the INDIRECT's
}

TEST_CASE("p-code graphs: a join is in Java's VARIABLE space, at offsets handed out as joins are first read") {
  HandTree h = conditional_tree();
  program::VariableStorage pieces;
  pieces.kind = program::VariableStorage::Kind::Varnodes;
  pieces.varnodes = {{{h.reg, 4}, 4}, {{h.reg, 0}, 4}};
  HighVarnode joined;
  joined.size = 8;
  joined.join = pieces;
  joined.ref = 500;
  h.tree.varnodes.push_back(joined);
  const int first = static_cast<int>(h.tree.varnodes.size()) - 1;
  program::VariableStorage other = pieces;
  other.varnodes = {{{h.reg, 8}, 4}, {{h.reg, 0}, 4}};
  joined.join = other;
  joined.ref = 501;
  h.tree.varnodes.push_back(joined);
  const int second = static_cast<int>(h.tree.varnodes.size()) - 1;
  h.tree.varnode_by_ref.emplace(500, first);
  h.tree.varnode_by_ref.emplace(501, second);
  h.tree.ops[7].inputs[1] = first;  // RETURN #0, the first join
  h.tree.ops[5].inputs[0] = second;  // the INDIRECT reads the second
  const PcodeGraph cfg = pcode_control_flow_graph(h.source(), PcodeGraphOptions::ghidra());
  CHECK(attribute(cfg.graph.vertices[3], "Code").ends_with("RETURN #0x0,(VARIABLE, 0x0, 8)"));
  CHECK(attribute(cfg.graph.vertices[2], "Code").starts_with("r0 = INDIRECT.d (VARIABLE, 0x10, 8)"));
  const PcodeGraph dfg = pcode_data_flow_graph(h.source(), PcodeGraphOptions::ghidra());
  bool found = false;
  for (const auto& v : dfg.graph.vertices) {
    if (v.id == "i v 500") {
      found = true;
      CHECK(attribute(v, "Name") == "VARIABLE:00000000");
      CHECK(attribute(v, "VertexType") == "Default");
    }
  }
  CHECK(found);
}

TEST_CASE("pool: a style other than decompile gives the same tree each time a process runs it (the decompiler's root actions keep state)") {
  Fixture fixture;
  if (!fixture.open("programs-arm-linux-gnueabihf-7cb5d0f0", "/programs-arm-linux-gnueabihf-7cb5d0f0/O2g/tail_calls")) return;
  const Ids ids(fixture.program->profile());
  const std::vector<DecompileOption> plain = {{"readonly", "on", "", ""}, {"setlanguage", "c-language", "", ""}, {"protoeval", "default", "", ""}};
  Pool::Options options;
  options.binary = fixture.binary;
  options.processes = 1;
  options.options = plain;
  auto pool = Pool::open(*fixture.model, options);
  REQUIRE(pool);
  const program::Function* choose = nullptr;
  for (const program::Function* f : functions_of(*fixture.model)) {
    if (f->symbol != nullptr && fixture.model->symbols().name(*f->symbol) == "choose") choose = f;
  }
  REQUIRE(choose != nullptr);
  auto setup = std::make_shared<DecompileSetup>();
  setup->options = plain;
  setup->options.insert(setup->options.end() - 1, {"setaction", "normalize", "", ""});
  const auto tree_text = [&] {
    std::string text;
    (*pool)->submit(*choose, Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      REQUIRE(done);
      REQUIRE(done->status == Decompiled::Status::Ok);
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      REQUIRE(function->tree);
      text = high_text(*function->tree, HighFormat{});
    }, setup);
    (*pool)->wait();
    return text;
  };
  // Run in one process twice, Ghidra's decompiler gives `r0 = CALL …` and returns r0 the second
  // time only: the first is what GraphASTScript (a process of its own) shows.
  const std::string first = tree_text(), second = tree_text();
  CHECK_FALSE(first.empty());
  CHECK(first == second);
  INFO(first);
  CHECK(first.find("= CALL") == std::string::npos);

  // A style asked for again is the style again: setOptions starts the process's actions over
  // (Architecture::resetDefaults sets "decompile" current and clears the jump table loads), so
  // what's been set by setAction has to be set again after it.
  auto styled = std::make_shared<DecompileSetup>();
  styled->options = plain;
  styled->style = "firstpass";
  const auto styled_text = [&](const std::shared_ptr<DecompileSetup>& s) {
    std::string text;
    (*pool)->submit(*choose, Pool::Priority::Batch, [&](const program::Function&, Result<Decompiled> done) {
      REQUIRE(done);
      REQUIRE(done->status == Decompiled::Status::Ok);
      auto function = decode_function(ids, fixture.program->addresses(), done->output);
      REQUIRE(function);
      REQUIRE(function->tree);
      text = high_text(*function->tree, HighFormat{});
    }, s);
    (*pool)->wait();
    return text;
  };
  auto plain_setup = std::make_shared<DecompileSetup>();
  plain_setup->options = plain;
  const std::string decompiled = styled_text(plain_setup);
  const std::string firstpass = styled_text(styled), again = styled_text(styled);
  CHECK(firstpass != decompiled);
  CHECK(again == firstpass);
}
