// BinDiff interop: BinExport files and .BinDiff results written and
// read back.

#include <doctest/doctest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>

#include "geryon/bindiff/binexport.hh"
#include "geryon/db/database.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#ifdef GERYON_HAVE_BINDIFF_RESULTS
#include "geryon/bindiff/bindiff_file.hh"
#include "geryon/compare/program_match.hh"
#endif

using namespace geryon;

TEST_CASE("a program written as BinExport reads back with every function a vertex and none of the format's rules broken") {
  const auto& install = test::real_ghidra();
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770/programs-x86_64-linux-gnu-0c95ea1a.gpr";
  if (!install || !std::filesystem::exists(gpr)) return;
  auto locator = project::Locator::from_path(gpr);
  REQUIRE(locator);
  auto project = project::Project::open(*locator);
  REQUIRE(project);
  auto found = (*project)->file_system("idata")->item("/programs-x86_64-linux-gnu-0c95ea1a/O0g", "hello");
  REQUIRE(found);
  auto db = db::Database::open(found->data_dir, {});
  REQUIRE(db);
  auto languages = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(languages);
  auto program = program::Program::open(std::move(*db), "hello", *languages, *install->profile);
  REQUIRE(program);
  auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  REQUIRE(model);
  bindiff::BinExportOptions options;
  options.timestamp = 1700000000;
  auto bytes = bindiff::binexport(**model, options);
  REQUIRE_MESSAGE(bytes, (bytes ? "" : bytes.error().message));
  auto read = bindiff::read_binexport(*bytes);
  REQUIRE_MESSAGE(read, (read ? "" : read.error().message));
  CHECK(read->problems.empty());
  CHECK(read->executable_name == "hello");
  CHECK(read->architecture == "x86-64");
  CHECK(read->timestamp == 1700000000);
  CHECK(read->executable_id.size() == 64);
  int functions = 0;
  for (const program::Function& f : (*model)->functions().all()) functions += !f.external && f.entry.space->is_memory() ? 1 : 0;
  CHECK(static_cast<int>(read->functions.size()) == functions);
  CHECK(read->flow_graphs > 0);
  CHECK(read->instructions > read->basic_blocks);
  CHECK(read->call_edges > 0);
  CHECK(read->string_references > 0);
  // The main function, named, with its flow graph.
  bool main_seen = false;
  for (const bindiff::BinExportFunction& f : read->functions) {
    if (f.name == "main") {
      main_seen = true;
      CHECK(f.type == "NORMAL");
      CHECK(f.blocks > 0);
    }
  }
  CHECK(main_seen);
  // The same program twice is the same bytes.
  auto again = bindiff::binexport(**model, options);
  REQUIRE(again);
  CHECK(*again == *bytes);
  // Not BinExport at all: an error, not a crash.
  CHECK_FALSE(bindiff::read_binexport("\xff\xff\xff\xff not protobuf"));
}

#ifdef GERYON_HAVE_BINDIFF_RESULTS
TEST_CASE("a program match written as a .BinDiff result reads back as BinDiff's schema has it, and its pairs import as they were") {
  const auto& install = test::real_ghidra();
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770/programs-x86_64-linux-gnu-0c95ea1a.gpr";
  if (!install || !std::filesystem::exists(gpr)) return;
  auto locator = project::Locator::from_path(gpr);
  REQUIRE(locator);
  auto project = project::Project::open(*locator);
  REQUIRE(project);
  auto languages = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(languages);
  // Two builds of one program.
  const auto opened = [&](const char* folder) {
    auto found = (*project)->file_system("idata")->item(folder, "bitops");
    REQUIRE(found);
    auto db = db::Database::open(found->data_dir, {});
    REQUIRE(db);
    auto program = program::Program::open(std::move(*db), "bitops", *languages, *install->profile);
    REQUIRE(program);
    return std::move(*program);
  };
  const std::unique_ptr<program::Program> pa = opened("/programs-x86_64-linux-gnu-0c95ea1a/O0g");
  const std::unique_ptr<program::Program> pb = opened("/programs-x86_64-linux-gnu-0c95ea1a/O2g");
  auto a = listing::ListingModel::open(*pa, listing::ListingModel::default_config(*pa));
  auto b = listing::ListingModel::open(*pb, listing::ListingModel::default_config(*pb));
  REQUIRE(a);
  REQUIRE(b);
  auto matched = compare::match_programs(**a, **b);
  REQUIRE(matched);
  REQUIRE_FALSE(matched->functions.empty());
  test::TempDir dir;
  const std::filesystem::path out = dir.path() / "bitops_O0_vs_O2.BinDiff";
  bindiff::BinDiffWriteOptions options;
  options.description = "a test";
  options.created = "2026-11-28 00:00:00";
  auto written = bindiff::write_bindiff(out, **a, **b, matched->functions, options);
  REQUIRE_MESSAGE(written, (written ? "" : written.error().message));
  CHECK(bindiff::is_sqlite(out));
  auto read = bindiff::read_bindiff(out);
  REQUIRE_MESSAGE(read, (read ? "" : read.error().message));
  for (const std::string& p : read->problems) MESSAGE(p);
  CHECK(read->problems.empty());
  CHECK(read->description == "a test");
  CHECK(read->created == "2026-11-28 00:00:00");
  CHECK(read->version.starts_with("Geryon "));
  CHECK(read->primary.filename == "bitops");
  CHECK(read->primary.functions > 0);
  CHECK(read->primary.instructions > read->primary.basic_blocks);
  CHECK(read->secondary.functions > 0);
  CHECK(read->similarity > 0);
  CHECK(read->similarity <= 1);
  REQUIRE(read->functions.size() == matched->functions.size());
  CHECK(read->basic_block_matches > 0);
  CHECK(read->instruction_matches > read->basic_block_matches);
  // Its pairs, imported: the same functions, similarities and confidences, by the other tool.
  const bindiff::ImportedPairs imported = bindiff::imported_pairs(*read, **a, **b);
  CHECK(imported.missing == 0);
  REQUIRE(imported.pairs.size() == matched->functions.size());
  for (std::size_t i = 0; i < imported.pairs.size(); ++i) {
    CHECK(imported.pairs[i].a == matched->functions[i].a);
    CHECK(imported.pairs[i].b.str() == matched->functions[i].b.str());
    CHECK(imported.pairs[i].by == compare::Matcher::Imported);
    CHECK(imported.pairs[i].confidence == doctest::Approx(matched->functions[i].confidence));
    CHECK(read->functions[i].algorithm.starts_with("function: "));
  }
  // Taken first, they're the match, with what the file said of them.
  compare::MatchOptions first;
  first.fixed = imported.pairs;
  auto again = compare::match_programs(**a, **b, first);
  REQUIRE(again);
  CHECK(again->fixed == static_cast<int>(imported.pairs.size()));
  for (const compare::FunctionMatch& f : again->functions) {
    CHECK(f.by == compare::Matcher::Imported);
  }
  // Not a .BinDiff.
  dir.write("not.BinDiff", "hello");
  CHECK_FALSE(bindiff::is_sqlite(dir.path() / "not.BinDiff"));
  CHECK_FALSE(bindiff::read_bindiff(dir.path() / "not.BinDiff"));
}
#endif

TEST_CASE("what the BinDiff readers' fuzzers keep reads without harm, each its problems said") {
  int inputs = 0;
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "binexport_fuzz")) {
    INFO(file.path().string());
    ++inputs;
    std::ifstream in(file.path(), std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    auto read = bindiff::read_binexport(bytes);
    if (read && file.path().filename() == "hello.BinExport") CHECK(read->problems.empty());
  }
#ifdef GERYON_HAVE_BINDIFF_RESULTS
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "bindiff_fuzz")) {
    INFO(file.path().string());
    ++inputs;
    auto read = bindiff::read_bindiff(file.path());
    if (read && file.path().filename() == "hello-bitops.BinDiff") CHECK(read->problems.empty());
  }
#endif
  CHECK(inputs > 0);
}
