// The DB reader on the databases a Ghidra install ships (.gdt, .fidbf): every one opens,
// reads completely and matches the install's table layouts. The full comparison with
// Ghidra's own reader is tools/oracle/db/parity.py (the db_parity oracle test).

#include <doctest/doctest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/db/database.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/versions.hh"
#include "ghidra_fixture.hh"

using namespace geryon;

TEST_CASE("shipped databases read cleanly and match the profile's layouts") {
  const auto& install = test::real_ghidra();
  if (!install) {
    MESSAGE("no Ghidra install; skipped");
    return;
  }
  REQUIRE(install->profile != nullptr);
  std::vector<std::filesystem::path> files;
  for (const auto& e : std::filesystem::recursive_directory_iterator(install->root / "Ghidra")) {
    const auto ext = e.path().extension();
    if (e.is_regular_file() && (ext == ".gdt" || ext == ".fidbf" || ext == ".gzf")) files.push_back(e.path());
  }
  CHECK(files.size() >= 20);
  int archives = 0;
  for (const auto& f : files) {
    CAPTURE(f);
    auto db = db::Database::open(f);
    REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
    for (const auto& t : (*db)->tables()) {
      std::int64_t n = 0;
      auto r = (*db)->scan(t, [&](const db::Record&) { return ++n, true; });
      CHECK_MESSAGE(r, (r ? "" : r.error().message));
      CHECK(n == t.record_count);
    }
    for (int id : (*db)->chained_buffers()) CHECK((*db)->read_chained_buffer(id).has_value());
    const auto kind = db::database_kind(**db);
    if (f.extension() == ".gdt") {
      CHECK(kind == db::DatabaseKind::DataTypeFile);
      // The release's own archives can be opened for editing, saying their version.
      const db::WriteGate gate = db::write_gate(**db, *install->profile);
      CHECK_MESSAGE(gate.verdict != db::WriteGate::Verdict::ReadOnly, gate.reason);
      ++archives;
    }
    for (const auto& finding : db::check_layouts(**db, *install->profile, kind)) {
      CHECK_MESSAGE(finding.level == db::LayoutFinding::Level::Note, (finding.table + ": " + finding.message));
    }
  }
  CHECK(archives >= 10);
}

TEST_CASE("one Database scanned from several threads at once") {
  const auto& install = test::real_ghidra();
  if (!install) {
    MESSAGE("no Ghidra install; skipped");
    return;
  }
  const auto gdt = install->root / "Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt";
  if (!std::filesystem::exists(gdt)) {
    MESSAGE("no generic_clib_64.gdt; skipped");
    return;
  }
  auto db = db::Database::open(gdt);
  REQUIRE(db);
  auto count_all = [&] {
    std::int64_t n = 0;
    for (const auto& t : (*db)->tables()) {
      if (!(*db)->scan(t, [&](const db::Record& r) { return n += static_cast<std::int64_t>(r.values.size()) + 1, true; })) return std::int64_t{-1};
    }
    return n;
  };
  const std::int64_t expected = count_all();
  REQUIRE(expected > 0);
  std::vector<std::int64_t> results(4);
  std::vector<std::thread> threads;
  for (std::size_t i = 0; i < results.size(); ++i) threads.emplace_back([&, i] { results[i] = count_all(); });
  for (auto& t : threads) t.join();
  for (auto r : results) CHECK(r == expected);
}

namespace {

/// A value as text, for comparing two databases' records.
std::string text_of(const geryon::db::Value& v) {
  std::string out = std::to_string(static_cast<int>(v.kind)) + (v.null ? "n" : "") + ":" + std::to_string(v.integer) + ":" + v.bytes;
  for (const geryon::db::Value& i : v.index) out += "[" + text_of(i) + "]";
  return out;
}

/// Every table's records, by table name.
std::map<std::string, std::vector<std::string>> records_of(const geryon::db::Database& d) {
  std::map<std::string, std::vector<std::string>> out;
  for (const geryon::db::TableInfo& t : d.tables()) {
    std::vector<std::string>& rows = out[t.name + "#" + std::to_string(t.indexed_column)];
    auto r = d.scan(t, [&](const geryon::db::Record& rec) {
      std::string row = text_of(rec.key);
      for (const geryon::db::Value& v : rec.values) row += "|" + text_of(v);
      rows.push_back(std::move(row));
      return true;
    });
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  }
  return out;
}

}  // namespace

TEST_CASE("a versioned item's older versions read as Ghidra reads them: the version files laid over the current one") {
  // tools/oracle/project/make-version-fixture.py: hello added to version control and changed
  // twice, and Ghidra's own read of each version saved beside it as hello_versioned_v<n>.
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path rep = corpus / "fixtures/ghidra-12.2-8ca90770/versioned/programs-x86_64-linux-gnu-96217183.rep";
  if (!std::filesystem::exists(rep)) return;
  // The versioned item and Ghidra's copies, by their item directories: the versioned file
  // system's one item, and the private ones named in their .prp files.
  std::optional<std::filesystem::path> versioned;
  std::map<int, std::filesystem::path> copies;
  for (const auto& e : std::filesystem::recursive_directory_iterator(rep)) {
    if (!e.is_directory() || !e.path().filename().string().starts_with("~") || e.path().extension() != ".db") continue;
    if (e.path().lexically_relative(rep).begin()->string() == "versioned") {
      versioned = e.path();
      continue;
    }
    std::filesystem::path prp = e.path().parent_path() / (e.path().stem().string().substr(1) + ".prp");
    std::ifstream in(prp);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    for (int v = 1; v <= 3; ++v) {
      if (text.find("hello_versioned_v" + std::to_string(v) + "\"") != std::string::npos) copies[v] = e.path();
    }
  }
  REQUIRE(versioned);
  REQUIRE(copies.size() == 3);
  auto kept = geryon::db::item_versions(*versioned);
  REQUIRE(kept);
  CHECK(kept->min == 1);
  CHECK(kept->current == 3);
  for (int v = 1; v <= 3; ++v) {
    INFO("version " << v);
    auto file = geryon::db::open_version(*versioned, v);
    REQUIRE_MESSAGE(file, (file ? "" : file.error().message));
    auto mine = geryon::db::Database::open(std::move(*file));
    REQUIRE(mine);
    auto theirs = geryon::db::Database::open(copies[v]);
    REQUIRE(theirs);
    CHECK(records_of(**mine) == records_of(**theirs));
  }
  // Each version is another's: 1 and 3 differ.
  auto first = geryon::db::Database::open(std::move(*geryon::db::open_version(*versioned, 1)));
  auto last = geryon::db::Database::open(std::move(*geryon::db::open_version(*versioned, 3)));
  REQUIRE(first);
  REQUIRE(last);
  CHECK(records_of(**first) != records_of(**last));
  CHECK_FALSE(geryon::db::open_version(*versioned, 0));
  CHECK_FALSE(geryon::db::open_version(*versioned, 4));
}
