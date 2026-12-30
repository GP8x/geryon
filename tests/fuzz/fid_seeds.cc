// Seeds for fid_fuzz: small Function ID databases cut from installed ones (.fidbf, 10 to 40 MB, too
// big for libFuzzer's inputs). For each run of functions taken, in key order from the middle of
// the Functions Table, a new raw database of a small block size (so that its bigger tables' B-trees
// have interior nodes) holds the five tables FidDB opens, with their schemas, versions and indexes, and
// of their records those functions, the strings they name, every library, and the relations
// between them both ways. tools/fuzz/seed-debug.py runs it.
//
//   fid_seeds OUT_DIR FIDBF...

#include <cstdio>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "geryon/db/database.hh"
#include "geryon/db/writer.hh"
#include "geryon/formats/fid/fid.hh"

using namespace geryon;

namespace {

constexpr const char* kTables[] = {"Libraries Table", "Strings Table", "Functions Table", "Superior Table", "Inferior Table"};

struct Cut {
  std::size_t functions;
  int block_size;
};
constexpr Cut kCuts[] = {{8, 1024}, {48, 1024}, {160, 1024}};  // a string index's keys need 1024

db::Value long_value(std::int64_t v) {
  db::Value out;
  out.kind = db::FieldKind::Long;
  out.integer = v;
  return out;
}

Result<void> cut(const db::Database& in, const Cut& c, const std::filesystem::path& out) {
  std::map<std::string, const db::TableInfo*> tables;
  std::map<std::string, std::vector<int>> indexed;
  for (const char* name : kTables) {
    const db::TableInfo* t = in.find_table(name);
    if (t == nullptr) return fail(Errc::Parse, std::string("no ") + name);
    tables[name] = t;
  }
  for (const db::TableInfo& t : in.tables()) {
    if (t.is_index()) indexed[t.name].push_back(t.indexed_column);
  }
  // The functions: a run from the middle.
  std::vector<db::Record> functions;
  const std::size_t skip = static_cast<std::size_t>(tables["Functions Table"]->record_count) / 2;
  std::size_t n = 0;
  if (auto r = in.scan(*tables["Functions Table"], [&](const db::Record& rec) {
        if (n++ >= skip) functions.push_back(rec);
        return functions.size() < c.functions;
      });
      !r) {
    return r;
  }
  std::vector<db::Record> libraries, strings, superior, inferior;
  if (auto r = in.scan(*tables["Libraries Table"], [&](const db::Record& rec) {
        libraries.push_back(rec);
        return true;
      });
      !r) {
    return r;
  }
  std::set<std::int64_t> string_ids;
  for (const db::Record& f : functions) {
    string_ids.insert(f.values[5].integer);  // Name ID
    string_ids.insert(f.values[7].integer);  // Domain Path ID
  }
  for (const std::int64_t id : string_ids) {
    auto got = in.get(*tables["Strings Table"], long_value(id));
    if (!got) return std::unexpected(got.error());
    if (*got) strings.push_back(**got);
  }
  for (const db::Record& a : functions) {
    for (const db::Record& b : functions) {
      const std::int64_t smash = formats::fid::hash_smash(a.key.integer, b.values[1].integer);
      for (auto [table, into] : {std::pair{"Superior Table", &superior}, std::pair{"Inferior Table", &inferior}}) {
        auto got = in.get(*tables[table], long_value(smash));
        if (!got) return std::unexpected(got.error());
        if (*got) into->push_back(**got);
      }
    }
  }
  auto w = db::Writer::create(c.block_size);
  if (!w) return std::unexpected(w.error());
  if (auto r = (*w)->begin(); !r) return r;
  for (const char* name : kTables) {
    if (auto r = (*w)->create_table(name, tables[name]->schema, indexed[name]); !r) return r;
  }
  const auto put = [&](const char* table, const std::vector<db::Record>& records) -> Result<void> {
    for (const db::Record& rec : records) {
      if (auto r = (*w)->put(table, rec); !r) return r;
    }
    return {};
  };
  for (auto [table, records] : {std::pair{kTables[0], &libraries}, std::pair{kTables[1], &strings}, std::pair{kTables[2], &functions},
                                std::pair{kTables[3], &superior}, std::pair{kTables[4], &inferior}}) {
    if (auto r = put(table, *records); !r) return r;
  }
  if (auto r = (*w)->commit("cut"); !r) return std::unexpected(r.error());
  return (*w)->save_copy(out);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    std::fprintf(stderr, "usage: fid_seeds OUT_DIR FIDBF...\n");
    return 2;
  }
  const std::filesystem::path out_dir = argv[1];
  int status = 0;
  for (int i = 2; i < argc; ++i) {
    const std::filesystem::path file = argv[i];
    auto in = db::Database::open(file);
    if (!in) {
      std::fprintf(stderr, "%s: %s\n", file.c_str(), in.error().message.c_str());
      status = 1;
      continue;
    }
    for (const Cut& c : kCuts) {
      const std::filesystem::path out = out_dir / (file.stem().string() + "-" + std::to_string(c.functions) + "-" + std::to_string(c.block_size) + ".fidbf");
      if (auto r = cut(**in, c, out); !r) {
        std::fprintf(stderr, "%s: %s\n", out.c_str(), r.error().message.c_str());
        status = 1;
        continue;
      }
      // What FidDB makes of it.
      if (auto opened = formats::fid::Database::open(out, true); !opened) {
        std::fprintf(stderr, "%s: %s\n", out.c_str(), opened.error().message.c_str());
        status = 1;
        continue;
      }
      std::printf("%s\n", out.c_str());
    }
  }
  return status;
}
