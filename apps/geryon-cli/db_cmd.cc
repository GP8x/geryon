#include "db_cmd.hh"

#include <cstdio>
#include <filesystem>

#include "geryon/base/json_line.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/versions.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/dump.hh"
#include "geryon/db/layout.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/program/data_types.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

using Level = db::LayoutFinding::Level;

/// Reads every table and chained buffer; returns the problems.
std::vector<std::string> read_everything(const db::Database& d, db::ScanStats* stats) {
  std::vector<std::string> problems;
  for (const db::TableInfo& t : d.tables()) {
    std::int64_t scanned = 0;
    auto r = d.scan(
        t,
        [&](const db::Record&) {
          ++scanned;
          return true;
        },
        stats);
    const std::string where = "table " + std::to_string(t.number) + " '" + t.name + "'";
    if (!r) {
      problems.push_back(where + ": " + r.error().message);
    } else if (scanned != t.record_count) {
      problems.push_back(where + ": scanned " + std::to_string(scanned) + " records, the master table says " +
                         std::to_string(t.record_count));
    }
  }
  for (int id : d.chained_buffers()) {
    if (auto r = d.read_chained_buffer(id); !r) problems.push_back(r.error().message);
  }
  return problems;
}

void print_stats(const db::Database& d, const db::ScanStats& s) {
  static constexpr const char* kNames[] = {"long-key interior", "long-key var-rec",  "long-key fixed-rec",
                                           "var-key interior",  "var-key rec",       "fixed-key interior",
                                           "fixed-key var-rec", "fixed-key fixed-rec"};
  auto u = [](std::uint64_t v) { return static_cast<unsigned long long>(v); };
  std::printf("\n  nodes\n");
  for (std::size_t i = 0; i < s.nodes.size(); ++i) std::printf("    %zu %-20s %12llu\n", i, kNames[i], u(s.nodes[i]));
  std::printf("  records                  %12llu\n", u(s.records));
  std::printf("    sparse                 %12llu\n", u(s.sparse_records));
  std::printf("    indirect               %12llu\n", u(s.indirect_records));
  std::printf("      indexed chain        %12llu\n", u(s.chained_indexed));
  std::printf("      masked               %12llu\n", u(s.chained_masked));
  // Chained buffers outside the tables too (memory, file bytes): how many, how stored.
  std::uint64_t indexed = 0, masked = 0;
  const auto heads = d.chained_buffers();
  for (int id : heads) {
    auto b = d.file().buffer(id);
    if (!b || b->size() < 5) continue;
    const auto* p = reinterpret_cast<const unsigned char*>(b->data());
    if (p[0] == 8) ++indexed;
    if ((p[1] & 0x80) != 0) ++masked;  // negative length field
  }
  std::printf("  chained buffers          %12zu\n", heads.size());
  std::printf("    indexed chain          %12llu\n", u(indexed));
  std::printf("    masked                 %12llu\n", u(masked));
}

int info(const db::Database& d, const compat::Profile& profile, bool stats) {
  const db::Snapshot& f = d.file();
  const auto kind = db::database_kind(d);
  std::printf("%s\n", f.description().c_str());
  std::printf("  kind         %s\n", std::string(db::database_kind_name(kind)).c_str());
  std::printf("  buffers      %d of %d bytes (%zu free)\n", f.buffer_count(), f.buffer_size(), f.free_buffers().size());
  std::printf("  database id  %016llx\n", static_cast<unsigned long long>(d.database_id()));
  for (const auto& [name, v] : f.parameters()) std::printf("  param        %s = %d\n", name.c_str(), v);
  std::printf("\n  %-6s %-44s %7s %10s  %s\n", "num", "table", "version", "records", "key / index");
  for (const db::TableInfo& t : d.tables()) {
    const std::string kind_text = t.is_index() ? "index on " + t.schema.key.name() + " (column " +
                                                     std::to_string(t.indexed_column) + ")"
                                               : t.schema.key.name() + " " + t.schema.key_name;
    std::printf("  %-6lld %-44s %7d %10d  %s\n", static_cast<long long>(t.number), t.name.c_str(), t.schema.version,
                t.record_count, kind_text.c_str());
  }
  db::ScanStats totals;
  const auto problems = read_everything(d, &totals);
  if (stats) print_stats(d, totals);
  int notes = 0;
  std::printf("\n  layout against Ghidra %s:", std::string(profile.ghidra_version).c_str());
  bool any = false;
  for (const auto& finding : db::check_layouts(d, profile, kind)) {
    if (finding.level == Level::Note) {
      ++notes;
      continue;
    }
    std::printf("\n    %s %s: %s", finding.level == Level::Error ? "ERROR" : "warning", finding.table.c_str(),
                finding.message.c_str());
    any = true;
  }
  std::printf("%s%s\n", any ? "\n   " : " ", (std::to_string(notes) + " on-demand table(s)").c_str());
  for (const auto& p : problems) std::printf("  ERROR %s\n", p.c_str());
  return problems.empty() ? 0 : 1;
}

int check(const std::vector<std::string>& paths, const db::UnpackOptions& unpack, const compat::Profile& profile,
          bool show_notes) {
  int failed = 0;
  for (const auto& path : paths) {
    auto d = db::Database::open(path, unpack);
    if (!d) {
      std::printf("FAIL %s\n  %s\n", path.c_str(), d.error().to_string().c_str());
      ++failed;
      continue;
    }
    auto problems = read_everything(**d, nullptr);
    std::vector<std::string> lines;
    bool error = !problems.empty();
    for (auto& p : problems) lines.push_back("ERROR " + p);
    for (const auto& finding : db::check_layouts(**d, profile, db::database_kind(**d))) {
      if (finding.level == Level::Note && !show_notes) continue;
      error = error || finding.level == Level::Error;
      const char* tag = finding.level == Level::Error ? "ERROR" : finding.level == Level::Warning ? "warning" : "note";
      lines.push_back(std::string(tag) + " " + finding.table + ": " + finding.message);
    }
    if (error) ++failed;
    std::printf("%s %s\n", error ? "FAIL" : "ok  ", path.c_str());
    for (const auto& l : lines) std::printf("  %s\n", l.c_str());
  }
  if (paths.size() > 1) std::printf("%zu checked, %d failed\n", paths.size(), failed);
  return failed == 0 ? 0 : 1;
}

}  // namespace

const compat::Profile* choose_profile(const settings::Store& store, const std::string& wanted) {
  if (!wanted.empty()) return compat::find_profile(wanted);
  auto d = ghidra_env::discover(store);
  if (d.selected && d.selected->profile != nullptr) return d.selected->profile;
  return &compat::newest_profile();
}

int run_db(const settings::Store& store, const DbArgs& args) {
  if (args.action == "replay") return run_db_replay(args);
  const compat::Profile* profile = choose_profile(store, args.profile);
  if (profile == nullptr) {
    std::fprintf(stderr, "error: no compatibility profile for Ghidra %s\n", args.profile.c_str());
    return 2;
  }
  const db::UnpackOptions unpack = db::unpack_options(store);
  if (args.action == "check") return check(args.paths, unpack, *profile, args.notes);

  // A project and a file's path in it: that file's item directory.
  std::filesystem::path where = args.paths.at(0);
  if (where.extension() == ".gpr" && args.paths.size() > 1) {
    auto locator = project::Locator::from_path(where.string());
    auto opened = locator ? project::Project::open(*locator) : Result<std::unique_ptr<project::Project>>(std::unexpected(locator.error()));
    if (!opened) {
      std::fprintf(stderr, "error: %s\n", opened.error().to_string().c_str());
      return 1;
    }
    const auto [folder, name] = project::split_path(args.paths[1]);
    auto item = (*opened)->file_system(args.version >= 0 ? "versioned" : "idata")->item(folder, name);
    if (!item) {
      std::fprintf(stderr, "error: %s\n", item.error().to_string().c_str());
      return 1;
    }
    where = item->data_dir;
  }
  Result<std::unique_ptr<db::Database>> d = std::unexpected(Error{Errc::NotFound, "no database"});
  if (args.version >= 0) {
    auto file = db::open_version(where, args.version);
    d = file ? db::Database::open(std::move(*file)) : Result<std::unique_ptr<db::Database>>(std::unexpected(file.error()));
  } else {
    d = db::Database::open(where, unpack);
  }
  if (!d) {
    std::fprintf(stderr, "error: %s\n", d.error().to_string().c_str());
    return 1;
  }
  if (args.action == "info") return info(**d, *profile, args.stats);
  if (args.action == "types") {
    // FileDataTypeManager's view: its types as listed, each path and kind.
    std::string name = std::filesystem::path(args.paths.at(0)).stem().string();
    auto types = program::DataTypeManager::open_archive(**d, *profile, name);
    if (!types) {
      std::fprintf(stderr, "error: %s\n", types.error().to_string().c_str());
      return 1;
    }
    static constexpr const char* kKinds[] = {"builtin", "composite", "?", "array", "pointer", "typedef", "function", "parameter", "enum", "bitfield"};
    for (const program::DataTypeRecord* t : types->listed()) {
      std::string kind = kKinds[static_cast<int>(t->kind)];
      if (t->kind == program::TypeKind::Composite) kind = t->is_union ? "union" : "structure";
      JsonLine line(stdout);
      line.raw("{").key("path").str(types->path(t->id)).key("kind").str(kind).raw("}").end();
    }
    return 0;
  }

  std::FILE* out = stdout;
  if (!args.output.empty()) {
    out = std::fopen(args.output.c_str(), "wb");
    if (out == nullptr) {
      std::perror(args.output.c_str());
      return 1;
    }
  }
  const db::DumpOptions options{
      .records = !args.schema_only, .full_binary = args.full_binary, .tables = args.tables, .chained = !args.schema_only};
  const int errors = db::dump_jsonl(**d, out, options);
  if (out != stdout) std::fclose(out);
  if (errors > 0) std::fprintf(stderr, "%d table(s) or chained buffer(s) failed to read\n", errors);
  return errors == 0 ? 0 : 1;
}

}  // namespace geryon::cli
