// geryon-cli fid: Function ID databases made and looked into, as FidPlugin and
// FidDebugPlugin do in Ghidra.

#include "fid_cmd.hh"

#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/base/error.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/fid_populate.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

namespace {

namespace fid = formats::fid;
using nlohmann::json;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

std::string hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%016" PRIx64, static_cast<std::uint64_t>(v));
  return buf;
}

/// A number as given: 0x-prefixed hex (all 64 bits), or decimal.
Result<std::int64_t> number(const std::string& text) {
  try {
    std::size_t used = 0;
    const bool is_hex = text.starts_with("0x") || text.starts_with("0X");
    const std::uint64_t v = is_hex ? std::stoull(text.substr(2), &used, 16) : static_cast<std::uint64_t>(std::stoll(text, &used, 10));
    if (used != (is_hex ? text.size() - 2 : text.size())) throw std::invalid_argument(text);
    return static_cast<std::int64_t>(v);
  } catch (const std::exception&) {
    return fail(Errc::InvalidArgument, "not a number: " + text);
  }
}

/// A packed database by its header, else a raw buffer file.
bool is_packed(const std::filesystem::path& file) { return db::read_packed_header(file).has_value(); }

Result<std::unique_ptr<fid::Database>> open_read(const std::filesystem::path& file) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(file, ec)) return fail(Errc::NotFound, "no database " + file.string());
  return fid::Database::open(file, !is_packed(file));
}

/// The database written back as it was (packed or raw), through a file beside it.
Result<void> save_as_was(fid::Writer& w, const std::filesystem::path& file, bool packed) {
  if (packed) return w.save_packed(file);
  const std::filesystem::path next = file.string() + ".new";
  if (auto r = w.save_raw(next); !r) return r;
  std::error_code ec;
  std::filesystem::rename(next, file, ec);
  if (ec) return fail(Errc::Io, "can't replace " + file.string() + ": " + ec.message());
  return {};
}

struct Named {
  fid::FunctionRecord record;
  std::string name, path, library;
};

/// The records find picks: those every given test passes.
Result<std::vector<Named>> pick(const FidArgs& args, const std::vector<fid::FunctionRecord>& all, const std::function<Result<std::optional<std::string>>(std::int64_t)>& string_of,
                                const std::map<std::int64_t, std::string>& libraries) {
  std::optional<std::int64_t> id, full, specific;
  for (const auto& [given, slot] : {std::pair{&args.id, &id}, std::pair{&args.full_hash, &full}, std::pair{&args.specific_hash, &specific}}) {
    if (!*given) continue;
    auto v = number(**given);
    if (!v) return std::unexpected(v.error());
    *slot = *v;
  }
  std::optional<std::regex> regex;
  if (!args.regex.empty()) {
    try {
      regex.emplace(args.regex);
    } catch (const std::regex_error& e) {
      return fail(Errc::InvalidArgument, "not a regular expression: " + args.regex);
    }
  }
  std::vector<Named> out;
  for (const fid::FunctionRecord& r : all) {
    if (id && r.id != *id) continue;
    if (full && r.hash.full_hash != *full) continue;
    if (specific && r.hash.specific_hash != *specific) continue;
    auto name = string_of(r.name_id);
    auto path = string_of(r.domain_path_id);
    if (!name) return std::unexpected(name.error());
    if (!path) return std::unexpected(path.error());
    Named n{r, name->value_or(""), path->value_or(""), {}};
    if (const auto it = libraries.find(r.library_id); it != libraries.end()) n.library = it->second;
    if (!args.name.empty() && n.name.find(args.name) == std::string::npos) continue;
    if (regex && !std::regex_match(n.name, *regex)) continue;
    if (!args.path.empty() && n.path.find(args.path) == std::string::npos) continue;
    out.push_back(std::move(n));
  }
  return out;
}

std::string flag_names(int flags) {
  std::string out;
  for (const auto& [bit, name] : {std::pair{fid::FunctionRecord::kHasTerminator, "terminator"}, std::pair{fid::FunctionRecord::kAutoPass, "auto-pass"},
                                  std::pair{fid::FunctionRecord::kAutoFail, "auto-fail"}, std::pair{fid::FunctionRecord::kForceSpecific, "force-specific"},
                                  std::pair{fid::FunctionRecord::kForceRelation, "force-relation"}}) {
    if ((flags & bit) == 0) continue;
    if (!out.empty()) out += ',';
    out += name;
  }
  return out;
}

json function_json(const Named& n) {
  return {{"id", hex(n.record.id)},
          {"library", n.library},
          {"name", n.name},
          {"path", n.path},
          {"entry", hex(n.record.entry_point)},
          {"code_units", n.record.hash.code_unit_size},
          {"full_hash", hex(n.record.hash.full_hash)},
          {"specific_additional", n.record.hash.specific_hash_additional_size},
          {"specific_hash", hex(n.record.hash.specific_hash)},
          {"flags", flag_names(n.record.flags)}};
}

std::map<std::int64_t, std::string> library_names(const std::vector<fid::LibraryRecord>& libraries) {
  std::map<std::int64_t, std::string> out;
  for (const fid::LibraryRecord& l : libraries) out[l.id] = l.str();
  return out;
}

int run_create(const FidArgs& args) {
  std::error_code ec;
  if (std::filesystem::exists(args.file, ec)) return report(Error{Errc::InvalidArgument, args.file + " already exists"});
  auto w = fid::Writer::create();
  if (!w) return report(w.error());
  const bool raw = std::filesystem::path(args.file).extension() == ".fidbf";
  if (auto r = raw ? w->save_raw(args.file) : w->save_packed(args.file); !r) return report(r.error());
  std::printf("created %s\n", args.file.c_str());
  return 0;
}

int run_ls(const FidArgs& args) {
  auto db = open_read(args.file);
  if (!db) return report(db.error());
  auto libraries = (*db)->libraries();
  auto functions = (*db)->functions();
  if (!libraries) return report(libraries.error());
  if (!functions) return report(functions.error());
  std::map<std::int64_t, int> counts;
  for (const fid::FunctionRecord& f : *functions) ++counts[f.library_id];
  for (const fid::LibraryRecord& l : *libraries) {
    if (args.json) {
      std::printf("%s\n", json{{"id", hex(l.id)},
                               {"family", l.family.value_or("")},
                               {"version", l.version.value_or("")},
                               {"variant", l.variant.value_or("")},
                               {"ghidra_version", l.ghidra_version.value_or("")},
                               {"language", l.language_id.value_or("")},
                               {"language_version", std::to_string(l.language_version) + "." + std::to_string(l.language_minor_version)},
                               {"compiler_specs", l.compiler_specs().value_or("")},
                               {"source_languages", l.source_languages().value_or("")},
                               {"functions", counts[l.id]}}
                              .dump()
                              .c_str());
    } else {
      std::printf("%-40s %-24s %-18s %7d functions\n", l.str().c_str(), l.language_id.value_or("").c_str(), l.metadata.value_or("").c_str(), counts[l.id]);
    }
  }
  return 0;
}

int run_find(const FidArgs& args) {
  auto db = open_read(args.file);
  if (!db) return report(db.error());
  auto libraries = (*db)->libraries();
  auto functions = (*db)->functions();
  if (!libraries) return report(libraries.error());
  if (!functions) return report(functions.error());
  auto picked = pick(args, *functions, [&](std::int64_t id) { return (*db)->string(id); }, library_names(*libraries));
  if (!picked) return report(picked.error());
  for (const Named& n : *picked) {
    if (args.json) {
      std::printf("%s\n", function_json(n).dump().c_str());
    } else {
      std::printf("%s %-32s %s @%s  %s %d+%d %s  %s\n", hex(n.record.id).c_str(), n.name.c_str(), n.path.c_str(), hex(n.record.entry_point).c_str(),
                  hex(n.record.hash.full_hash).c_str(), n.record.hash.code_unit_size, n.record.hash.specific_hash_additional_size,
                  hex(n.record.hash.specific_hash).c_str(), flag_names(n.record.flags).c_str());
    }
  }
  return 0;
}

Result<int> flag_bits(const std::vector<std::string>& names) {
  int out = 0;
  for (const std::string& n : names) {
    if (n == "auto-pass") {
      out |= fid::FunctionRecord::kAutoPass;
    } else if (n == "auto-fail") {
      out |= fid::FunctionRecord::kAutoFail;
    } else if (n == "force-specific") {
      out |= fid::FunctionRecord::kForceSpecific;
    } else if (n == "force-relation") {
      out |= fid::FunctionRecord::kForceRelation;
    } else {
      return fail(Errc::InvalidArgument, "no flag " + n + " (auto-pass, auto-fail, force-specific, force-relation)");
    }
  }
  return out;
}

int run_flags(const FidArgs& args) {
  if (!args.id && !args.full_hash && !args.specific_hash && args.name.empty() && args.regex.empty() && args.path.empty()) {
    return report(Error{Errc::InvalidArgument, "say which records: --id, --name, --regex, --path, --full-hash or --specific-hash"});
  }
  auto set = flag_bits(args.set);
  auto clear = flag_bits(args.clear);
  if (!set) return report(set.error());
  if (!clear) return report(clear.error());
  const bool packed = is_packed(args.file);
  auto w = fid::Writer::open(args.file);
  if (!w) return report(w.error());
  auto libraries = w->libraries();
  auto functions = w->functions();
  if (!libraries) return report(libraries.error());
  if (!functions) return report(functions.error());
  auto picked = pick(args, *functions, [&](std::int64_t id) { return w->string(id); }, library_names(*libraries));
  if (!picked) return report(picked.error());
  for (const Named& n : *picked) {
    if (*set != 0) {
      if (auto r = w->set_flags(n.record.id, *set, true); !r) return report(r.error());
    }
    if (*clear != 0) {
      auto r = w->set_flags(n.record.id, *clear, false);
      if (!r) return report(r.error());
      std::printf("%s %s %s\n", hex(n.record.id).c_str(), n.name.c_str(), flag_names(r->flags).c_str());
    } else if (*set != 0) {
      std::printf("%s %s %s\n", hex(n.record.id).c_str(), n.name.c_str(), flag_names(n.record.flags | *set).c_str());
    }
  }
  if (auto r = save_as_was(*w, args.file, packed); !r) return report(r.error());
  std::printf("%zu records\n", picked->size());
  return 0;
}

int run_repack(const FidArgs& args) {
  auto w = fid::Writer::open(args.file);
  if (!w) return report(w.error());
  std::error_code ec;
  if (std::filesystem::exists(args.out, ec)) return report(Error{Errc::InvalidArgument, args.out + " already exists"});
  if (auto r = w->save_raw(args.out); !r) return report(r.error());
  std::printf("wrote %s\n", args.out.c_str());
  return 0;
}

/// The database by content, keys resolved (they're random): libraries, functions, and each
/// relation as the function it's kept for and the full hash on its other side.
int run_dump(const FidArgs& args) {
  auto db = open_read(args.file);
  if (!db) return report(db.error());
  auto libraries = (*db)->libraries();
  auto functions = (*db)->functions();
  if (!libraries) return report(libraries.error());
  if (!functions) return report(functions.error());
  const std::map<std::int64_t, std::string> names = library_names(*libraries);
  for (const fid::LibraryRecord& l : *libraries) {
    std::printf("%s\n", json{{"kind", "library"},
                             {"library", l.str()},
                             {"ghidra_version", l.ghidra_version.value_or("")},
                             {"language", l.language_id.value_or("")},
                             {"language_version", l.language_version},
                             {"language_minor_version", l.language_minor_version},
                             {"specs", l.compiler_specs() ? json(*l.compiler_specs()) : json(nullptr)},
                             {"sources", l.source_languages() ? json(*l.source_languages()) : json(nullptr)}}
                            .dump()
                            .c_str());
  }
  FidArgs all;
  auto picked = pick(all, *functions, [&](std::int64_t id) { return (*db)->string(id); }, names);
  if (!picked) return report(picked.error());
  std::unordered_map<std::int64_t, const Named*> by_id;
  for (const Named& n : *picked) {
    json j = function_json(n);
    j.erase("id");
    j["kind"] = "function";
    std::printf("%s\n", j.dump().c_str());
    by_id[n.record.id] = &n;
  }
  if (!args.relations) return 0;
  // A smash is a key times FNV's prime, xor a full hash: each key tried against every full hash.
  std::unordered_set<std::int64_t> full;
  for (const Named& n : *picked) full.insert(n.record.hash.full_hash);
  std::unordered_map<std::uint64_t, const Named*> by_product;
  for (const Named& n : *picked) by_product[static_cast<std::uint64_t>(n.record.id) * fid::Fnv1a64::kPrime] = &n;
  for (const bool superior : {true, false}) {
    auto keys = (*db)->relation_keys(superior);
    if (!keys) return report(keys.error());
    for (const std::int64_t key : *keys) {
      int found = 0;
      for (const std::int64_t h : full) {
        const auto it = by_product.find(static_cast<std::uint64_t>(key) ^ static_cast<std::uint64_t>(h));
        if (it == by_product.end()) continue;
        const Named& n = *it->second;
        std::printf("%s\n", json{{"kind", superior ? "superior" : "inferior"}, {"library", n.library}, {"name", n.name}, {"path", n.path},
                                 {"entry", hex(n.record.entry_point)}, {"full_hash", hex(n.record.hash.full_hash)}, {"other_full_hash", hex(h)}}
                                .dump()
                                .c_str());
        ++found;
      }
      if (found == 0) std::printf("%s\n", json{{"kind", superior ? "superior" : "inferior"}, {"unresolved", hex(key)}}.dump().c_str());
    }
  }
  return 0;
}

int run_populate(const settings::Store& store, const FidArgs& args) {
  if (args.project.empty() == args.inputs.empty()) return report(Error{Errc::InvalidArgument, "populate from --project (and --folder) or from files: one of them"});
  const bool packed = is_packed(args.file);
  auto w = fid::Writer::open(args.file);
  if (!w) return report(w.error());
  std::vector<fid::LibraryRecord> link;
  if (!args.base_library.empty()) {
    auto libraries = w->libraries();
    if (!libraries) return report(libraries.error());
    for (const fid::LibraryRecord& l : *libraries) {
      if (l.str() == args.base_library) link.push_back(l);
    }
    if (link.empty()) return report(Error{Errc::NotFound, "no library \"" + args.base_library + "\" in " + args.file});
  }
  std::vector<std::string> common;
  if (!args.common_symbols.empty()) {
    std::ifstream in(args.common_symbols);
    if (!in) return report(Error{Errc::NotFound, "Common Symbols File: " + args.common_symbols + " does not exist"});
    for (std::string line; std::getline(in, line);) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (!line.empty()) common.push_back(line);
    }
  }
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for this Ghidra"});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  if (languages->find(args.language) == nullptr) return report(Error{Errc::NotFound, "no language " + args.language});
  analysis::FidLibrary library{args.family, args.version, args.variant, args.language, args.compiler_specs, args.source_languages, install.selected->version};
  auto ingest = analysis::FidIngest::create(*w, library, link, common);
  if (!ingest) return report(ingest.error());

  analysis::Monitor monitor;
  const auto progress = [](std::size_t i, std::size_t total, const std::string& path) { std::fprintf(stderr, "[%zu/%zu] %s\n", i + 1, total, path.c_str()); };
  Result<importer::FidPopulateRun> run = fail(Errc::Internal, "not run");
  std::vector<std::string> problems;
  if (!args.project.empty()) {
    auto locator = project::Locator::from_path(args.project);
    if (!locator) return report(locator.error());
    auto project = project::Project::open(*locator);
    if (!project) return report(project.error());
    run = importer::fid_populate_project(**project, args.folder, *languages, *install.selected->profile, install.selected->root, **ingest, monitor, progress);
  } else {
    auto opinions = lang::read_opinions(install.selected->root / "Ghidra");
    if (!opinions) return report(opinions.error());
    const lang::OpinionService service = lang::OpinionService::build(*opinions, *languages);
    const importer::Importer importer(*languages, service, *install.selected->profile, db::store_options(store), install.selected->root);
    std::vector<std::filesystem::path> inputs(args.inputs.begin(), args.inputs.end());
    const std::vector<importer::FidSource> sources = importer::fid_sources(inputs, problems);
    importer::FidAnalysis analysis;
    analysis.install = install.selected->root;
    if (args.default_off) {
      for (std::size_t at = 0; at <= args.default_off->size();) {
        const std::size_t comma = std::min(args.default_off->find(',', at), args.default_off->size());
        if (comma > at) analysis.default_off.push_back(args.default_off->substr(at, comma - at));
        at = comma + 1;
      }
    } else {
      analysis.default_off = store.get(analysis::keys::default_off);
    }
    analysis.off = store.get(analysis::keys::fid_populate_off);
    analysis.on = store.get(analysis::keys::fid_populate_on);
    std::filesystem::path decompiler_binary;
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") decompiler_binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path{});
    }
    analysis.configure = [&](analysis::Manager& manager) {
      decomp::DecompilerPool::Options decompiler = decomp::pool_options(store);
      decompiler.binary = decompiler_binary;
      manager.set_decompiler(std::move(decompiler));
      manager.set_overwrite_policy(analysis::overwrite_policy(store));
      manager.set_debug_file_search(store.get(analysis::keys::debug_file_search), store.get(analysis::keys::debug_file_storage));
      std::vector<std::string> servers = store.get(analysis::keys::pdb_symbol_search);
      std::erase(servers, std::string());
      manager.set_pdb_symbol_search(store.get(analysis::keys::pdb_symbol_storage), std::move(servers));
      manager.set_function_id_files(store.get(analysis::keys::fid_added), store.get(analysis::keys::fid_inactive));
    };
    run = importer::fid_populate_files(importer, **ingest, sources, analysis, monitor, progress);
  }
  if (!run) return report(run.error());
  auto result = (*ingest)->finish();
  if (!result) return report(result.error());
  if (result->library) {
    if (auto r = save_as_was(*w, args.file, packed); !r) return report(r.error());
  }

  // DefaultFidPopulateResultReporter's text, with what was skipped.
  for (const std::string& p : problems) std::printf("unread: %s\n", p.c_str());
  for (const importer::FidSkipped& s : run->skipped) std::printf("skipped: %s: %s\n", s.domain_path.c_str(), s.reason.c_str());
  if (!result->library) {
    std::printf("No library created: no programs matched the language and compiler spec requirement\n");
  } else {
    const int added = result->count(analysis::FidDisposition::Included);
    std::printf("%d programs, %d filtered out\n", result->programs, result->programs_filtered);
    std::printf("%d total functions visited\n%d total functions added\n%d total functions excluded\nBreakdown of exclusions:\n", result->attempted(), added,
                result->attempted() - added);
    for (std::size_t d = 1; d < analysis::kFidDispositions; ++d) {
      const auto disposition = static_cast<analysis::FidDisposition>(d);
      std::printf("    %s: %d\n", std::string(analysis::fid_disposition_name(disposition)).c_str(), result->count(disposition));
    }
    std::printf("%zu unresolved symbols\nMost referenced functions by name:\n", result->unresolved.size());
    for (std::size_t i = 0; i < result->most_called.size() && i < 20; ++i) std::printf("%d  %s\n", result->most_called[i].count, result->most_called[i].name.c_str());
  }
  if (!args.report.empty()) {
    json j;
    j["programs"] = result->programs;
    j["programs_filtered"] = result->programs_filtered;
    j["library"] = result->library ? json(result->library->str()) : json(nullptr);
    json counts = json::object();
    for (std::size_t d = 0; d < analysis::kFidDispositions; ++d) counts[std::string(analysis::fid_disposition_name(static_cast<analysis::FidDisposition>(d)))] = result->counts[d];
    j["counts"] = counts;
    json failures = json::array();
    for (const auto& f : result->failures) {
      failures.push_back({{"path", f.domain_path}, {"name", f.name}, {"entry", hex(static_cast<std::int64_t>(f.entry))}, {"disposition", analysis::fid_disposition_name(f.disposition)}});
    }
    j["failures"] = failures;
    j["unresolved"] = result->unresolved;
    json called = json::array();
    for (const auto& c : result->most_called) called.push_back({{"name", c.name}, {"count", c.count}, {"very_common", c.very_common}});
    j["most_called"] = called;
    json skipped = json::array();
    for (const importer::FidSkipped& s : run->skipped) skipped.push_back({{"path", s.domain_path}, {"reason", s.reason}});
    j["skipped"] = skipped;
    j["unread"] = problems;
    std::ofstream out(args.report);
    out << j.dump(1) << "\n";
    if (!out) return report(Error{Errc::Io, "can't write " + args.report});
  }
  return 0;
}

}  // namespace

int run_fid(const settings::Store& store, const FidArgs& args) {
  if (args.action == "create") return run_create(args);
  if (args.action == "populate") return run_populate(store, args);
  if (args.action == "ls") return run_ls(args);
  if (args.action == "find") return run_find(args);
  if (args.action == "flags") return run_flags(args);
  if (args.action == "repack") return run_repack(args);
  if (args.action == "dump") return run_dump(args);
  return report(Error{Errc::InvalidArgument, "no fid action " + args.action});
}

}  // namespace geryon::cli
