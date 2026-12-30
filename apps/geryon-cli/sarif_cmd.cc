// geryon-cli sarif: see sarif_cmd.hh.

#include "sarif_cmd.hh"

#include <cstdio>
#include <fstream>
#include <sstream>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/sarif.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/formats/sarif.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

std::string text_of(const program::AddressSet& set) {
  std::string out;
  for (const auto& [first, last] : set.ranges()) {
    if (!out.empty()) out += ' ';
    out += program::ghidra_address_string(first);
    if (last != first) out += "-" + program::ghidra_address_string(last);
  }
  return out;
}

}  // namespace

int run_sarif(const settings::Store& store, const SarifArgs& args) {
  std::ifstream in(args.log, std::ios::binary);
  if (!in) return report(Error{Errc::NotFound, "can't read " + args.log});
  std::ostringstream text;
  text << in.rdbuf();
  auto log = formats::sarif::read(text.str());
  if (!log) return report(log.error());
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected || install.selected->profile == nullptr) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!opened) return report(opened.error());
  const analysis::sarif::Placement placement = analysis::sarif::place(*log, **opened, {.source_lines = args.source_lines});
  for (const std::string& w : log->warnings) std::fprintf(stderr, "warning: %s\n", w.c_str());
  for (const analysis::sarif::Placed& p : placement.results) {
    const formats::sarif::Run& run = log->runs[p.run];
    const formats::sarif::Result& r = run.results[p.index];
    const std::string level = formats::sarif::level_of(run, r);
    if (args.json) {
      nlohmann::json j = {{"run", p.run},
                          {"index", p.index},
                          {"tool", run.tool},
                          {"rule", r.rule_id.value_or("")},
                          {"level", level},
                          {"kind", r.kind.value_or("")},
                          {"message", r.message},
                          {"addresses", text_of(p.addresses)},
                          {"function", p.function_name}};
      if (p.address) j["address"] = program::ghidra_address_string(*p.address);
      if (!p.problem.empty()) j["problem"] = p.problem;
      nlohmann::json locations = nlohmann::json::array();
      for (const auto& l : p.locations) {
        locations.push_back({{"by", l.by},
                             {"address", l.addresses.empty() ? nlohmann::json(nullptr) : nlohmann::json(program::ghidra_address_string(l.addresses.first()))},
                             {"addresses", text_of(l.addresses)},
                             {"problem", l.problem}});
      }
      j["locations"] = locations;
      nlohmann::json flows = nlohmann::json::array();
      for (const auto& flow : p.flows) {
        nlohmann::json steps = nlohmann::json::array();
        for (const auto& s : flow) steps.push_back({{"addresses", text_of(s.place.addresses)}, {"message", s.message}, {"nesting", s.nesting}});
        flows.push_back(steps);
      }
      j["flows"] = flows;
      std::printf("%s\n", j.dump().c_str());
    } else {
      std::printf("%-8s %-40s %-18s %-24s %s\n", level.c_str(), r.rule_id.value_or("-").c_str(),
                  p.address ? program::ghidra_address_string(*p.address).c_str() : "-", p.function_name.c_str(),
                  (r.message + (p.problem.empty() ? "" : "  [" + p.problem + "]")).c_str());
    }
  }
  if (!args.json) std::printf("%zu results placed, %zu not\n", placement.placed, placement.unplaced);
  return 0;
}

}  // namespace geryon::cli
