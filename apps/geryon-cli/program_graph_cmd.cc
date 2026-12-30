// `geryon-cli program-graph`: the Graph menu's graphs, for
// tools/oracle/graphs/program-graph-check.py.

#include "program_graph_cmd.hh"

#include <cstdio>
#include <fstream>
#include <memory>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/program_graphs.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::cli {

namespace {

using program::Address;
using program::AddressSet;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// One case: what's graphed, from where, with which options.
struct Case {
  std::string graph = "block";
  std::string model;
  std::string direction = "both";
  analysis::ProgramGraphContext context;
  analysis::ProgramGraphOptions options;
};

nlohmann::json attributes(const graph::AttributedGraph::Item& item) {
  nlohmann::json out = nlohmann::json::array();
  for (const auto& [k, v] : item.attributes) out.push_back({k, v});
  return out;
}

/// The graph as OracleProgramGraphs.java writes Ghidra's: vertices as [id, attributes], edges as
/// [id, source id, target id, attributes], each attribute a [key, value] pair, all in order.
void describe(nlohmann::json& rec, const analysis::ProgramGraph& pg) {
  const graph::AttributedGraph& g = pg.graph;
  rec["title"] = g.name;
  rec["type"] = g.type;
  nlohmann::json vertices = nlohmann::json::array(), edges = nlohmann::json::array();
  for (const auto& v : g.vertices) vertices.push_back({v.id, attributes(v)});
  for (std::size_t e = 0; e < g.edges.size(); ++e) {
    const graph::Edge& ends = g.graph.edge(static_cast<graph::EdgeId>(e));
    edges.push_back({g.edges[e].id, g.vertices[ends.from].id, g.vertices[ends.to].id, attributes(g.edges[e])});
  }
  rec["vertices"] = std::move(vertices);
  rec["edges"] = std::move(edges);
  rec["focus"] = pg.focus ? nlohmann::json(g.vertices[*pg.focus].id) : nlohmann::json(nullptr);
  nlohmann::json selected = nlohmann::json::array();
  for (const graph::Vertex v : pg.selected) selected.push_back(g.vertices[v].id);
  rec["selected"] = std::move(selected);
  rec["label"] = pg.label_attribute;
  rec["color"] = pg.color_attribute;
  if (pg.ghidra_fails) rec["ghidra_fails"] = *pg.ghidra_fails;
}

Result<analysis::ProgramGraph> graph_of(listing::ListingModel& listing, const Case& c) {
  using analysis::DataReferenceDirection;
  if (c.graph == "data") {
    const DataReferenceDirection direction = c.direction == "to" ? DataReferenceDirection::To
                                             : c.direction == "from" ? DataReferenceDirection::From
                                                                     : DataReferenceDirection::Both;
    return analysis::data_reference_graph(listing, c.context, direction, c.options);
  }
  if (c.graph == "call") return analysis::call_graph(listing, c.context, c.options, c.model.empty() ? analysis::kIsolatedEntryModel : c.model);
  const std::string_view model = c.model.empty() ? analysis::kSimpleBlockModel : std::string_view(c.model);
  if (c.graph == "code") return analysis::code_flow_graph(listing, c.context, c.options, model);
  if (c.graph == "block") return analysis::block_flow_graph(listing, c.context, c.options, model);
  return fail(Errc::InvalidArgument, "no graph " + c.graph + " (block, code, call or data)");
}

}  // namespace

int run_program_graph(const settings::Store& store, const ProgramGraphArgs& args) {
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!opened) return report(opened.error());
  listing::ListingModel& listing = **opened;

  // "space:hex", as the oracle writes addresses, or the default space's hex.
  const auto parse = [&](const std::string& text) -> std::optional<Address> {
    const auto colon = text.rfind(':');
    const program::AddressSpace* space =
        colon == std::string::npos ? (*program)->addresses().default_space() : (*program)->addresses().find(text.substr(0, colon));
    if (space == nullptr) return std::nullopt;
    const std::string hex = colon == std::string::npos ? text : text.substr(colon + 1);
    if (hex.empty() || hex.find_first_not_of("0123456789abcdefABCDEFx") != std::string::npos) return std::nullopt;
    return Address{space, std::stoull(hex, nullptr, 16)};
  };
  const auto range = [&](const std::string& first, const std::string& last, AddressSet& set) -> Result<void> {
    const auto a = parse(first), b = parse(last);
    if (!a || !b) return fail(Errc::Parse, "no address " + (a ? last : first));
    set.add(*a, *b);
    return {};
  };
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  const auto close = [&] {
    if (out != stdout) std::fclose(out);
  };

  if (args.cases.empty()) {
    Case c;
    c.graph = args.graph;
    c.model = args.model;
    c.direction = args.direction;
    c.options.entry_point_nexus = args.nexus;
    c.options.max_code_lines = args.code_lines;
    c.options.max_reference_depth = args.depth;
    for (const std::string& r : args.selection) {
      const auto dash = r.find('-');
      if (auto ok = range(r.substr(0, dash), dash == std::string::npos ? r : r.substr(dash + 1), c.context.selection); !ok) return report(ok.error());
    }
    if (!args.location.empty()) {
      c.context.location = parse(args.location);
      if (!c.context.location) return report(Error{Errc::Parse, "no address " + args.location});
    }
    auto pg = graph_of(listing, c);
    if (!pg) return report(pg.error());
    nlohmann::json rec;
    describe(rec, *pg);
    std::fprintf(out, "%s\n", rec.dump().c_str());
    close();
    return 0;
  }

  std::ifstream in(args.cases);
  if (!in) return report(Error{Errc::Io, "can't read " + args.cases});
  for (std::string line; std::getline(in, line);) {
    if (line.empty()) continue;
    const nlohmann::json j = nlohmann::json::parse(line);
    if (!j.contains("case")) continue;
    Case c;
    c.graph = j.value("graph", "block");
    c.model = j.value("model", "");
    c.direction = j.value("direction", "both");
    c.options.entry_point_nexus = j.value("nexus", false);
    c.options.max_code_lines = j.value("lines", 10);
    c.options.max_reference_depth = j.value("depth", 1);
    for (const auto& r : j.value("selection", nlohmann::json::array())) {
      if (auto ok = range(r.at(0).get<std::string>(), r.at(1).get<std::string>(), c.context.selection); !ok) return report(ok.error());
    }
    if (j.contains("location") && !j["location"].is_null()) {
      c.context.location = parse(j["location"].get<std::string>());
      if (!c.context.location) return report(Error{Errc::Parse, "no address " + j["location"].get<std::string>()});
    }
    nlohmann::json rec{{"case", j["case"]}};
    auto pg = graph_of(listing, c);
    if (!pg) {
      rec["error"] = pg.error().to_string();
    } else {
      describe(rec, *pg);
    }
    std::fprintf(out, "%s\n", rec.dump().c_str());
    std::fflush(out);
  }
  close();
  return 0;
}

}  // namespace geryon::cli
