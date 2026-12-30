// `geryon-cli data-graph`: Display as Graph's type graph and the Data Graph, for
// tools/oracle/graphs/data-graph-check.py.

#include "data_graph_cmd.hh"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/data_graph.hh"
#include "geryon/analysis/type_graph.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"

namespace geryon::cli {

namespace {

using program::Address;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

nlohmann::json attributes(const graph::AttributedGraph::Item& item) {
  nlohmann::json out = nlohmann::json::array();
  for (const auto& [k, v] : item.attributes) out.push_back({k, v});
  return out;
}

/// The graph as OracleDataGraphs.java writes Ghidra's: vertices as [id, attributes], edges as
/// [id, source id, target id, attributes], all in order.
void describe(nlohmann::json& rec, const graph::AttributedGraph& g) {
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
}

/// The exploration's vertices ([address, "data" or "code"]) and edges ([from, to]), sorted.
void describe(nlohmann::json& rec, const analysis::DataExploration& g) {
  std::vector<std::pair<std::string, std::string>> vertices;
  for (const auto& v : g.vertices()) {
    if (!v.removed) vertices.emplace_back(v.address.str(), v.code ? "code" : "data");
  }
  std::vector<std::pair<std::string, std::string>> edges;
  for (const auto& e : g.edges()) {
    if (!e.removed) edges.emplace_back(g.vertices()[static_cast<std::size_t>(e.from)].address.str(), g.vertices()[static_cast<std::size_t>(e.to)].address.str());
  }
  std::ranges::sort(vertices);
  std::ranges::sort(edges);
  nlohmann::json vs = nlohmann::json::array(), es = nlohmann::json::array();
  for (const auto& [a, k] : vertices) vs.push_back({a, k});
  for (const auto& [a, b] : edges) es.push_back({a, b});
  rec["vertices"] = std::move(vs);
  rec["edges"] = std::move(es);
  if (g.ghidra_fails()) rec["ghidra_fails"] = *g.ghidra_fails();
}

}  // namespace

int run_data_graph(const settings::Store& store, const DataGraphArgs& args) {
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
  const program::DataTypeManager& types = listing.types();
  const std::unique_ptr<analysis::DataGraphReader> reader = analysis::listing_data_graph_reader(listing);

  // Types by path (DataType.getPathName), the first of each.
  std::map<std::string, std::int64_t> by_path;
  for (const program::DataTypeRecord& t : types.all()) by_path.emplace(types.path(t.id), t.id);
  const auto parse = [&](const std::string& text) -> std::optional<Address> {
    const auto colon = text.rfind(':');
    const program::AddressSpace* space =
        colon == std::string::npos ? (*program)->addresses().default_space() : (*program)->addresses().find(text.substr(0, colon));
    if (space == nullptr) return std::nullopt;
    const std::string hex = colon == std::string::npos ? text : text.substr(colon + 1);
    if (hex.empty() || hex.find_first_not_of("0123456789abcdefABCDEFx") != std::string::npos) return std::nullopt;
    return Address{space, std::stoull(hex, nullptr, 16)};
  };
  const auto type_case = [&](nlohmann::json& rec, const std::string& path, bool additions) {
    const auto it = by_path.find(path);
    if (it == by_path.end()) {
      rec["error"] = "no type " + path;
      return;
    }
    const analysis::TypeGraphOptions options = additions ? analysis::TypeGraphOptions{} : analysis::TypeGraphOptions::ghidra();
    describe(rec, analysis::type_graph(types, it->second, options, &listing));
  };
  const auto data_case = [&](nlohmann::json& rec, const std::string& start, const std::vector<std::string>& ops) {
    const std::optional<Address> a = parse(start);
    if (!a) {
      rec["error"] = "no address " + start;
      return;
    }
    std::optional<analysis::DataExploration> g = analysis::DataExploration::start(*reader, *a);
    if (!g) {
      rec["error"] = "no data at " + start;
      return;
    }
    for (const std::string& op : ops) {
      const int root = g->root();
      if (op == "out") {
        g->add_all_outgoing(*reader, root, 1);
      } else if (op == "out2") {
        g->add_all_outgoing(*reader, root, 2);
      } else if (op == "in") {
        g->add_all_incoming(*reader, root, 1);
      } else if (op == "in2") {
        g->add_all_incoming(*reader, root, 2);
      } else if (op.starts_with("row:")) {
        std::vector<int> path;
        std::string rest = op.substr(4);
        while (!rest.empty()) {
          const auto dot = rest.find('.');
          path.push_back(std::stoi(rest.substr(0, dot)));
          rest = dot == std::string::npos ? std::string() : rest.substr(dot + 1);
        }
        g->add_outgoing(*reader, root, path);
      } else {
        rec["error"] = "no operation " + op;
        return;
      }
    }
    describe(rec, *g);
  };

  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  const auto emit = [&](const nlohmann::json& rec) {
    std::fprintf(out, "%s\n", rec.dump().c_str());
    std::fflush(out);
  };
  if (args.cases.empty()) {
    for (const std::string& path : args.types) {
      nlohmann::json rec{{"type_path", path}};
      type_case(rec, path, args.additions);
      emit(rec);
    }
    if (!args.start.empty()) {
      nlohmann::json rec{{"start", args.start}};
      data_case(rec, args.start, args.ops);
      emit(rec);
    }
  } else {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::Io, "can't read " + args.cases});
    for (std::string line; std::getline(in, line);) {
      if (line.empty()) continue;
      const nlohmann::json j = nlohmann::json::parse(line);
      if (!j.contains("case")) continue;
      nlohmann::json rec{{"case", j["case"]}};
      if (j.value("kind", "") == "type") {
        type_case(rec, j.value("path", ""), false);
      } else {
        data_case(rec, j.value("start", ""), j.value("ops", std::vector<std::string>{}));
      }
      emit(rec);
    }
  }
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
