// `geryon-cli pcode-graph`: the decompiler's p-code graphs, for
// tools/oracle/graphs/pcode-graph-check.py.

#include "pcode_graph_cmd.hh"

#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::cli {

namespace {

using program::Address;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// The styles in the order the decompiler's pipeline runs them, as stage graphs step.
constexpr const char* kStages[] = {"firstpass", "register", "paramid", "normalize", "decompile"};

nlohmann::json attributes(const graph::AttributedGraph::Item& item) {
  nlohmann::json out = nlohmann::json::array();
  for (const auto& [k, v] : item.attributes) out.push_back({k, v});
  return out;
}

/// As OraclePcodeGraphs.java writes Ghidra's.
void describe(nlohmann::json& rec, const decomp::PcodeGraph& pg) {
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
  rec["label"] = pg.label_attribute;
  rec["shape"] = pg.shape_attribute;
}

struct Case {
  nlohmann::json rec;  ///< what's written: the case's number and the graph
  std::string graph = "cfg";
  std::string style = "decompile";
  std::optional<Address> location, at;
  int varnode = -1;
  bool backward = false;
};

/// A function's cases and its decompiles, one a style.
struct Group {
  const program::Function* function = nullptr;
  std::vector<Case> cases;
  std::vector<std::string> styles;
  std::map<std::string, Result<decomp::Decompiled>> done;
};

}  // namespace

int run_pcode_graph(const settings::Store& store, const PcodeGraphArgs& args) {
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  auto opened = listing::ListingModel::open(**program, std::move(config));
  if (!opened) return report(opened.error());
  listing::ListingModel& model = **opened;
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return report(Error{Errc::NotFound, "the install has no decompile"});
  decomp::DecompilerPool::Options options = decomp::pool_options(store);
  options.binary = binary;
  options.processes = std::max(1, args.jobs);
  options.syntax_tree = true;
  options.timeout = std::chrono::seconds(std::max(1, args.timeout));
  const std::vector<decomp::DecompileOption> standing = options.options;
  auto pool = decomp::DecompilerPool::open(model, std::move(options));
  if (!pool) return report(pool.error());
  const decomp::Ids ids((*program)->profile());

  const auto parse = [&](const std::string& text) -> std::optional<Address> {
    const auto colon = text.rfind(':');
    const program::AddressSpace* space = colon == std::string::npos ? (*program)->addresses().default_space() : (*program)->addresses().find(text.substr(0, colon));
    if (space == nullptr) return std::nullopt;
    const std::string hex = colon == std::string::npos ? text : text.substr(colon + 1);
    if (hex.empty() || hex.find_first_not_of("0123456789abcdefABCDEFx") != std::string::npos) return std::nullopt;
    return Address{space, std::stoull(hex, nullptr, 16)};
  };
  const auto function_at = [&](const std::string& text) -> const program::Function* {
    if (const auto a = parse(text)) {
      const auto it = model.functions().entries().find(*a);
      if (it != model.functions().entries().end()) return it->second;
    }
    for (const program::Function& f : model.functions().all()) {
      if (!f.external && f.symbol != nullptr && model.symbols().name(*f.symbol) == text) return &f;
    }
    return nullptr;
  };

  // The groups, in the order their functions are first asked for.
  std::vector<Group> groups;
  std::map<const program::Function*, std::size_t> group_of;
  const auto add = [&](const program::Function* f, Case c) {
    auto [it, added] = group_of.emplace(f, groups.size());
    if (added) groups.push_back({f, {}, {}, {}});
    Group& g = groups[it->second];
    if (std::ranges::find(g.styles, c.style) == g.styles.end()) g.styles.push_back(c.style);
    g.cases.push_back(std::move(c));
  };
  std::vector<nlohmann::json> unknown;  ///< cases of no function here, by their place
  if (args.cases.empty()) {
    const program::Function* f = function_at(args.function);
    if (f == nullptr) return report(Error{Errc::NotFound, "no function " + args.function});
    Case c;
    c.graph = args.graph;
    c.style = args.style;
    if (!args.at.empty()) {
      const auto a = parse(args.at);
      if (!a) return report(Error{Errc::Parse, "no address " + args.at});
      (c.graph == "selected" ? c.at : c.location) = a;
    }
    c.varnode = args.varnode;
    c.backward = args.backward;
    add(f, std::move(c));
  } else {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::Io, "can't read " + args.cases});
    for (std::string line; std::getline(in, line);) {
      if (line.empty()) continue;
      const nlohmann::json j = nlohmann::json::parse(line);
      if (!j.contains("case")) continue;
      Case c;
      c.rec = nlohmann::json{{"case", j["case"]}};
      c.graph = j.value("graph", "cfg");
      c.style = j.value("style", "decompile");
      if (j.contains("location") && !j["location"].is_null()) c.location = parse(j["location"].get<std::string>());
      if (j.contains("at") && !j["at"].is_null()) c.at = parse(j["at"].get<std::string>());
      const program::Function* f = function_at(j.value("function", ""));
      if (f == nullptr) {
        c.rec["error"] = "no function " + j.value("function", "");
        unknown.push_back(c.rec);
        continue;
      }
      add(f, std::move(c));
    }
  }

  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  for (const nlohmann::json& rec : unknown) std::fprintf(out, "%s\n", rec.dump().c_str());

  // Every decompile asked for at once; each group written when its styles are in.
  std::mutex mutex;
  std::condition_variable arrived;
  for (std::size_t g = 0; g < groups.size(); ++g) {
    for (const std::string& style : groups[g].styles) {
      std::shared_ptr<decomp::DecompileSetup> setup;
      if (style != "decompile") {
        // As ProgramDocument::decompile_style asks for one.
        setup = std::make_shared<decomp::DecompileSetup>();
        setup->options = standing;
        setup->options.insert(setup->options.empty() ? setup->options.end() : setup->options.end() - 1, {"setaction", style, "", ""});
      }
      (*pool)->submit(*groups[g].function, decomp::DecompilerPool::Priority::Batch, [&, g, style](const program::Function&, Result<decomp::Decompiled> done) {
        const std::lock_guard lock(mutex);
        groups[g].done.insert_or_assign(style, std::move(done));
        arrived.notify_all();
      }, setup);
    }
  }

  const decomp::PcodeGraphOptions ghidra = [&] {
    decomp::PcodeGraphOptions o = decomp::PcodeGraphOptions::ghidra();
    o.max_code_lines = args.code_lines;
    return o;
  }();
  decomp::PcodeGraphOptions improved;
  improved.max_code_lines = args.code_lines;
  const auto global_name = [&](std::uint64_t id) {
    const program::Symbol* s = model.symbols().find(static_cast<std::int64_t>(id));
    return s != nullptr ? model.symbols().name(*s) : std::string();
  };

  for (Group& group : groups) {
    {
      std::unique_lock lock(mutex);
      arrived.wait(lock, [&] { return group.done.size() == group.styles.size(); });
    }
    const program::Function& f = *group.function;
    const std::string name = f.symbol != nullptr ? model.symbols().name(*f.symbol) : std::string();
    std::map<std::string, std::shared_ptr<const decomp::DecodedFunction>> decoded;
    std::map<std::string, std::string> failed;
    for (auto& [style, done] : group.done) {
      if (!done) {
        failed[style] = done.error().message;
      } else if (done->status != decomp::Decompiled::Status::Ok) {
        failed[style] = done->status == decomp::Decompiled::Status::Timeout ? "timeout" : done->error;
      } else if (auto read = decomp::decode_function(ids, (*program)->addresses(), done->output); !read) {
        failed[style] = read.error().message;
      } else if (!read->tree) {
        failed[style] = "no syntax tree";
      } else {
        decoded[style] = std::make_shared<const decomp::DecodedFunction>(std::move(*read));
      }
      done = fail(Errc::Canceled, "used");  // what was decoded is all that's kept
    }
    for (Case& c : group.cases) {
      nlohmann::json rec = c.rec;
      const auto it = decoded.find(c.style);
      if (it == decoded.end()) {
        rec["error"] = "decompile: " + failed[c.style];
        std::fprintf(out, "%s\n", rec.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
        continue;
      }
      const decomp::DecodedFunction& d = *it->second;
      const decomp::PcodeGraphSource source{*d.tree, d.locals, (*program)->addresses(), decomp::pcode_register_names(**program), name, global_name};
      const auto build = [&](const decomp::PcodeGraphOptions& o) {
        if (c.graph == "dfg") return decomp::pcode_data_flow_graph(source, o);
        if (c.graph == "combined") return decomp::pcode_combined_graph(source, o);
        if (c.graph == "selected") return decomp::pcode_selected_graph(source, o, c.at.value_or(f.entry));
        if (c.graph == "slice") {
          const int v = d.tree->varnode(c.varnode);
          return decomp::pcode_slice_graph(source, o, decomp::pcode_variable_instances(*d.tree, v), !c.backward, "varnode " + std::to_string(c.varnode));
        }
        return decomp::pcode_control_flow_graph(source, o, c.location);
      };
      describe(rec, build(args.improved && args.cases.empty() ? improved : ghidra));
      if (c.graph == "cfg" && !args.cases.empty()) {
        // Geryon's true and false edges, as [source, target, label], for the check against each
        // CBRANCH's destination.
        const decomp::PcodeGraph with = decomp::pcode_control_flow_graph(source, improved, c.location);
        nlohmann::json branches = nlohmann::json::array();
        for (std::size_t e = 0; e < with.graph.edges.size(); ++e) {
          const auto label = with.graph.edges[e].get("Branch");
          if (!label) continue;
          const graph::Edge& ends = with.graph.graph.edge(static_cast<graph::EdgeId>(e));
          branches.push_back({with.graph.vertices[ends.from].id, with.graph.vertices[ends.to].id, std::string(*label)});
        }
        rec["branch_edges"] = std::move(branches);
        // Stepping to this style from the one before it in the pipeline: where each of
        // that one's ops is found here.
        const auto stage = std::ranges::find(kStages, c.style);
        if (stage != std::begin(kStages) && stage != std::end(kStages)) {
          if (const auto before = decoded.find(*(stage - 1)); before != decoded.end()) {
            const decomp::HighTree& from = *before->second->tree;
            const decomp::HighTree& to = *d.tree;
            int exact = 0, nearest = 0, block = 0, lost = 0;
            for (const decomp::HighOp& op : from.ops) {
              const int match = decomp::pcode_matching_op(to, op.address, op.uniq);
              if (match >= 0 && to.ops[static_cast<std::size_t>(match)].uniq == op.uniq) {
                ++exact;
              } else if (match >= 0) {
                ++nearest;
              } else if (decomp::pcode_block_at(to, op.address) >= 0) {
                ++block;
              } else {
                ++lost;
              }
            }
            rec["stage_focus"] = {{"from", *(stage - 1)}, {"exact", exact}, {"nearest", nearest}, {"block", block}, {"lost", lost}};
          }
        }
      }
      std::fprintf(out, "%s\n", rec.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
    }
    std::fflush(out);
  }
  (*pool)->wait();
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
