// `geryon-cli graph`: functions' flow graphs laid out headless.

#include "graph_cmd.hh"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <memory>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <optional>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/graph/arrange.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/graph/export.hh"
#include "geryon/graph/layout.hh"
#include "geryon/graph/nested.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/structure.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/instructions.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

constexpr double kCharWidth = 7.2;  // a 12px monospace font's advance, near enough
constexpr double kLineHeight = 16;
constexpr double kPadding = 4;

struct Built {
  analysis::FlowGraph flow;
  graph::LayoutInput input;
  std::vector<std::vector<std::string>> lines;
  std::vector<std::string> edge_classes, edge_labels, vertex_classes;
};

Built build(listing::ListingModel& model, const analysis::FlowGraph& flow) {
  Built b;
  b.flow = flow;
  b.input.graph = &b.flow.graph;
  if (b.flow.entry != graph::kNoVertex) b.input.roots = {b.flow.entry};
  for (graph::Vertex v = 0; v < b.flow.blocks.size(); ++v) {
    const analysis::CodeBlock& block = b.flow.blocks[v];
    std::vector<std::string> lines;
    std::size_t widest = 0;
    for (std::optional<program::Address> a = block.first; a && *a <= block.last; a = model.next_instruction(*a)) {
      std::string line = a->str() + "  " + model.code_unit_text(*a);
      widest = std::max(widest, line.size());
      lines.push_back(std::move(line));
    }
    b.input.sizes.push_back({static_cast<double>(widest) * kCharWidth + 2 * kPadding, static_cast<double>(lines.size()) * kLineHeight + 2 * kPadding});
    b.lines.push_back(std::move(lines));
    std::string cls;
    if (b.flow.entries[v]) cls += "entry";
    if (b.flow.exits[v]) cls += cls.empty() ? "exit" : " exit";
    b.vertex_classes.push_back(cls);
  }
  for (graph::EdgeId e = 0; e < b.flow.graph.edge_count(); ++e) {
    const analysis::EdgeRole role = analysis::edge_role(b.flow, e);
    graph::LayoutEdge le;
    le.straight = role == analysis::EdgeRole::Fall || role == analysis::EdgeRole::False;
    le.port = role == analysis::EdgeRole::True ? 1 : 0;
    b.input.edges.push_back(le);
    static constexpr const char* kClasses[] = {"fall", "true", "false", "jump", "computed", "call"};
    b.edge_classes.push_back(kClasses[static_cast<int>(role)]);
    b.edge_labels.push_back(role == analysis::EdgeRole::True ? "T" : role == analysis::EdgeRole::False ? "F" : "");
  }
  return b;
}

}  // namespace

int run_graph(const settings::Store& store, const GraphArgs& args) {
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
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  auto opened = listing::ListingModel::open(**program, config);
  if (!opened) return report(opened.error());
  std::unique_ptr<listing::ListingModel> model = std::move(*opened);

  std::vector<const program::Function*> chosen;
  for (const program::Function& f : model->functions().all()) {
    if (f.external || f.body.empty()) continue;
    if (args.all) {
      chosen.push_back(&f);
      continue;
    }
    const std::string name = f.symbol != nullptr ? model->symbols().name(*f.symbol) : std::string();
    for (const std::string& want : args.functions) {
      const bool by_entry = want.starts_with("0x") && f.entry.offset == std::stoull(want, nullptr, 16);
      if (by_entry || want == name || want == f.entry.str()) chosen.push_back(&f);
    }
  }
  if (chosen.empty()) return report(Error{Errc::NotFound, "no function chosen (--function or --all)"});

  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  graph::LayeredOptions options;
  std::optional<graph::Arrangement> arrangement;
  const bool nested = args.layout == "nested-code" || args.format == "nested";
  // The structured layout's switches, each turned on or off after it: structured+regions-sliding.
  bool structured = args.layout.starts_with("structured");
  for (std::size_t at = std::string("structured").size(); structured && at < args.layout.size();) {
    const char sign = args.layout[at];
    const std::size_t end = args.layout.find_first_of("+-", at + 1);
    const std::string name = args.layout.substr(at + 1, end == std::string::npos ? std::string::npos : end - at - 1);
    if ((sign != '+' && sign != '-') || (name != "regions" && name != "sliding")) {
      structured = false;
      break;
    }
    (name == "regions" ? options.regions : options.sliding) = sign == '+';
    at = end == std::string::npos ? args.layout.size() : end;
  }
  if (!structured && args.layout != "nested-code") {
    arrangement = graph::arrangement_by_id(args.layout);
    if (!arrangement) return report(Error{Errc::InvalidArgument, "no layout " + args.layout});
  }
  int failures = 0;
  // Nested Code: the decompiler's structure of each graph, asked for together first.
  std::map<const program::Function*, Result<graph::Structure>> structures;
  if (nested) {
    std::filesystem::path binary;
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
    }
    if (binary.empty()) return report(Error{Errc::NotFound, "the install has no decompile"});
    decomp::DecompilerPool::Options pool_options = decomp::pool_options(store);
    pool_options.binary = binary;
    auto pool = decomp::DecompilerPool::open(*model, std::move(pool_options));
    if (!pool) return report(pool.error());
    const decomp::Ids ids((*program)->profile());
    std::mutex answers;
    for (const program::Function* f : chosen) {
      auto flow = analysis::function_flow_graph(*model, *f);
      if (!flow) continue;
      std::string encoded = decomp::encode_structure_graph(ids, flow->blocks.size(), analysis::structure_edges(*model, *flow));
      (*pool)->submit_task(
          *f, decomp::DecompilerPool::Priority::Batch,
          [encoded = std::move(encoded)](decomp::Decompiler& d, std::chrono::milliseconds timeout) { return d.structure_graph(encoded, timeout); },
          [&](const program::Function& done, Result<decomp::Decompiled> outcome) {
            Result<graph::Structure> structure = fail(Errc::Internal, "no structure");
            if (!outcome) {
              structure = std::unexpected(outcome.error());
            } else if (outcome->status != decomp::Decompiled::Status::Ok) {
              structure = fail(Errc::Internal, outcome->error.empty() ? std::string("the decompiler gave no structure") : outcome->error);
            } else {
              structure = decomp::decode_structure(ids, outcome->output);
            }
            const std::lock_guard<std::mutex> lock(answers);
            structures.insert_or_assign(&done, std::move(structure));
          });
    }
    (*pool)->wait();
  }
  for (const program::Function* f : chosen) {
    auto flow = analysis::function_flow_graph(*model, *f);
    if (!flow) continue;
    if (args.format == "nested") {
      // OracleNestedLayout.java's record: the structure as text, and each block's grid cell.
      nlohmann::json j;
      j["f"] = f->entry.str();
      const auto it = structures.find(f);
      if (it == structures.end() || !it->second) {
        j["error"] = it == structures.end() ? std::string("not structured") : it->second.error().message;
        std::fprintf(out, "%s\n", j.dump().c_str());
        continue;
      }
      graph::LayoutInput unit;
      unit.graph = &flow->graph;
      unit.sizes.assign(flow->graph.size(), graph::Size{100, 20});
      auto laid = graph::nested(unit, it->second.value());
      if (!laid) return report(laid.error());
      nlohmann::json cells = nlohmann::json::array();
      for (const graph::NestedLayout::Cell& cell : laid->cells) cells.push_back({cell.row, cell.column});
      nlohmann::json labels = nlohmann::json::object();
      for (graph::EdgeId e = 0; e < flow->graph.edge_count(); ++e) {
        if (laid->labels[e].empty()) continue;
        const graph::Edge& edge = flow->graph.edge(e);
        labels[std::to_string(edge.from) + ">" + std::to_string(edge.to) + ":" + flow->flows[e].type] = laid->labels[e];
      }
      j["tree"] = graph::to_text(it->second.value());
      j["cells"] = cells;
      j["labels"] = labels;
      std::fprintf(out, "%s\n", j.dump().c_str());
      continue;
    }
    if (args.format == "blocks") {
      // OracleFlowGraph.java's record: blocks in order, their flows and marks, edges as a set.
      nlohmann::json j;
      j["f"] = f->entry.str();
      nlohmann::json blocks = nlohmann::json::array(), flows = nlohmann::json::array(), entries = nlohmann::json::array(), exits = nlohmann::json::array();
      for (graph::Vertex v = 0; v < flow->blocks.size(); ++v) {
        blocks.push_back({flow->blocks[v].first.str(), flow->blocks[v].last.str()});
        flows.push_back(flow->block_flows[v]);
        entries.push_back(static_cast<bool>(flow->entries[v]));
        exits.push_back(static_cast<bool>(flow->exits[v]));
      }
      std::set<std::string> edges;
      for (graph::EdgeId e = 0; e < flow->graph.edge_count(); ++e) {
        const graph::Edge& edge = flow->graph.edge(e);
        edges.insert(std::to_string(edge.from) + ">" + std::to_string(edge.to) + ":" + flow->flows[e].type);
      }
      j["blocks"] = blocks;
      j["flows"] = flows;
      j["entries"] = entries;
      j["exits"] = exits;
      j["edges"] = edges;
      std::fprintf(out, "%s\n", j.dump().c_str());
      continue;
    }
    Built b = build(*model, *flow);
    Result<graph::Layout> layout = fail(Errc::Internal, "not laid out");
    double best = 1e300;
    for (int i = 0; i < std::max(1, args.repeat); ++i) {
      const auto start = std::chrono::steady_clock::now();
      if (nested) {
        const auto it = structures.find(f);
        if (it == structures.end() || !it->second) {
          layout = it == structures.end() ? fail(Errc::NotFound, "not structured") : std::unexpected(it->second.error());
        } else if (auto laid = graph::nested(b.input, it->second.value())) {
          layout = std::move(laid->layout);
        } else {
          layout = std::unexpected(laid.error());
        }
      } else {
        layout = arrangement ? graph::arrange(b.input, *arrangement) : graph::layered(b.input, options);
      }
      best = std::min(best, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count());
    }
    if (!layout) {
      ++failures;
      std::fprintf(stderr, "%s: %s\n", f->entry.str().c_str(), layout.error().to_string().c_str());
      continue;
    }
    if (const auto format = graph::format_by_id(args.format)) {
      // The flow graph as an attributed graph: Ghidra's Code Flow graph's attributes.
      graph::AttributedGraph a;
      a.name = f->symbol != nullptr ? model->symbols().name(*f->symbol) : f->entry.str();
      a.type = "Code Flow Graph";
      for (graph::Vertex v = 0; v < b.flow.blocks.size(); ++v) {
        const graph::Vertex added = a.add_vertex(b.flow.blocks[v].first.str(), b.flow.blocks[v].first.str());
        std::string code;
        for (const std::string& line : b.lines[v]) code += (code.empty() ? "" : "\n") + line;
        a.vertices[added].set("VertexType", b.flow.entries[v] ? "Entry" : b.flow.exits[v] ? "Exit" : "Body");
        a.vertices[added].set("Code", code);
      }
      for (graph::EdgeId e = 0; e < b.flow.graph.edge_count(); ++e) {
        const graph::Edge& edge = b.flow.graph.edge(e);
        const graph::EdgeId added = a.add_edge(edge.from, edge.to);
        a.edges[added].set("EdgeType", b.flow.flows[e].type);
      }
      std::fputs(graph::write(a, *format, &*layout, &b.input.sizes).c_str(), out);
      continue;
    }
    if (args.format == "svg") {
      graph::Drawing d;
      d.graph = &b.flow.graph;
      d.layout = &*layout;
      d.sizes = b.input.sizes;
      d.lines = b.lines;
      d.vertex_classes = b.vertex_classes;
      d.edge_classes = b.edge_classes;
      d.edge_labels = b.edge_labels;
      d.line_height = kLineHeight;
      d.padding = kPadding;
      d.title = f->symbol != nullptr ? model->symbols().name(*f->symbol) : f->entry.str();
      std::fputs(graph::to_svg(d).c_str(), out);
      continue;
    }
    const graph::LayoutQuality q = graph::measure(b.input, *layout);
    nlohmann::json j;
    j["function"] = f->symbol != nullptr ? model->symbols().name(*f->symbol) : std::string();
    j["entry"] = f->entry.str();
    j["blocks"] = b.flow.graph.size();
    j["edges"] = b.flow.graph.edge_count();
    j["dummies"] = layout->dummies;
    j["ms"] = std::round(best * 1000) / 1000;
    j["crossings"] = q.crossings;
    j["bends"] = q.bends;
    j["through"] = q.edges_through_vertices;
    j["overlaps"] = q.overlapping_vertices;
    j["area"] = q.area;
    std::fprintf(out, "%s\n", j.dump().c_str());
  }
  if (out != stdout) std::fclose(out);
  return failures == 0 ? 0 : 1;
}

}  // namespace geryon::cli
