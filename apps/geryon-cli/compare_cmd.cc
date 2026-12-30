#include "compare_cmd.hh"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <memory>
#include <set>
#include <sstream>

#include "dump_cmd.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compare/apply.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/compare/graph_diff.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/versions.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/graph/export.hh"
#include "geryon/graph/layout.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

Result<ComparedProgram> open_compared(const settings::Store& store, const std::string& target, const std::string& path, const lang::LanguageRegistry& languages,
                                      const compat::Profile& profile, const program::GuidNames& guids, const ProgramState& state) {
  Result<std::unique_ptr<db::Database>> database = std::unexpected(Error{Errc::NotFound, "no database"});
  std::string name;
  if (state.version >= 0 || state.backup >= 0) {
    // A version or a backup: of the project's file at `path`.
    auto locator = project::Locator::from_path(target);
    if (!locator) return std::unexpected(locator.error());
    auto opened = project::Project::open(*locator);
    if (!opened) return std::unexpected(opened.error());
    const auto file = (*opened)->real_file(path);
    if (!file) return fail(Errc::NotFound, "no file " + path + " in " + target);
    name = file->name;
    if (state.version >= 0) {
      const auto [folder, item_name] = project::split_path(file->path);
      auto item = (*opened)->file_system("versioned")->item(folder, item_name);
      if (!item) return fail(Errc::NotFound, path + " isn't under version control");
      auto version = db::open_version(item->data_dir, state.version);
      if (!version) return std::unexpected(version.error());
      database = db::Database::open(std::move(*version));
    } else {
      const std::filesystem::path kept = (*opened)->backup_dir(*file) / ("db." + std::to_string(state.backup) + ".gbf");
      std::error_code ec;
      if (!std::filesystem::exists(kept, ec)) return fail(Errc::NotFound, "no backup " + std::to_string(state.backup) + " of " + path + " in " + target);
      database = db::Database::open(kept);
    }
  } else {
    DumpArgs where_args;
    where_args.target = target;
    where_args.program = path;
    auto where = locate_program(where_args);
    if (!where) return std::unexpected(where.error());
    name = where->second;
    database = db::Database::open(where->first, db::unpack_options(store));
  }
  if (!database) return std::unexpected(database.error());
  auto program = program::Program::open(std::move(*database), name, languages, profile);
  if (!program) return std::unexpected(program.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &guids;
  auto model = listing::ListingModel::open(**program, std::move(config));
  if (!model) return std::unexpected(model.error());
  return ComparedProgram{std::move(*program), std::move(*model)};
}

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

/// A program with its listing, and decompilers, opened when wanted.
struct Opened : ComparedProgram {
  std::unique_ptr<decomp::DecompilerPool> pool;
};

/// A function decompiled with its syntax tree, and read.
Result<decomp::DecodedFunction> decompile(Opened& o, const program::Function& f, const decomp::Ids& ids) { return decompile_function(*o.pool, *o.program, f, ids); }

std::string op_id(const decomp::HighTree& t, int i) {
  const decomp::HighOp& op = t.ops[static_cast<std::size_t>(i)];
  return "o:" + op.address.str() + ":" + std::to_string(op.uniq);
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  for (const char c : text) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof buf, "\\u%04x", c);
      out += buf;
    } else {
      out += c;
    }
  }
  return out + "\"";
}

std::string varnode_id(const decomp::HighTree& t, int i) { return "v:" + std::to_string(t.varnodes[static_cast<std::size_t>(i)].unique); }

Result<Opened> open(const settings::Store& store, const std::string& target, const std::string& path, const lang::LanguageRegistry& languages,
                    const compat::Profile& profile, const program::GuidNames& guids) {
  auto opened = open_compared(store, target, path, languages, profile, guids);
  if (!opened) return std::unexpected(opened.error());
  return Opened{std::move(*opened)};
}

constexpr const char* kGraphStatus[] = {"identical", "changed", "only_a", "only_b"};

/// An address as part of a file name: its space and offset, nothing a path can't hold.
std::string file_part(program::Address a) {
  std::string out = a.str();
  for (char& c : out) {
    if (c == ':' || c == '/' || c == '\\') c = '-';
  }
  return out;
}

/// The CFG diff's union as a JSON line: its blocks by where each side's starts, their
/// status, its edges by block index, and the folds.
std::string graph_json(const compare::GraphDiff& d, program::Address a, program::Address b) {
  std::string text = "{\"a\":\"" + a.str() + "\",\"b\":\"" + b.str() + "\",\"identical\":" + std::to_string(d.identical) + ",\"changed\":" +
                     std::to_string(d.changed) + ",\"only_a\":" + std::to_string(d.only_a) + ",\"only_b\":" + std::to_string(d.only_b) + ",\"blocks\":[";
  for (std::size_t i = 0; i < d.blocks.size(); ++i) {
    const compare::GraphDiff::Block& block = d.blocks[i];
    text += std::string(i ? "," : "") + "{\"a\":" + (block.a != graph::kNoVertex ? "\"" + d.a.blocks[block.a].first.str() + "\"" : std::string("null")) +
            ",\"b\":" + (block.b != graph::kNoVertex ? "\"" + d.b.blocks[block.b].first.str() + "\"" : std::string("null")) + ",\"status\":\"" +
            kGraphStatus[static_cast<int>(block.status)] + "\"" + (block.structural ? ",\"structural\":true" : "") + "}";
  }
  text += "],\"edges\":[";
  for (graph::EdgeId e = 0; e < d.edges.size(); ++e) {
    const graph::Edge& edge = d.graph.edge(e);
    text += std::string(e ? "," : "") + "[" + std::to_string(edge.from) + "," + std::to_string(edge.to) + ",\"" + kGraphStatus[static_cast<int>(d.edges[e].status)] + "\"]";
  }
  text += "],\"folds\":[";
  for (std::size_t f = 0; f < d.folds.size(); ++f) {
    text += std::string(f ? "," : "") + "{\"blocks\":[";
    for (std::size_t i = 0; i < d.folds[f].blocks.size(); ++i) text += (i ? "," : "") + std::to_string(d.folds[f].blocks[i]);
    text += "],\"instructions\":" + std::to_string(d.folds[f].instructions) + "}";
  }
  text += "]}\n";
  return text;
}

/// The union drawn, identical regions folded: each block a box of its unified diff's lines,
/// classed by its status for the stylesheet; each fold one box.
Result<void> write_graph_svg(const compare::GraphDiff& d, listing::ListingModel& a, listing::ListingModel& b, const std::filesystem::path& file) {
  constexpr double kCharWidth = 7.2, kLineHeight = 16, kPadding = 4;
  static constexpr const char* kClasses[] = {"identical", "changed", "only-a", "only-b"};
  const compare::FoldedGraph drawn = compare::folded(d);
  graph::LayoutInput input;
  input.graph = &drawn.graph;
  if (drawn.entry != graph::kNoVertex) input.roots = {drawn.entry};
  graph::Drawing out;
  for (graph::Vertex v = 0; v < drawn.graph.size(); ++v) {
    std::vector<std::string> lines;
    std::string cls;
    if (drawn.fold[v] >= 0) {
      const compare::GraphDiff::Fold& f = d.folds[static_cast<std::size_t>(drawn.fold[v])];
      lines.push_back("... " + std::to_string(f.blocks.size()) + " identical blocks, " + std::to_string(f.instructions) + " instructions");
      cls = "folded";
    } else {
      const graph::Vertex u = drawn.members[v].front();
      for (const compare::UnifiedLine& line : compare::unified_lines(d, u)) {
        listing::ListingModel& side = line.a_side ? a : b;
        lines.push_back(std::string(1, line.mark) + " " + line.at.str() + "  " + side.code_unit_text(line.at));
      }
      cls = kClasses[static_cast<int>(d.blocks[u].status)];
    }
    if (v == drawn.entry) cls += " entry";
    std::size_t widest = 0;
    for (const std::string& line : lines) widest = std::max(widest, line.size());
    input.sizes.push_back({static_cast<double>(widest) * kCharWidth + 2 * kPadding, static_cast<double>(std::max<std::size_t>(lines.size(), 1)) * kLineHeight + 2 * kPadding});
    out.lines.push_back(std::move(lines));
    out.vertex_classes.push_back(cls);
  }
  for (graph::EdgeId e = 0; e < drawn.edges.size(); ++e) {
    const compare::GraphDiff::Edge& edge = d.edges[drawn.edges[e]];
    const analysis::EdgeRole role = edge.a != graph::kNoEdge ? analysis::edge_role(d.a, edge.a) : analysis::edge_role(d.b, edge.b);
    graph::LayoutEdge le;
    le.straight = role == analysis::EdgeRole::Fall || role == analysis::EdgeRole::False;
    le.port = role == analysis::EdgeRole::True ? 1 : 0;
    input.edges.push_back(le);
    out.edge_classes.push_back(kClasses[static_cast<int>(edge.status)]);
    out.edge_labels.push_back(role == analysis::EdgeRole::True ? "T" : role == analysis::EdgeRole::False ? "F" : "");
  }
  auto layout = graph::layered(input);
  if (!layout) return std::unexpected(layout.error());
  out.graph = &drawn.graph;
  out.layout = &*layout;
  out.sizes = input.sizes;
  out.line_height = kLineHeight;
  out.padding = kPadding;
  // The compare.* tokens' fallbacks (the AI diff's colors), for a drawing with no theme.
  out.stylesheet =
      ".vertex.only-a rect{fill:#f8d7d6}\n.vertex.only-b rect{fill:#d5f0d9}\n.vertex.changed rect{fill:#fbefd0}\n.vertex.folded rect{fill:#e8e8e8;stroke-dasharray:4 2}\n"
      ".edge.only-a{stroke:#c0392b}\n.edge.only-b{stroke:#1e8449}\n.edge.changed{stroke:#b9770e}\n";
  out.title = "CFG diff " + d.a.blocks.front().first.str() + " / " + d.b.blocks.front().first.str();
  std::FILE* f = std::fopen(file.c_str(), "w");
  if (f == nullptr) return fail(Errc::Io, "can't write " + file.string());
  std::fputs(graph::to_svg(out).c_str(), f);
  std::fclose(f);
  return {};
}

}  // namespace

Result<std::unique_ptr<decomp::DecompilerPool>> open_decompiler(const settings::Store& store, const ghidra_env::Install& install, listing::ListingModel& model) {
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(install, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return fail(Errc::NotFound, "the install has no decompile");
  decomp::DecompilerPool::Options options = decomp::pool_options(store);
  options.binary = binary;
  options.processes = 1;
  options.syntax_tree = true;
  return decomp::DecompilerPool::open(model, std::move(options));
}

Result<decomp::DecodedFunction> decompile_function(decomp::DecompilerPool& pool, const program::Program& program, const program::Function& f, const decomp::Ids& ids) {
  std::promise<Result<decomp::Decompiled>> promise;
  auto future = promise.get_future();
  pool.submit(f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { promise.set_value(std::move(done)); });
  Result<decomp::Decompiled> done = future.get();
  if (!done) return std::unexpected(done.error());
  if (done->status != decomp::Decompiled::Status::Ok) return fail(Errc::Unsupported, done->error.empty() ? std::string("the decompiler gave no C") : done->error);
  return decomp::decode_function(ids, program.addresses(), done->output);
}

int run_compare(const settings::Store& store, const CompareArgs& args) {
  if (args.action != "correlate" && args.action != "pin" && args.action != "diff" && args.action != "variables" && args.action != "graph") {
    return report(Error{Errc::InvalidArgument, "compare takes: correlate, pin, diff, variables, graph"});
  }
  compare::DiffOptions listing_options;
  listing_options.ignore_bytes = args.ignore_bytes;
  listing_options.ignore_constants = args.ignore_constants;
  listing_options.ignore_registers = args.ignore_registers;
  if (!args.svg.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(args.svg, ec);
    if (ec) return report(Error{Errc::Io, "can't make " + args.svg + ": " + ec.message()});
  }
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto a = open(store, args.target, args.a, *languages, *install.selected->profile, *guids);
  if (!a) return report(a.error());
  auto b = open(store, args.b_target.empty() ? args.target : args.b_target, args.b, *languages, *install.selected->profile, *guids);
  if (!b) return report(b.error());
  const bool pinning = args.action == "pin" || args.action == "variables";
  if (pinning) {
    for (Opened* o : {&*a, &*b}) {
      auto pool = open_decompiler(store, *install.selected, *o->model);
      if (!pool) return report(pool.error());
      o->pool = std::move(*pool);
    }
  }
  const decomp::Ids ids(*install.selected->profile);
  std::ifstream pairs(args.pairs);
  if (!pairs) return report(Error{Errc::NotFound, "can't read " + args.pairs});
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  int failures = 0;
  for (std::string line; std::getline(pairs, line);) {
    std::istringstream words(line);
    std::string at_a, at_b;
    if (!(words >> at_a >> at_b)) continue;
    // The dump's form, "<space>:<hex>", a segmented space's flat offset too.
    const auto ea = changeset::parse_address(*a->program, at_a);
    const auto eb = changeset::parse_address(*b->program, at_b);
    const program::Function* fa = ea ? a->model->function_at(*ea) : nullptr;
    const program::Function* fb = eb ? b->model->function_at(*eb) : nullptr;
    if (fa == nullptr || fb == nullptr) {
      std::fprintf(stderr, "no function at %s or %s\n", at_a.c_str(), at_b.c_str());
      ++failures;
      continue;
    }
    if (pinning) {
      auto da = decompile(*a, *fa, ids);
      auto db = decompile(*b, *fb, ids);
      if (!da || !db || !da->tree || !db->tree) {
        std::fprintf(stderr, "%s %s: %s\n", at_a.c_str(), at_b.c_str(), (!da ? da.error().message : !db ? db.error().message : std::string("no syntax tree")).c_str());
        ++failures;
        continue;
      }
      compare::PinOptions options;
      options.size_collapse = a->program->language().size != b->program->language().size;
      const compare::PinSide left{&*da->tree, a->program->pointer_size(), a->program->addresses().variable_space()};
      const compare::PinSide right{&*db->tree, b->program->pointer_size(), b->program->addresses().variable_space()};
      auto pinned = compare::pin(left, right, options);
      if (!pinned) {
        ++failures;
        continue;
      }
      if (args.action == "variables") {
        // Each side's variables as the applies see them (compare::variable_at over every token),
        // their types as high_apply names them, and the pairs Pinning matched.
        const auto listed = [](const decomp::DecodedFunction& d, std::vector<compare::VariableRef>& vars, const listing::ListingModel& model) {
          std::map<std::string, std::size_t> seen;
          for (const decomp::CLine& l : d.lines) {
            for (const decomp::CToken& t : l.tokens) {
              auto v = compare::variable_at(d, t, model);
              if (!v) continue;
              const std::string key = v->is_global() ? "g" + v->global->str() : "s" + std::to_string(v->symbol);
              if (seen.emplace(key, vars.size()).second) vars.push_back(*v);
            }
          }
          return seen;
        };
        std::vector<compare::VariableRef> va, vb;
        const auto ka = listed(*da, va, *a->model);
        const auto kb = listed(*db, vb, *b->model);
        const auto key_of = [](const decomp::DecodedFunction& d, int varnode) -> std::string {
          const int high = d.tree->varnodes[static_cast<std::size_t>(varnode)].high;
          if (high < 0) return {};
          const decomp::HighVariable& v = d.tree->variables[static_cast<std::size_t>(high)];
          if (v.kind == decomp::HighVariable::Kind::Global) {
            for (const int k : v.instances) {
              const decomp::HighVarnode& at = d.tree->varnodes[static_cast<std::size_t>(k)];
              if (at.space != nullptr && at.space->is_memory()) return "g" + program::Address{at.space, at.offset - static_cast<std::uint64_t>(std::max(v.offset, 0))}.str();
            }
            return {};
          }
          return v.symbol != 0 ? "s" + std::to_string(v.symbol) : std::string();
        };
        std::set<std::pair<std::size_t, std::size_t>> matched;
        for (const auto& [l, r] : pinned->varnodes) {
          const auto x = ka.find(key_of(*da, l));
          const auto y = kb.find(key_of(*db, r));
          if (x != ka.end() && y != kb.end()) matched.emplace(x->second, y->second);
        }
        const auto vars_text = [](const Opened& o, const std::vector<compare::VariableRef>& vars) {
          std::string text = "[";
          for (std::size_t i = 0; i < vars.size(); ++i) {
            const compare::VariableRef& v = vars[i];
            const std::string type = !v.data_type.empty() ? v.data_type
                                     : v.type != nullptr ? edit::high_type_path(o.program->profile(), o.model->types(), decomp::java_output(*o.program), *v.type)
                                                         : std::string();
            text += std::string(i ? "," : "") + "{\"name\":" + json_string(v.name) + ",\"type\":" + json_string(type) + ",\"global\":" +
                    (v.is_global() ? json_string(v.global->str()) : std::string("null")) + "}";
          }
          return text + "]";
        };
        std::string text = "{\"a\":\"" + fa->entry.str() + "\",\"b\":\"" + fb->entry.str() + "\",\"a_vars\":" + vars_text(*a, va) + ",\"b_vars\":" + vars_text(*b, vb) + ",\"pins\":[";
        bool first = true;
        for (const auto& [x, y] : matched) {
          text += std::string(first ? "" : ",") + "[" + std::to_string(x) + "," + std::to_string(y) + "]";
          first = false;
        }
        text += "]}\n";
        std::fputs(text.c_str(), out);
        continue;
      }
      std::vector<std::string> pins;
      for (const auto& [l, r] : pinned->ops) pins.push_back("[\"" + op_id(*da->tree, l) + "\",\"" + op_id(*db->tree, r) + "\"]");
      for (const auto& [l, r] : pinned->varnodes) pins.push_back("[\"" + varnode_id(*da->tree, l) + "\",\"" + varnode_id(*db->tree, r) + "\"]");
      std::ranges::sort(pins);
      std::string text = "{\"a\":\"" + fa->entry.str() + "\",\"b\":\"" + fb->entry.str() + "\",\"pins\":[";
      for (std::size_t i = 0; i < pins.size(); ++i) text += (i ? "," : "") + pins[i];
      text += "]}\n";
      std::fputs(text.c_str(), out);
      continue;
    }
    if (args.action == "graph") {
      compare::GraphDiffOptions options;
      options.listing = listing_options;
      options.structural_match = !args.no_structural;
      options.fold_min_blocks = args.fold_min;
      auto d = compare::diff_graphs({a->model.get(), fa}, {b->model.get(), fb}, options);
      if (!d) {
        std::fprintf(stderr, "%s %s: %s\n", at_a.c_str(), at_b.c_str(), d.error().message.c_str());
        ++failures;
        continue;
      }
      std::fputs(graph_json(*d, fa->entry, fb->entry).c_str(), out);
      if (!args.svg.empty()) {
        const std::filesystem::path file = std::filesystem::path(args.svg) / (file_part(fa->entry) + "_" + file_part(fb->entry) + ".svg");
        if (auto written = write_graph_svg(*d, *a->model, *b->model, file); !written) {
          std::fprintf(stderr, "%s %s: %s\n", at_a.c_str(), at_b.c_str(), written.error().message.c_str());
          ++failures;
        }
      }
      continue;
    }
    if (args.action == "diff") {
      auto d = compare::diff_functions({a->model.get(), fa}, {b->model.get(), fb}, listing_options);
      if (!d) {
        std::fprintf(stderr, "%s %s: %s\n", at_a.c_str(), at_b.c_str(), d.error().message.c_str());
        ++failures;
        continue;
      }
      static constexpr const char* kStatus[] = {"same", "changed", "only_a", "only_b"};
      char similarity[32];
      std::snprintf(similarity, sizeof similarity, "%.4f", d->similarity());
      std::string text = "{\"a\":\"" + fa->entry.str() + "\",\"b\":\"" + fb->entry.str() + "\",\"similarity\":" + similarity + ",\"same\":" +
                         std::to_string(d->same) + ",\"changed\":" + std::to_string(d->changed) + ",\"only_a\":" + std::to_string(d->only_a) +
                         ",\"only_b\":" + std::to_string(d->only_b) + ",\"rows\":[";
      for (std::size_t i = 0; i < d->rows.size(); ++i) {
        const compare::DiffRow& r = d->rows[i];
        text += std::string(i ? "," : "") + "[" + (r.a ? "\"" + r.a->str() + "\"" : "null") + "," + (r.b ? "\"" + r.b->str() + "\"" : "null") + ",\"" +
                kStatus[static_cast<int>(r.status)] + "\"" + (r.bytes_differ ? ",\"bytes\"" : "") + "]";
      }
      text += "]}\n";
      std::fputs(text.c_str(), out);
      continue;
    }
    auto c = compare::correlate({a->model.get(), fa}, {b->model.get(), fb});
    if (!c) {
      std::fprintf(stderr, "%s %s: %s\n", at_a.c_str(), at_b.c_str(), c.error().message.c_str());
      ++failures;
      continue;
    }
    std::string text = "{\"a\":\"" + fa->entry.str() + "\",\"b\":\"" + fb->entry.str() + "\",\"total_a\":" + std::to_string(c->total_a) +
                       ",\"total_b\":" + std::to_string(c->total_b) + ",\"pairs\":[";
    bool first = true;
    for (const auto& [x, y] : c->a_to_b) {
      text += (first ? "[\"" : ",[\"") + x.str() + "\",\"" + y.str() + "\"]";
      first = false;
    }
    text += "]}\n";
    std::fputs(text.c_str(), out);
  }
  if (out != stdout) std::fclose(out);
  return failures == 0 ? 0 : 1;
}

}  // namespace geryon::cli
