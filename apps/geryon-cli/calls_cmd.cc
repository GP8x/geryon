// `geryon-cli calls`: the Function Call Trees' children and the Function Call Graph's callers and
// callees, as Ghidra gives them, for tools/oracle/graphs/calltree-check.py.

#include "calls_cmd.hh"

#include <cstdio>
#include <deque>
#include <set>
#include <tuple>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::cli {

namespace {

namespace calls = analysis::calls;
using program::Address;
using program::Function;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

void write(std::FILE* out, const nlohmann::json& rec) { std::fprintf(out, "%s\n", rec.dump().c_str()); }

nlohmann::json entries(const std::vector<const Function*>& functions) {
  nlohmann::json out = nlohmann::json::array();
  for (const Function* f : functions) out.push_back(f->entry.str());
  return out;
}

/// A node as OracleCallTrees.java writes one: its class, its function's entry, its name, its
/// source, whether it's a call and where it goes.
nlohmann::json node(const calls::TreeNode& n) {
  static constexpr const char* kKinds[] = {"in", "out", "ext", "dead"};
  return nlohmann::json::array({kKinds[static_cast<int>(n.kind)], n.function != nullptr ? nlohmann::json(n.function->entry.str()) : nlohmann::json(nullptr),
                                n.name, n.source.str(), n.call, n.target.str()});
}

/// The options asked with, by OracleCallTrees.java's names: Ghidra's defaults (as it means them,
/// Filter Non-calls on), references as well, and every option the other way.
struct Variant {
  const char* name;
  calls::TreeOptions options;
  int depth;
};

}  // namespace

int run_calls(const settings::Store& store, const CallsArgs& args) {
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
  const calls::ListingReader reader(**opened);

  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});

  // The Function Call Graph's sets, of every function.
  const std::vector<const Function*> functions = reader.functions();
  for (const Function* f : functions) {
    write(out, {{"kind", "fcg"},
                {"f", f->entry.str()},
                {"calling", entries(calls::calling_functions(reader, *f))},
                {"called", entries(calls::called_functions(reader, *f))}});
  }

  // The trees from every Nth memory function, each function's children once per direction and
  // options.
  std::vector<const Function*> memory;
  for (const Function* f : functions) {
    if (!f->external) memory.push_back(f);
  }
  const std::size_t stride = std::max<std::size_t>(1, memory.size() / static_cast<std::size_t>(std::max(1, args.max)));
  std::vector<const Function*> roots;
  for (std::size_t i = 0; i < memory.size(); i += stride) roots.push_back(memory[i]);

  calls::TreeOptions references;
  references.filter_non_calls = false;
  calls::TreeOptions others;
  others.filter_non_calls = others.filter_duplicates = false;
  others.filter_thunks = others.show_namespace = true;
  const Variant variants[] = {{"default", {}, args.depth}, {"refs", references, std::min(args.depth, 2)}, {"all", others, std::min(args.depth, 2)}};
  for (const Variant& v : variants) {
    for (const bool incoming : {true, false}) {
      std::set<const Function*> done;
      // Breadth first, a level of nodes at a time: each root's children, then theirs.
      std::vector<const Function*> level = roots;
      for (int d = 0; d < v.depth && !level.empty(); ++d) {
        std::vector<const Function*> next;
        for (const Function* f : level) {
          if (!done.insert(f).second) continue;
          const calls::TreeChildren children = incoming ? calls::incoming_children(reader, *f, v.options) : calls::outgoing_children(reader, *f, v.options);
          nlohmann::json list = nlohmann::json::array();
          for (const calls::TreeNode& n : children.nodes) {
            list.push_back(node(n));
            if (n.expandable() && n.function != nullptr) next.push_back(n.function);
          }
          nlohmann::json rec{{"kind", "tree"}, {"dir", incoming ? "in" : "out"}, {"opts", v.name}, {"f", f->entry.str()}, {"children", list}};
          if (children.ghidra_fails) rec["fails"] = *children.ghidra_fails;
          write(out, rec);
        }
        level = std::move(next);
      }
    }
  }
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
