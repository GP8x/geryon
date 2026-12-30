// Comparison's scripting: fn.compare(other), a FunctionComparison of two functions of
// one program or two, as the Compare tab compares them, and what it applies, through the program's
// view as every write goes.

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/tuple.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/compare/apply.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/compare/graph_diff.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

constexpr const char* kRowStatus[] = {"same", "changed", "only_a", "only_b"};
constexpr const char* kBlockStatus[] = {"identical", "changed", "only_a", "only_b"};
constexpr const char* kRoles[] = {"fall", "true", "false", "jump", "computed", "call"};

/// fn.compare(other): what the comparison found, made once, and the two functions.
struct PyFunctionComparison {
  PyFunction a, b;
  compare::GraphDiffOptions options;
  std::shared_ptr<const compare::GraphDiff> diff;
};

[[nodiscard]] const program::Function& function_now(const PyFunction& f) {
  const program::Function* function = f.view->live().functions().find(f.id);
  if (function == nullptr || function->symbol == nullptr) raise_error("NotFound", "the function is gone");
  return *function;
}

[[nodiscard]] nb::object address_or_none(const ViewPtr& view, const std::optional<program::Address>& a) {
  return a ? nb::cast(PyAddress{view, *a}) : nb::none();
}

/// The other side's name for an item's `from`: none where both are of one program; its path in a
/// project both are of; else the path with its project's, "<.gpr>::<path>", which Host::model_of reads.
[[nodiscard]] std::string from_name(const PyFunctionComparison& c) {
  if (c.a.view == c.b.view) return {};
  if (c.a.view->project == c.b.view->project || c.b.view->project == nullptr) return c.b.view->path;
  return c.b.view->project->marker.string() + "::" + c.b.view->path;
}

[[nodiscard]] std::string block_start(const compare::GraphDiff& d, const compare::GraphDiff::Block& block) {
  return block.a != graph::kNoVertex ? d.a.blocks[block.a].first.str() : d.b.blocks[block.b].first.str();
}

/// The C of both, a line each without its indent, as a unified diff.
[[nodiscard]] std::string c_diff(const PyFunctionComparison& c) {
  const auto lines_of = [](const decomp::DecodedFunction& d) {
    std::vector<std::string> out;
    for (const decomp::CLine& line : d.lines) {
      std::string text;
      for (const decomp::CToken& t : line.tokens) text += t.text;
      const std::size_t first = text.find_first_not_of(" \t");
      out.push_back(first == std::string::npos ? std::string() : text.substr(first));
    }
    return out;
  };
  const std::shared_ptr<const decomp::DecodedFunction> da = decoded_function(c.a), db = decoded_function(c.b);
  std::string out;
  for (const decomp::DiffLine& line : decomp::diff_lines(lines_of(*da), lines_of(*db))) {
    out += line.kind == decomp::DiffLine::Kind::Same ? "  " : line.kind == decomp::DiffLine::Kind::Removed ? "- " : "+ ";
    out += line.text;
    out += '\n';
  }
  return out;
}

/// The union graph as gy.graph.Graph: a vertex a block (both sides' or one's), an edge an edge.
[[nodiscard]] nb::object as_graph(const PyFunctionComparison& c) {
  const compare::GraphDiff& d = *c.diff;
  graph::AttributedGraph g;
  g.name = c.a.view->live().symbols().name(*function_now(c.a).symbol) + " / " + c.b.view->live().symbols().name(*function_now(c.b).symbol);
  g.type = "CFG Diff";
  listing::ListingModel& ma = c.a.view->live();
  listing::ListingModel& mb = c.b.view->live();
  for (graph::Vertex v = 0; v < d.blocks.size(); ++v) {
    const compare::GraphDiff::Block& block = d.blocks[v];
    std::string id = (block.a != graph::kNoVertex ? "A:" + d.a.blocks[block.a].first.str() : std::string()) +
                     (block.a != graph::kNoVertex && block.b != graph::kNoVertex ? "|" : "") + (block.b != graph::kNoVertex ? "B:" + d.b.blocks[block.b].first.str() : std::string());
    const graph::Vertex added = g.add_vertex(id, block_start(d, block));
    g.vertices[added].set("Status", kBlockStatus[static_cast<int>(block.status)]);
    if (block.a != graph::kNoVertex) g.vertices[added].set("A", d.a.blocks[block.a].first.str());
    if (block.b != graph::kNoVertex) g.vertices[added].set("B", d.b.blocks[block.b].first.str());
    if (block.structural) g.vertices[added].set("Structural", "true");
    std::string code;
    for (const compare::UnifiedLine& line : compare::unified_lines(d, v)) {
      code += std::string(1, line.mark) + " " + line.at.str() + "  " + (line.a_side ? ma : mb).code_unit_text(line.at) + "\n";
    }
    if (!code.empty()) code.pop_back();
    g.vertices[added].set("Code", code);
  }
  for (graph::EdgeId e = 0; e < d.edges.size(); ++e) {
    const graph::Edge& edge = d.graph.edge(e);
    const graph::EdgeId added = g.add_edge(edge.from, edge.to);
    const compare::GraphDiff::Edge& about = d.edges[e];
    g.edges[added].set("Status", kBlockStatus[static_cast<int>(about.status)]);
    const analysis::EdgeRole role = about.a != graph::kNoEdge ? analysis::edge_role(d.a, about.a) : analysis::edge_role(d.b, about.b);
    g.edges[added].set("EdgeType", kRoles[static_cast<int>(role)]);
  }
  return native_graph(std::move(g), d.entry != graph::kNoVertex ? std::optional(d.entry) : std::nullopt, "", c.a.view->path);
}

/// What apply(…) writes into `a` from `b`, each item through a's view: one step of the run.
void apply(const PyFunctionComparison& c, bool name, const std::optional<std::string>& signature, nb::handle comments, bool labels, bool tags, nb::handle variables) {
  if (signature && *signature != "skeleton" && *signature != "full") throw nb::value_error("signature is \"skeleton\" or \"full\"");
  const program::Function& fa = function_now(c.a);
  const program::Function& fb = function_now(c.b);
  std::shared_ptr<const decomp::DecodedFunction> da, db;
  const bool want_variables = !variables.is_none() && !(nb::isinstance<nb::bool_>(variables) && !nb::cast<bool>(variables));
  bool skeleton_variables = false;
  if (want_variables) {
    if (nb::isinstance<nb::str>(variables)) {
      if (nb::cast<std::string>(variables) != "skeleton") throw nb::value_error("variables is True, False or \"skeleton\"");
      skeleton_variables = true;
    }
    da = decoded_function(c.a);
    db = decoded_function(c.b);
  }
  const compare::ApplySide to{&c.a.view->live(), &fa, da.get(), {}};
  const compare::ApplySide from{&c.b.view->live(), &fb, db.get(), from_name(c)};
  std::vector<changeset::Item> items;
  const auto add = [&](std::vector<changeset::Item> more) {
    for (changeset::Item& i : more) items.push_back(std::move(i));
  };
  // The other side's instructions to this side's: B's to A's.
  const std::map<program::Address, program::Address>& matched = c.diff->rows.correlation.b_to_a;
  if (want_variables) {
    if (!da->tree || !db->tree) raise_error("DecompileError", "a decompile has no syntax tree to match variables in");
    const program::Program& pa = c.a.view->live().program();
    const program::Program& pb = c.b.view->live().program();
    auto pinned = compare::pin({&*da->tree, pa.pointer_size(), pa.addresses().variable_space()}, {&*db->tree, pb.pointer_size(), pb.addresses().variable_space()});
    if (!pinned) raise(pinned.error());
    std::map<int, int> b_to_a;
    for (const auto& [x, y] : pinned->varnodes) b_to_a.emplace(y, x);
    add(compare::apply_all_variables(to, from, b_to_a, skeleton_variables));
  }
  if (!comments.is_none() && !(nb::isinstance<nb::bool_>(comments) && !nb::cast<bool>(comments))) {
    static constexpr const char* kKinds[] = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
    std::vector<int> kinds;
    if (nb::isinstance<nb::bool_>(comments)) {
      kinds = {0, 1, 2, 3, 4};
    } else {
      for (nb::handle k : comments) {
        const std::string kind = nb::cast<std::string>(k);
        int found = -1;
        for (int i = 0; i < 5; ++i) {
          if (kind == kKinds[i]) found = i;
        }
        if (found < 0) throw nb::value_error(("a comment kind is EOL, PRE, POST, PLATE or REPEATABLE, not " + kind).c_str());
        kinds.push_back(found);
      }
    }
    add(compare::apply_comments(to, from, matched, kinds, false));
  }
  if (labels) add(compare::apply_labels(to, from, matched));
  if (tags) add(compare::apply_tags(to, from));
  if (signature) items.push_back(compare::apply_signature(to, from, *signature == "skeleton"));
  if (name) items.push_back(compare::apply_name(to, from));
  for (changeset::Item& item : items) (void)c.a.view->write(std::move(item));
}

}  // namespace

nb::object function_compare(const PyFunction& a, const PyFunction& b, bool ignore_bytes, bool ignore_constants, bool ignore_registers, bool structural, int fold_min_blocks) {
  PyFunctionComparison out{a, b, {}, nullptr};
  out.options.listing.ignore_bytes = ignore_bytes;
  out.options.listing.ignore_constants = ignore_constants;
  out.options.listing.ignore_registers = ignore_registers;
  out.options.structural_match = structural;
  out.options.fold_min_blocks = std::max(0, fold_min_blocks);
  auto d = compare::diff_graphs({&a.view->live(), &function_now(a)}, {&b.view->live(), &function_now(b)}, out.options);
  if (!d) raise(d.error());
  out.diff = std::make_shared<const compare::GraphDiff>(std::move(*d));
  return nb::cast(std::move(out));
}

void bind_compare(nb::module_& m) {
  nb::class_<PyFunctionComparison>(m, "FunctionComparison",
                                   "Two functions compared, of one program or two, as the Compare tab compares them: their\n"
                                   "instructions matched by Ghidra's correlation and their blocks as the CFG diff matches them.\n"
                                   "``fn.compare(other)`` makes one; what it found is as the programs were then.\n\n"
                                   "    >>> c = new.functions[\"parse\"].compare(old.functions[\"parse\"])\n"
                                   "    >>> c.similarity, c.changed")
      .def_prop_ro("a", [](const PyFunctionComparison& c) { return c.a; }, "The function ``compare`` was called on: what ``apply`` writes into.")
      .def_prop_ro("b", [](const PyFunctionComparison& c) { return c.b; }, "The other function.")
      .def_prop_ro("similarity", [](const PyFunctionComparison& c) { return c.diff->rows.similarity(); }, "Matched instructions over all of both functions', 0 to 1.")
      .def_prop_ro("same", [](const PyFunctionComparison& c) { return c.diff->rows.same; }, "Matched instructions that are the same.")
      .def_prop_ro("changed", [](const PyFunctionComparison& c) { return c.diff->rows.changed; }, "Matched instructions that differ.")
      .def_prop_ro("only_a", [](const PyFunctionComparison& c) { return c.diff->rows.only_a; }, "Instructions of ``a`` with no partner.")
      .def_prop_ro("only_b", [](const PyFunctionComparison& c) { return c.diff->rows.only_b; }, "Instructions of ``b`` with no partner.")
      .def_prop_ro(
          "pairs",
          [](const PyFunctionComparison& c) {
            std::vector<std::tuple<PyAddress, PyAddress>> out;
            for (const auto& [x, y] : c.diff->rows.correlation.a_to_b) out.emplace_back(PyAddress{c.a.view, x}, PyAddress{c.b.view, y});
            return out;
          },
          "The matched instructions: ``(a's address, b's address)``, in a's order.")
      .def_prop_ro(
          "rows",
          [](const PyFunctionComparison& c) {
            nb::list out;
            for (const compare::DiffRow& r : c.diff->rows.rows) {
              out.append(nb::make_tuple(address_or_none(c.a.view, r.a), address_or_none(c.b.view, r.b), kRowStatus[static_cast<int>(r.status)]));
            }
            return out;
          },
          "The instructions side by side, as the Compare tab's listing has them: ``(a's address or\n"
          "None, b's or None, status)``, status ``\"same\"``, ``\"changed\"``, ``\"only_a\"`` or\n"
          "``\"only_b\"``.")
      .def_prop_ro(
          "blocks",
          [](const PyFunctionComparison& c) {
            nb::list out;
            const compare::GraphDiff& d = *c.diff;
            for (const compare::GraphDiff::Block& b : d.blocks) {
              out.append(nb::make_tuple(address_or_none(c.a.view, b.a != graph::kNoVertex ? std::optional(d.a.blocks[b.a].first) : std::nullopt),
                                        address_or_none(c.b.view, b.b != graph::kNoVertex ? std::optional(d.b.blocks[b.b].first) : std::nullopt),
                                        kBlockStatus[static_cast<int>(b.status)]));
            }
            return out;
          },
          "The blocks as the CFG diff matched them: ``(a's block start or None, b's or None,\n"
          "status)``, status ``\"identical\"``, ``\"changed\"``, ``\"only_a\"`` or ``\"only_b\"``.")
      .def("c_diff", [](const PyFunctionComparison& c) { return c_diff(c); },
           "Both functions decompiled, their C as a unified diff: a line each, ``\"  \"`` both have it,\n"
           "``\"- \"`` a's alone or as it was, ``\"+ \"`` b's. Raises :class:`DecompileError` as\n"
           "``decompile()`` does.")
      .def("graph", [](const PyFunctionComparison& c) { return as_graph(c); },
           "The CFG diff as a :class:`gy.graph.Graph`: a vertex for each block (both sides' where they\n"
           "matched), with ``Status``, ``A`` and ``B`` (where each starts), ``Code`` (its lines as a\n"
           "unified diff) and ``Structural`` where it matched by structure; an edge for each edge, with\n"
           "``Status`` and ``EdgeType``.\n\n"
           "    >>> gy.graph.show(c.graph())")
      .def(
          "apply",
          [](const PyFunctionComparison& c, bool name, const std::optional<std::string>& signature, nb::handle comments, bool labels, bool tags, nb::handle variables) {
            apply(c, name, signature, comments, labels, tags, variables);
          },
          nb::kw_only(), nb::arg("name") = false, nb::arg("signature") = nb::none(), nb::arg("comments") = false, nb::arg("labels") = false, nb::arg("tags") = false,
          nb::arg("variables") = false,
          nb::sig("def apply(self, *, name: bool = False, signature: str | None = None, comments: bool | list[str] = False, labels: bool = False, tags: bool = False, "
                  "variables: bool | str = False) -> None"),
          "Takes ``b``'s into ``a``, as the Compare tab's Apply does: its ``name`` (and namespace);\n"
          "its ``signature``, ``\"skeleton\"`` (composites emptied) or ``\"full\"``; the ``comments``\n"
          "at its matched instructions (``True`` for every kind, or a list of ``\"EOL\"``, ``\"PRE\"``,\n"
          "``\"POST\"``, ``\"PLATE\"`` and ``\"REPEATABLE\"``); its ``labels`` inside the function; its\n"
          "``tags``; and every matched ``variables``' name and type (``\"skeleton\"`` for skeleton\n"
          "types). Each is written as the run's other writes are, inside ``gy.dry_run()`` too. ``b``'s\n"
          "program must be open, in the application or in the script.\n\n"
          "    >>> new_fn.compare(old_fn).apply(name=True, signature=\"skeleton\", comments=True)")
      .def("__repr__", [](const PyFunctionComparison& c) {
        return "<FunctionComparison " + c.a.view->live().symbols().name(*function_now(c.a).symbol) + " / " + c.b.view->live().symbols().name(*function_now(c.b).symbol) +
               ": " + std::to_string(static_cast<int>(c.diff->rows.similarity() * 100 + 0.5)) + "% similar>";
      });
}

}  // namespace geryon::script::detail
