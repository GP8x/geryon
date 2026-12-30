// Comparison: the instruction correlation over corpus programs. Ghidra's own matches are
// checked by tools/oracle/correlate-check.py; these are the invariants any correlation keeps.

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <memory>
#include <optional>
#include <set>

#include "geryon/changeset/apply.hh"
#include "geryon/compare/apply.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/compare/function_diff.hh"
#include "geryon/compare/graph_diff.hh"
#include "geryon/compare/match_store.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/compare/port.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/db/database.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;

namespace {

struct Opened {
  std::optional<test::TempDir> dir;  ///< an editable copy's
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;  ///< an editable copy's

  /// The program as the corpus has it, or (`editable`) a copy of it with an editor the model follows.
  [[nodiscard]] bool open(const std::string& project_name, const std::string& path, bool editable = false) {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770" / (project_name + ".gpr");
    if (!install || !std::filesystem::exists(gpr)) return false;
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path(path);
    auto found = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(found);
    std::filesystem::path item_dir = found->data_dir;
    if (editable) {
      dir.emplace();
      item_dir = dir->path() / found->data_dir.filename();
      std::filesystem::copy(found->data_dir, item_dir, std::filesystem::copy_options::recursive);
    }
    auto db = db::Database::open(item_dir, {});
    REQUIRE(db);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*db), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE(listed);
    model = std::move(*listed);
    if (editable) {
      auto e = edit::Editor::open(*program, item_dir, {});
      REQUIRE(e);
      editor = std::move(*e);
      editor->use_model(model.get());
    }
    return true;
  }
};

}  // namespace

TEST_CASE("a function correlates with itself instruction for instruction, and the counts add up") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) return;
  int whole = 0, functions = 0;
  for (const program::Function& f : o.model->functions().all()) {
    if (f.external || !o.model->is_instruction(f.entry)) continue;
    ++functions;
    auto c = compare::correlate({o.model.get(), &f}, {o.model.get(), &f});
    REQUIRE_MESSAGE(c, (c ? "" : c.error().message));
    CHECK(c->total_a == c->total_b);
    CHECK(c->matched_a == c->matched_b);
    CHECK(static_cast<int>(c->a_to_b.size()) == c->matched_a);
    CHECK(c->a_to_b.size() == c->b_to_a.size());
    CHECK(static_cast<int>(c->unmatched_a.size()) == c->total_a - c->matched_a);
    for (const auto& [x, y] : c->a_to_b) CHECK(x == y);
    if (c->matched_a == c->total_a) ++whole;
  }
  CHECK(functions > 5);
  CHECK(whole > functions / 2);
  // Stopped: an error, nothing more.
  const program::Function& first = *o.model->functions().entries().begin()->second;
  auto stopped = compare::correlate({o.model.get(), &first}, {o.model.get(), &first}, [] { return true; });
  if (!stopped) CHECK(stopped.error().code == Errc::Canceled);
  CHECK_FALSE(compare::correlate({nullptr, nullptr}, {o.model.get(), &first}));
}

TEST_CASE("a decompile pins to itself vertex for vertex, and its token bins partner themselves") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) return;
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*test::real_ghidra(), tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return;
  decomp::DecompilerPool::Options options;
  options.binary = binary;
  options.processes = 1;
  options.syntax_tree = true;
  auto pool = decomp::DecompilerPool::open(*o.model, options);
  REQUIRE(pool);
  const decomp::Ids ids(o.program->profile());
  int checked = 0;
  for (const program::Function& f : o.model->functions().all()) {
    if (f.external || !o.model->is_instruction(f.entry)) continue;
    std::promise<Result<decomp::Decompiled>> promise;
    auto future = promise.get_future();
    (*pool)->submit(f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { promise.set_value(std::move(done)); });
    auto done = future.get();
    if (!done || done->status != decomp::Decompiled::Status::Ok) continue;
    auto decoded = decomp::decode_function(ids, o.program->addresses(), done->output);
    REQUIRE(decoded);
    REQUIRE(decoded->tree);
    const compare::PinSide side{&*decoded->tree, o.program->pointer_size(), o.program->addresses().variable_space()};
    auto pinned = compare::pin(side, side);
    REQUIRE(pinned);
    for (const auto& [l, r] : pinned->ops) CHECK(l == r);
    for (const auto& [l, r] : pinned->varnodes) CHECK(l == r);
    CHECK(pinned->ops.size() * 2 >= decoded->tree->ops.size());
    const compare::TokenBins bins = compare::token_bins(*decoded, *decoded, *pinned);
    REQUIRE(bins.left.size() == bins.right.size());
    for (std::size_t i = 0; i < bins.left.size(); ++i) {
      if (bins.left[i].partner) CHECK(*bins.left[i].partner == static_cast<int>(i));
    }
    ++checked;
  }
  CHECK(checked > 5);
}

TEST_CASE("two functions' instructions side by side: a row each, in both functions' order where they agree") {
  Opened a, b;
  if (!a.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/bitops")) return;
  REQUIRE(b.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O2g/bitops"));
  const auto named = [](Opened& o, std::string_view name) -> const program::Function* {
    for (const program::Function& f : o.model->functions().all()) {
      if (f.symbol != nullptr && o.model->symbols().name(*f.symbol) == name && !f.external) return &f;
    }
    return nullptr;
  };
  const program::Function* fa = named(a, "corpus_main");
  const program::Function* fb = named(b, "corpus_main");
  REQUIRE(fa != nullptr);
  REQUIRE(fb != nullptr);
  // Itself: every row the same, nothing on one side alone.
  auto self = compare::diff_functions({a.model.get(), fa}, {a.model.get(), fa});
  REQUIRE(self);
  CHECK(self->changed == 0);
  CHECK(self->only_b == self->only_a);
  CHECK(self->similarity() > 0.9);
  // O0 against O2: every instruction of each side in exactly one row, in its own order where matched in order.
  auto d = compare::diff_functions({a.model.get(), fa}, {b.model.get(), fb});
  REQUIRE(d);
  CHECK(d->same + d->changed == d->correlation.matched_a);
  CHECK(d->same + d->changed + d->only_a == d->correlation.total_a);
  CHECK(d->same + d->changed + d->only_b == d->correlation.total_b);
  CHECK(static_cast<int>(d->rows.size()) == d->same + d->changed + d->only_a + d->only_b);
  std::optional<program::Address> last_a;
  for (const compare::DiffRow& r : d->rows) {
    CHECK((r.a.has_value() || r.b.has_value()));
    if (r.a) {
      if (last_a) CHECK(*last_a < *r.a);
      last_a = r.a;
    }
  }
  CHECK(d->similarity() < 1.0);
  // Constants ignored: never more changed rows than without.
  compare::DiffOptions loose;
  loose.ignore_constants = true;
  loose.ignore_registers = true;
  auto l = compare::diff_functions({a.model.get(), fa}, {b.model.get(), fb}, loose);
  REQUIRE(l);
  CHECK(l->changed <= d->changed);
}

TEST_CASE("a CFG diff's union holds each side's blocks and edges once, a function against itself folded whole") {
  Opened a, b;
  if (!a.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/bitops")) return;
  REQUIRE(b.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O2g/bitops"));
  // The union's invariants, whatever the pair.
  const auto check = [](const compare::GraphDiff& d) {
    const std::size_t na = d.a.blocks.size(), nb = d.b.blocks.size();
    std::size_t matched = 0;
    for (const compare::GraphDiff::Block& block : d.blocks) matched += block.a != graph::kNoVertex && block.b != graph::kNoVertex ? 1 : 0;
    CHECK(d.blocks.size() == na + nb - matched);
    CHECK(d.graph.size() == d.blocks.size());
    CHECK(d.identical + d.changed + d.only_a + d.only_b == static_cast<int>(d.blocks.size()));
    // Each side's block in exactly one union vertex, and back.
    for (graph::Vertex u = 0; u < na; ++u) CHECK(d.blocks[d.of_a[u]].a == u);
    for (graph::Vertex v = 0; v < nb; ++v) CHECK(d.blocks[d.of_b[v]].b == v);
    // Each side's edge in exactly one union edge, between its blocks' union vertices.
    std::vector<int> seen_a(d.a.graph.edge_count(), 0), seen_b(d.b.graph.edge_count(), 0);
    REQUIRE(d.edges.size() == d.graph.edge_count());
    for (graph::EdgeId e = 0; e < d.edges.size(); ++e) {
      const compare::GraphDiff::Edge& edge = d.edges[e];
      if (edge.a != graph::kNoEdge) {
        ++seen_a[edge.a];
        CHECK(d.graph.edge(e).from == d.of_a[d.a.graph.edge(edge.a).from]);
        CHECK(d.graph.edge(e).to == d.of_a[d.a.graph.edge(edge.a).to]);
      }
      if (edge.b != graph::kNoEdge) {
        ++seen_b[edge.b];
        CHECK(d.graph.edge(e).from == d.of_b[d.b.graph.edge(edge.b).from]);
        CHECK(d.graph.edge(e).to == d.of_b[d.b.graph.edge(edge.b).to]);
      }
    }
    CHECK(std::ranges::all_of(seen_a, [](int n) { return n == 1; }));
    CHECK(std::ranges::all_of(seen_b, [](int n) { return n == 1; }));
    // Matched by the correlation: some correlated instruction of A's block lands in its partner.
    for (const compare::GraphDiff::Block& block : d.blocks) {
      if (block.a == graph::kNoVertex || block.b == graph::kNoVertex || block.structural) continue;
      const analysis::CodeBlock& ba = d.a.blocks[block.a];
      const analysis::CodeBlock& bb = d.b.blocks[block.b];
      bool lands = false;
      for (auto it = d.rows.correlation.a_to_b.lower_bound(ba.first); it != d.rows.correlation.a_to_b.end() && it->first <= ba.last; ++it) {
        lands = lands || (it->second.space == bb.first.space && bb.first <= it->second && it->second <= bb.last);
      }
      CHECK(lands);
    }
    // Folds: disjoint, of identical blocks only.
    std::set<graph::Vertex> folded;
    for (const compare::GraphDiff::Fold& f : d.folds) {
      CHECK(static_cast<int>(f.blocks.size()) >= 2);
      for (const graph::Vertex v : f.blocks) {
        CHECK(folded.insert(v).second);
        CHECK(d.blocks[v].status == compare::GraphDiff::Status::Identical);
      }
    }
  };
  int selves = 0, pairs = 0, differing = 0;
  for (const program::Function& f : a.model->functions().all()) {
    if (f.external || f.thunked || !a.model->is_instruction(f.entry)) continue;
    // Itself: every block matched to itself and identical, and folded whole where it has two.
    auto self = compare::diff_graphs({a.model.get(), &f}, {a.model.get(), &f});
    REQUIRE_MESSAGE(self, (self ? "" : self.error().message));
    check(*self);
    CHECK(self->changed + self->only_a + self->only_b == 0);
    for (const compare::GraphDiff::Block& block : self->blocks) CHECK(block.a == block.b);
    if (self->blocks.size() >= 2) {
      REQUIRE(self->folds.size() == 1);
      CHECK(self->folds[0].blocks.size() == self->blocks.size());
    }
    ++selves;
    // O0 against O2 of the same name.
    const std::string name = f.symbol != nullptr ? a.model->symbols().name(*f.symbol) : std::string();
    for (const program::Function& g : b.model->functions().all()) {
      if (g.external || g.thunked || g.symbol == nullptr || b.model->symbols().name(*g.symbol) != name || !b.model->is_instruction(g.entry)) continue;
      auto d = compare::diff_graphs({a.model.get(), &f}, {b.model.get(), &g});
      REQUIRE(d);
      check(*d);
      differing += d->changed + d->only_a + d->only_b > 0 ? 1 : 0;
      // Without the structural step, never more blocks matched.
      compare::GraphDiffOptions plain;
      plain.structural_match = false;
      auto p = compare::diff_graphs({a.model.get(), &f}, {b.model.get(), &g}, plain);
      REQUIRE(p);
      check(*p);
      CHECK(p->only_a >= d->only_a);
      for (const compare::GraphDiff::Block& block : p->blocks) CHECK_FALSE(block.structural);
      ++pairs;
    }
  }
  CHECK(selves > 5);
  CHECK(pairs > 3);
  CHECK(differing > 0);
}

TEST_CASE("Apply's items say what they take from where, and every decompiled variable's type path reads back") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) return;
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*test::real_ghidra(), tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return;
  decomp::DecompilerPool::Options options;
  options.binary = binary;
  options.processes = 1;
  options.syntax_tree = true;
  auto pool = decomp::DecompilerPool::open(*o.model, options);
  REQUIRE(pool);
  const decomp::Ids ids(o.program->profile());
  const edit::CaptureSource source{o.program->profile(), o.model->symbols(), o.model->functions(), o.model->types()};
  std::map<std::int64_t, edit::DataTypePtr> made;
  int variables = 0, globals = 0, functions = 0;
  for (const program::Function& f : o.model->functions().all()) {
    if (f.external || f.thunked || !o.model->is_instruction(f.entry)) continue;
    std::promise<Result<decomp::Decompiled>> promise;
    auto future = promise.get_future();
    (*pool)->submit(f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { promise.set_value(std::move(done)); });
    auto done = future.get();
    if (!done || done->status != decomp::Decompiled::Status::Ok) continue;
    auto decoded = decomp::decode_function(ids, o.program->addresses(), done->output);
    REQUIRE(decoded);
    ++functions;
    const compare::ApplySide here{o.model.get(), &f, &*decoded, ""};
    const compare::ApplySide there{o.model.get(), &f, &*decoded, "/other/program"};
    // A function's name and signature: function_apply of the other's, from where the host says.
    const changeset::Item name = compare::apply_name(here, there);
    CHECK(name.op == "function_apply");
    CHECK(name.text_or("what", "") == "name");
    CHECK(name.text_or("other", "") == f.entry.str());
    CHECK(name.text_or("from", "") == "/other/program");
    CHECK(compare::apply_signature(here, there, true).text_or("what", "") == "signature");
    CHECK(compare::apply_signature(here, there, false).text_or("what", "") == "signature_types");
    CHECK(compare::apply_signature(here, here, false).get("from") == nullptr);
    // Against itself there's nothing to take.
    CHECK(compare::apply_tags(here, there).empty());
    auto self = compare::correlate({o.model.get(), &f}, {o.model.get(), &f});
    REQUIRE(self);
    CHECK(compare::apply_comments(here, there, self->a_to_b, {0, 1, 2, 3, 4}, false).empty());
    CHECK(compare::apply_labels(here, there, self->a_to_b).empty());
    // Each variable token's type, as high_apply names it, is a type of the program it came from.
    for (const decomp::CLine& line : decoded->lines) {
      for (const decomp::CToken& t : line.tokens) {
        auto v = compare::variable_at(*decoded, t, *o.model);
        if (!v || v->type == nullptr) continue;
        (v->is_global() ? globals : variables) += 1;
        // A global of the program's own symbol takes its data's type, as HighCodeSymbol does.
        const std::string path = !v->data_type.empty() ? v->data_type : edit::high_type_path(o.program->profile(), o.model->types(), decomp::java_output(*o.program), *v->type);
        auto back = edit::path_type(source, path, made);
        INFO(path);
        CHECK(back);
        if (v->data_type.empty() && v->type->kind == decomp::HighType::Kind::Base && static_cast<std::int64_t>(v->type->id) > 0 && o.model->types().find(static_cast<std::int64_t>(v->type->id)) != nullptr) {
          CHECK(path == o.model->types().path(static_cast<std::int64_t>(v->type->id)));
        }
        auto item = compare::apply_variable(here, there, *v, *v, compare::VariableApply::SkeletonType);
        REQUIRE(item);
        CHECK(item->op == "high_apply");
        CHECK(item->text_or("type", "") == path);
        CHECK(item->flag_or("skeleton", false));
        CHECK(item->source == changeset::Source::Imported);
        CHECK(item->has(v->is_global() ? "global" : "name"));
      }
    }
  }
  edit::release_archive_types(made);
  CHECK(functions > 5);
  CHECK(variables > 10);
  CHECK(globals > 0);
}

namespace {

/// A set as text, for a failure to show.
std::string text(const program::AddressSet& set) {
  std::string out;
  for (const program::AddressSet::Range& r : set.ranges()) out += (out.empty() ? "" : " ") + r.first.str() + ".." + r.last.str();
  return out;
}

/// Where `a` and `b` differ, each kind's set.
diff::ProgramDiff diffed(listing::ListingModel& a, listing::ListingModel& b, const diff::ProgramDiffOptions& options = {}) {
  auto d = diff::diff_programs(a, b, options);
  REQUIRE_MESSAGE(d, (d ? "" : d.error().message));
  return *d;
}

/// An instruction that isn't a function's entry, longer than a byte, and an undefined byte with
/// bytes of its own.
struct Places {
  program::Address entry, inside, undefined;
};
std::optional<Places> places_in(listing::ListingModel& m) {
  Places p;
  for (const program::Function& f : m.functions().all()) {
    if (!f.external && m.is_instruction(f.entry) && m.instruction_length(f.entry) > 1) {
      p.entry = f.entry;
      p.inside = {f.entry.space, f.entry.offset + 1};
      break;
    }
  }
  for (const program::MemoryBlock& b : m.program().blocks()) {
    if (!b.initialized() || !b.start.space->is_memory() || b.length < 2) continue;
    for (std::uint64_t i = 0; i < std::min<std::uint64_t>(b.length, 0x4000); ++i) {
      const program::Address at{b.start.space, b.start.offset + i};
      if (m.containing(at) == std::optional(at) && m.unit_end(at) == at && !m.is_instruction(at) && m.defined_data_containing(at) == nullptr) {
        p.undefined = at;
        break;
      }
    }
    if (p.undefined.valid()) break;
  }
  if (!p.entry.valid() || !p.undefined.valid()) return std::nullopt;
  return p;
}

}  // namespace

TEST_CASE("Program Diff finds each edit where it is, kind by kind, and nothing between a program and itself") {
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened o, c;
  if (!o.open(project, path) || !c.open(project, path, true)) return;
  // A program and itself, and a copy of it, are the same everywhere.
  for (listing::ListingModel* other : {o.model.get(), c.model.get()}) {
    const diff::ProgramDiff d = diffed(*o.model, *other);
    CHECK(d.all().empty());
    CHECK(d.only_a.empty());
    CHECK(d.only_b.empty());
    CHECK_FALSE(d.in_common.empty());
    CHECK(d.warning.empty());
    CHECK(std::ranges::all_of(d.found, [](bool f) { return f; }));
  }
  const auto at = places_in(*c.model);
  REQUIRE(at);
  using diff::DiffKind;
  const auto edit = [&](const char* what, const std::function<Result<void>()>& f) {
    auto done = c.editor->step(what, f);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
    c.model->apply(c.editor->changes());
  };
  edit("EOL Comment", [&] { return c.editor->set_comment(at->entry, edit::CommentKind::Eol, "a difference"); });
  edit("Add Label", [&]() -> Result<void> {
    auto made = c.editor->create_label(at->undefined, "diff_label", 0, c.editor->user_source());
    if (!made) return std::unexpected(made.error());
    return {};
  });
  edit("Set Bookmark", [&] { return c.editor->set_bookmark(at->entry, "Note", "diff", "a note"); });
  edit("Set Register Value", [&] { return c.editor->set_register_value("RAX", at->entry, at->entry, 7); });
  const std::byte was = static_cast<std::byte>(c.model->bytes(at->undefined, 1).at(0));
  const std::byte other = was == std::byte{0x5a} ? std::byte{0x5b} : std::byte{0x5a};
  edit("Write Bytes", [&] { return c.editor->write_bytes(at->undefined, std::span(&other, 1), *c.model); });
  // A property inside an instruction: Ghidra's CodeUnitKeyIterator asks getCodeUnitAt there and
  // finds none, so Program Diff never sees it.
  program::PropertyValue v;
  v.map = "diff_inside";
  v.kind = program::PropertyValue::Int;
  v.number = 3;
  edit("Set Property", [&] { return c.editor->set_property(at->inside, v); });
  diff::ProgramDiffOptions properties;
  properties.kinds = {DiffKind::Properties};
  CHECK(text(diffed(*o.model, *c.model, properties).of(DiffKind::Properties)) == "");
  v.map = "diff_check";
  edit("Set Property", [&] { return c.editor->set_property(at->entry, v); });

  const diff::ProgramDiff d = diffed(*o.model, *c.model);
  const auto just = [](program::Address first, program::Address last) {
    program::AddressSet s;
    s.add(first, last);
    return s;
  };
  CHECK(text(d.of(DiffKind::EolComments)) == text(just(at->entry, at->entry)));
  CHECK(text(d.of(DiffKind::PreComments)) == "");
  CHECK(text(d.of(DiffKind::Labels)) == text(just(at->undefined, at->undefined)));
  // A bookmark and a property: the code unit holding them, the instruction whole.
  const program::Address entry_end = c.model->unit_end(at->entry);
  CHECK(text(d.of(DiffKind::Bookmarks)) == text(just(at->entry, entry_end)));
  CHECK(text(d.of(DiffKind::Properties)) == text(just(at->entry, entry_end)));
  CHECK(text(d.of(DiffKind::ProgramContext)) == text(just(at->entry, at->entry)));
  CHECK(text(d.of(DiffKind::Bytes)) == text(just(at->undefined, at->undefined)));
  CHECK(text(d.of(DiffKind::CodeUnits)) == "");
  CHECK(text(d.of(DiffKind::Functions)) == "");
  CHECK(text(d.of(DiffKind::References)) == "");
  // Only the kinds asked for, only where asked.
  diff::ProgramDiffOptions some;
  some.kinds = {DiffKind::EolComments, DiffKind::Bytes};
  const diff::ProgramDiff two = diffed(*o.model, *c.model, some);
  CHECK(two.found[static_cast<std::size_t>(DiffKind::EolComments)]);
  CHECK_FALSE(two.found[static_cast<std::size_t>(DiffKind::Labels)]);
  CHECK(text(two.of(DiffKind::Labels)) == "");
  CHECK(text(two.all()) == text([&] {
    program::AddressSet s = just(at->entry, at->entry);
    s.add(at->undefined);
    return s;
  }()));
  // `within` is the first program's addresses.
  const program::Address undefined_in_a{o.program->addresses().find(at->undefined.space->name), at->undefined.offset};
  some.within = just(undefined_in_a, undefined_in_a);
  CHECK(text(diffed(*o.model, *c.model, some).all()) == text(just(at->undefined, at->undefined)));
  // Stopped: an error, nothing more.
  auto stopped = diff::diff_programs(*o.model, *c.model, {}, [] { return true; });
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == Errc::Canceled);
  // The kinds by name.
  for (int i = 0; i < diff::kDiffKinds; ++i) CHECK(diff::diff_kind_named(diff::diff_kind_id(static_cast<DiffKind>(i))) == static_cast<DiffKind>(i));
  CHECK(diff::diff_kind_ghidra_name(DiffKind::Properties) == "User Defined Properties");
  CHECK_FALSE(diff::diff_kind_named("nothing"));
}

TEST_CASE("a rebased copy differs everywhere by its addresses, and nowhere aligned by its image base or its blocks") {
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened o, c;
  if (!o.open(project, path) || !c.open(project, path, true)) return;
  const program::Address base = c.program->image_base();
  const program::Address moved{base.space, base.offset + 0x100000};
  auto done = c.editor->step("Set Image Base", [&] { return c.editor->set_image_base(moved, *c.model); });
  REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
  REQUIRE(c.program->image_base() == moved);
  // Everything moved: what shows the program opens it again.
  c.editor->use_model(nullptr);
  c.model.reset();
  auto reopened = listing::ListingModel::open(*c.program, listing::ListingModel::default_config(*c.program));
  REQUIRE(reopened);
  c.model = std::move(*reopened);
  // By the same addresses, what moved is in one program alone.
  const diff::ProgramDiff same = diffed(*o.model, *c.model);
  CHECK_FALSE(same.only_a.empty());
  CHECK_FALSE(same.only_b.empty());
  CHECK_FALSE(same.of(diff::DiffKind::Bytes).empty());
  for (const diff::DiffAlign align : {diff::DiffAlign::ImageBase, diff::DiffAlign::Blocks}) {
    INFO(static_cast<int>(align));
    diff::ProgramDiffOptions options;
    options.align = align;
    const diff::ProgramDiff d = diffed(*o.model, *c.model, options);
    for (int i = 0; i < diff::kDiffKinds; ++i) {
      INFO(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
      CHECK(text(d.of(static_cast<diff::DiffKind>(i))) == "");
    }
    CHECK(d.only_a.empty());
    CHECK(d.only_b.empty());
    // An address of either, across and back.
    auto map = diff::AddressMap::make(*o.program, *c.program, align);
    REQUIRE(map);
    const program::Address in_b{moved.space, moved.offset + 0x40};
    const auto in_a = map->to_a(in_b);
    REQUIRE(in_a);
    CHECK(in_a->offset == base.offset + 0x40);
    CHECK(map->to_b(*in_a) == std::optional(in_b));
  }
}

TEST_CASE("Apply with every kind replaced brings a program to its edited copy, and a program applied from itself is as it was") {
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened edited, target;
  if (!edited.open(project, path, true) || !target.open(project, path, true)) return;
  const auto at = places_in(*edited.model);
  REQUIRE(at);
  const auto edit = [&](const char* what, const std::function<Result<void>()>& f) {
    auto done = edited.editor->step(what, f);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
    edited.model->apply(edited.editor->changes());
  };
  edit("EOL Comment", [&] { return edited.editor->set_comment(at->entry, edit::CommentKind::Eol, "applied"); });
  edit("Plate Comment", [&] { return edited.editor->set_comment(at->entry, edit::CommentKind::Plate, "a plate"); });
  edit("Add Label", [&]() -> Result<void> {
    auto made = edited.editor->create_label(at->undefined, "applied_label", 0, edited.editor->user_source());
    if (!made) return std::unexpected(made.error());
    return {};
  });
  edit("Set Bookmark", [&] { return edited.editor->set_bookmark(at->entry, "Note", "diff", "a note"); });
  edit("Set Register Value", [&] { return edited.editor->set_register_value("RAX", at->entry, at->entry, 9); });
  const std::byte was = static_cast<std::byte>(edited.model->bytes(at->undefined, 1).at(0));
  const std::byte other = was == std::byte{0x5a} ? std::byte{0x5b} : std::byte{0x5a};
  edit("Write Bytes", [&] { return edited.editor->write_bytes(at->undefined, std::span(&other, 1), *edited.model); });
  program::PropertyValue v;
  v.map = "applied_map";
  v.kind = program::PropertyValue::Int;
  v.number = 5;
  edit("Set Property", [&] { return edited.editor->set_property(at->entry, v); });
  REQUIRE_FALSE(diffed(*target.model, *edited.model).all().empty());

  changeset::Target t{*target.editor, *target.program, target.model.get()};
  changeset::ApplyOptions options;
  options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "edited" ? edited.model.get() : nullptr; };
  const auto text_value = [](std::string_view s) { return changeset::Value::text(std::string(s)); };
  changeset::Item apply;
  apply.op = "diff_apply";
  apply.fields = {{"from", text_value("edited")}};
  for (const char* kind : {"program_context", "bytes", "code_units", "references", "plate_comments", "pre_comments", "eol_comments", "repeatable_comments",
                           "post_comments", "labels", "bookmarks", "properties", "functions", "function_tags", "source_map"}) {
    apply.fields.emplace_back(kind, text_value("replace"));
  }
  changeset::ChangeSet changes;
  changes.items = {apply};
  auto applied = changeset::apply(t, changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  const diff::ProgramDiff after = diffed(*target.model, *edited.model);
  for (int i = 0; i < diff::kDiffKinds; ++i) {
    INFO(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
    CHECK(text(after.of(static_cast<diff::DiffKind>(i))) == "");
  }
  // From itself: nothing to apply, and nothing changes.
  options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "edited" ? target.model.get() : nullptr; };
  const std::uint64_t commits = target.editor->commits();
  auto again = changeset::apply(t, changes, options);
  REQUIRE_MESSAGE(again, (again ? "" : again.error().to_string()));
  CHECK(text(diffed(*target.model, *edited.model).all()) == "");
  CHECK(target.editor->commits() <= commits + 1);
}

TEST_CASE("references to an external location that's a function in one program and a label in the other differ, as isEquivalent has it") {
  // diff-check found it (MinGW tail_calls.exe, O2g against O2s): __C_specific_handler is an
  // external function in one and an external label in the other.
  const std::string project = "programs-x86_64-w64-mingw32-4c40c53f";
  Opened a, b;
  if (!a.open(project, "/" + project + "/O2g/tail_calls.exe") || !b.open(project, "/" + project + "/O2s/tail_calls.exe")) return;
  const program::AddressSpace* ram = a.program->addresses().find("ram");
  REQUIRE(ram != nullptr);
  diff::ProgramDiffOptions options;
  options.kinds = {diff::DiffKind::References};
  options.within.emplace();
  options.within->add({ram, 0x140002760}, {ram, 0x140002765});
  options.within->add({ram, 0x1400081b0}, {ram, 0x1400081b7});
  CHECK(text(diffed(*a.model, *b.model, options).of(diff::DiffKind::References)) == "ram:140002760..ram:140002765 ram:1400081b0..ram:1400081b7");
}

TEST_CASE("Apply's labels replace keeps the target's labels of one name in other namespaces at one address, as getSymbol finds each by its namespace") {
  // merge-check found it (static cpp_exceptions): switchD_…::caseD_75 at one address in several
  // switches' namespaces were removed and made again, with new ids, where Ghidra keeps them.
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened origin, target;
  if (!origin.open(project, path, true) || !target.open(project, path, true)) return;
  const auto at = places_in(*target.model);
  REQUIRE(at);
  const program::Address o_at{origin.program->addresses().find(at->undefined.space->name), at->undefined.offset};
  // Both: one::shared and two::shared at the address.
  std::map<std::string, std::int64_t> ids;
  for (Opened* side : {&origin, &target}) {
    const program::Address where = side == &origin ? o_at : at->undefined;
    auto done = side->editor->step("labels", [&]() -> Result<void> {
      for (const char* ns : {"one", "two"}) {
        auto made = side->editor->create_namespace(0, ns, side->editor->user_source());
        if (!made) return std::unexpected(made.error());
        auto label = side->editor->create_label(where, "shared", *made, side->editor->user_source());
        if (!label) return std::unexpected(label.error());
        if (side == &target) ids[ns] = *label;
      }
      return {};
    });
    REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
    side->model->apply(side->editor->changes());
  }
  // The origin has a third label there, so the address is a labels difference.
  auto third = origin.editor->step("label", [&]() -> Result<void> {
    auto made = origin.editor->create_label(o_at, "third", 0, origin.editor->user_source());
    if (!made) return std::unexpected(made.error());
    return {};
  });
  REQUIRE(third);
  origin.model->apply(origin.editor->changes());
  changeset::Target t{*target.editor, *target.program, target.model.get()};
  changeset::ApplyOptions options;
  options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "origin" ? origin.model.get() : nullptr; };
  changeset::Item apply;
  apply.op = "diff_apply";
  apply.fields = {{"from", changeset::Value::text("origin")}, {"labels", changeset::Value::text("replace")}};
  changeset::ChangeSet changes;
  changes.items = {apply};
  auto applied = changeset::apply(t, changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  // The labels the target had are the ones it has: the same ids.
  for (const std::string ns : {"one", "two"}) {
    INFO(ns);
    const program::Symbol* s = target.model->symbols().find(ids[ns]);
    REQUIRE(s != nullptr);
    CHECK(target.model->symbols().path(*s) == ns + "::shared");
  }
  CHECK(text(diffed(*target.model, *origin.model, [] {
              diff::ProgramDiffOptions o;
              o.kinds = {diff::DiffKind::Labels};
              return o;
            }()).of(diff::DiffKind::Labels)) == "");
}

TEST_CASE("the program match pairs a program's functions with themselves by their bytes, and each matcher can be left out") {
  Opened o, c;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data") ||
      !c.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) {
    return;
  }
  auto m = compare::match_programs(*o.model, *c.model);
  REQUIRE_MESSAGE(m, (m ? "" : m.error().message));
  int functions = 0;
  for (const program::Function& f : o.model->functions().all()) functions += f.external ? 0 : 1;
  // Every function with itself, at the same entry; the exact matchers first.
  CHECK(static_cast<int>(m->functions.size()) == functions);
  CHECK(m->only_a.empty());
  CHECK(m->only_b.empty());
  for (const compare::FunctionMatch& p : m->functions) {
    CHECK(p.a.offset == p.b.offset);
    CHECK(p.confidence > 0);
    CHECK(p.similarity >= 0);
    CHECK(p.similarity <= 1);
  }
  CHECK(m->found[static_cast<std::size_t>(compare::Matcher::ExactBytes)] > functions / 2);
  // Matched instructions referring to data alike pair the data.
  CHECK_FALSE(m->data.empty());
  for (const compare::DataMatch& d : m->data) CHECK(d.a.offset == d.b.offset);
  // Without the exact matchers the names do it.
  compare::MatchOptions options;
  options.enabled[static_cast<std::size_t>(compare::Matcher::ExactBytes)] = false;
  options.enabled[static_cast<std::size_t>(compare::Matcher::ExactInstructions)] = false;
  options.similarity = false;
  auto named = compare::match_programs(*o.model, *c.model, options);
  REQUIRE(named);
  CHECK(named->found[static_cast<std::size_t>(compare::Matcher::ExactBytes)] == 0);
  CHECK(named->found[static_cast<std::size_t>(compare::Matcher::Names)] > 0);
  for (const compare::FunctionMatch& p : named->functions) {
    CHECK(p.a.offset == p.b.offset);
    CHECK(p.similarity == 0);
  }
  // None at all: everything alone.
  options.enabled.fill(false);
  auto none = compare::match_programs(*o.model, *c.model, options);
  REQUIRE(none);
  CHECK(none->functions.empty());
  CHECK(static_cast<int>(none->only_a.size()) == functions);
  // Stopped: an error.
  auto stopped = compare::match_programs(*o.model, *c.model, {}, [] { return true; });
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == Errc::Canceled);
  for (int i = 0; i <= compare::kMatchers + 1; ++i) CHECK(compare::matcher_named(compare::matcher_id(static_cast<compare::Matcher>(i))) == static_cast<compare::Matcher>(i));
}

TEST_CASE("Port carries a matched function's name, comment and tag and matched data's label across, and nothing from a program like itself") {
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened origin, target;
  if (!origin.open(project, path, true) || !target.open(project, path, true)) return;
  auto before = compare::match_programs(*target.model, *origin.model);
  REQUIRE(before);
  // Nothing to carry between a program and its copy.
  auto same = compare::port(*target.model, *origin.model, before->functions, before->data, "origin");
  REQUIRE(same);
  CHECK(same->changes.items.empty());
  CHECK(same->skipped.empty());
  // Variables need a decompiler.
  compare::PortOptions variables;
  variables.variables = compare::PortOptions::Variables::Full;
  CHECK_FALSE(compare::port(*target.model, *origin.model, before->functions, before->data, "origin", variables));
  // A function of more than one instruction, and matched data, given what Port carries.
  const program::Function* f = nullptr;
  for (const program::Function& g : origin.model->functions().all()) {
    if (!g.external && !g.thunked && g.symbol != nullptr && origin.model->is_instruction(g.entry) &&
        origin.model->is_instruction({g.entry.space, g.entry.offset + origin.model->instruction_length(g.entry)})) {
      f = &g;
      break;
    }
  }
  REQUIRE(f != nullptr);
  REQUIRE_FALSE(before->data.empty());
  const program::Address entry = f->entry, second{entry.space, entry.offset + origin.model->instruction_length(entry)}, data = before->data.front().b;
  const std::int64_t id = f->symbol->id;
  const auto edit = [&](const char* what, const std::function<Result<void>()>& g) {
    auto done = origin.editor->step(what, g);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
    origin.model->apply(origin.editor->changes());
  };
  edit("Rename", [&] { return origin.editor->rename_symbol(id, "ported_function", origin.editor->user_source()); });
  edit("EOL Comment", [&] { return origin.editor->set_comment(second, edit::CommentKind::Eol, "ported comment"); });
  edit("Add Tag", [&] { return origin.editor->add_function_tag(id, "PORTED"); });
  edit("Add Label", [&]() -> Result<void> {
    auto made = origin.editor->create_label(data, "ported_data", 0, origin.editor->user_source());
    if (!made) return std::unexpected(made.error());
    auto primary = origin.editor->set_primary(*made);
    if (!primary) return std::unexpected(primary.error());
    return {};
  });
  auto m = compare::match_programs(*target.model, *origin.model);
  REQUIRE(m);
  compare::PortOptions options;
  options.signature = compare::PortOptions::Signature::None;
  auto ported = compare::port(*target.model, *origin.model, m->functions, m->data, "origin", options);
  REQUIRE(ported);
  std::set<std::string> ops;
  for (const changeset::Item& item : ported->changes.items) {
    ops.insert(item.op + (item.has("what") ? "/" + item.text_or("what", "") : std::string()));
    CHECK(item.source == changeset::Source::Imported);
    CHECK_FALSE(item.rationale.empty());
  }
  CHECK(ops == std::set<std::string>{"function_apply/name", "function_tag", "comment", "create_label", "set_primary"});
  changeset::Target t{*target.editor, *target.program, target.model.get()};
  changeset::ApplyOptions apply_options;
  apply_options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "origin" ? origin.model.get() : nullptr; };
  auto applied = changeset::apply(t, ported->changes, apply_options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  const program::Function* now = target.model->function_at(entry);
  REQUIRE(now != nullptr);
  CHECK(target.model->symbols().name(*now->symbol) == "ported_function");
  CHECK(std::ranges::find(now->tags, std::string("PORTED")) != now->tags.end());
  CHECK(target.model->comment_at(second, 0) == std::optional<std::string>("ported comment"));
  bool labeled = false;
  for (const listing::ListingModel::StoredSymbol& s : target.model->symbols_at(before->data.front().a)) labeled = labeled || (s.primary && s.name == "ported_data");
  CHECK(labeled);
  // Ported once, nothing more to carry.
  auto again = compare::port(*target.model, *origin.model, m->functions, m->data, "origin", options);
  REQUIRE(again);
  CHECK(again->changes.items.empty());
}

TEST_CASE("Port with variables carries a renamed parameter across by Pinning, each side decompiled") {
  const std::string project = "programs-x86_64-linux-gnu-96217183", path = "/programs-x86_64-linux-gnu-96217183/O2g/hello";
  Opened origin, target;
  if (!origin.open(project, path, true) || !target.open(project, path, true)) return;
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*test::real_ghidra(), tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return;
  // A stored parameter of a function, renamed in the origin.
  const program::SymbolTable& symbols = origin.model->symbols();
  const program::Symbol* parameter = nullptr;
  for (const program::Symbol& s : symbols.all()) {
    if (s.type != symbols.parameter_type) continue;
    const program::Symbol* parent = symbols.find(s.parent);
    if (parent == nullptr || parent->type != symbols.function_type) continue;
    const program::Function* f = origin.model->function_at(parent->address);
    if (f != nullptr && !f->thunked && !f->external) {
      parameter = &s;
      break;
    }
  }
  REQUIRE(parameter != nullptr);
  const program::Address entry = symbols.find(parameter->parent)->address;
  const std::int64_t id = parameter->id;
  auto renamed = origin.editor->step("Rename Parameter", [&] { return origin.editor->rename_symbol(id, "ported_param", origin.editor->user_source()); });
  REQUIRE_MESSAGE(renamed, (renamed ? "" : renamed.error().to_string()));
  origin.model->apply(origin.editor->changes());
  decomp::DecompilerPool::Options options;
  options.binary = binary;
  options.processes = 1;
  options.syntax_tree = true;
  auto pool_origin = decomp::DecompilerPool::open(*origin.model, options);
  auto pool_target = decomp::DecompilerPool::open(*target.model, options);
  REQUIRE(pool_origin);
  REQUIRE(pool_target);
  const decomp::Ids ids(origin.program->profile());
  const auto decompiled = [&](decomp::DecompilerPool& pool, const Opened& o, const program::Function& f) -> Result<decomp::DecodedFunction> {
    std::promise<Result<decomp::Decompiled>> promise;
    auto future = promise.get_future();
    pool.submit(f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { promise.set_value(std::move(done)); });
    auto done = future.get();
    if (!done) return std::unexpected(done.error());
    if (done->status != decomp::Decompiled::Status::Ok) return fail(Errc::Unsupported, done->error);
    return decomp::decode_function(ids, o.program->addresses(), done->output);
  };
  const compare::PortDecompile decompile = [&](const listing::ListingModel& m, const program::Function& f) -> Result<std::shared_ptr<const decomp::DecodedFunction>> {
    const bool from_origin = &m == origin.model.get();
    auto d = decompiled(from_origin ? **pool_origin : **pool_target, from_origin ? origin : target, f);
    if (!d) return std::unexpected(d.error());
    return std::make_shared<const decomp::DecodedFunction>(std::move(*d));
  };
  auto m = compare::match_programs(*target.model, *origin.model);
  REQUIRE(m);
  std::vector<compare::FunctionMatch> pair;
  for (const compare::FunctionMatch& p : m->functions) {
    if (p.b == entry) pair.push_back(p);
  }
  REQUIRE(pair.size() == 1);
  // With the signature ported, the parameter comes with it; without, by its variable.
  compare::PortOptions port;
  port.variables = compare::PortOptions::Variables::Full;
  auto with_signature = compare::port(*target.model, *origin.model, pair, {}, "origin", port, decompile);
  REQUIRE_MESSAGE(with_signature, (with_signature ? "" : with_signature.error().message));
  CHECK(with_signature->skipped.empty());
  std::set<std::string> ops;
  for (const changeset::Item& item : with_signature->changes.items) ops.insert(item.op);
  CHECK(ops == std::set<std::string>{"function_apply"});
  port.signature = compare::PortOptions::Signature::None;
  auto ported = compare::port(*target.model, *origin.model, pair, {}, "origin", port, decompile);
  REQUIRE_MESSAGE(ported, (ported ? "" : ported.error().message));
  CHECK(ported->skipped.empty());
  int high = 0;
  for (changeset::Item& item : ported->changes.items) {
    if (item.op == "high_apply") {
      ++high;
      CHECK(item.text_or("new_name", "") == "ported_param");
      CHECK(item.has("storage"));
      // Found where it's kept, as an earlier item may have renamed a decompiler variable since.
      for (auto& [key, value] : item.fields) {
        if (key == "name") value = changeset::Value::text("renamed_since");
      }
    }
  }
  CHECK(high == 1);
  changeset::Target t{*target.editor, *target.program, target.model.get()};
  t.decompile = [&](program::Address at) -> Result<decomp::DecodedFunction> {
    const program::Function* f = target.model->function_at(at);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + at.str());
    return decompiled(**pool_target, target, *f);
  };
  changeset::ApplyOptions apply_options;
  apply_options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "origin" ? origin.model.get() : nullptr; };
  auto applied = changeset::apply(t, ported->changes, apply_options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  bool found = false;
  for (const program::Symbol& s : target.model->symbols().all()) {
    if (s.type == target.model->symbols().parameter_type && s.stored_name == "ported_param") {
      const program::Symbol* parent = target.model->symbols().find(s.parent);
      found = found || (parent != nullptr && parent->address.str() == entry.str());  // two programs' addresses, as text
    }
  }
  CHECK(found);
}

TEST_CASE("kept matches read back as they were, and matching again keeps the user's decisions") {
  Opened o, c;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data") ||
      !c.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) {
    return;
  }
  auto m = compare::match_programs(*o.model, *c.model);
  REQUIRE(m);
  REQUIRE(m->functions.size() >= 4);
  compare::KeptMatches kept = compare::kept_from(*m, "a-id", "/other.gpr::b-id");
  kept.a_name = "a";
  kept.b_name = "b";
  kept.a_state = "1";
  kept.created = 1700000000;
  // Rejected, made by hand and accepted.
  const compare::FunctionMatch rejected = kept.pairs[0].match, accepted = kept.pairs[3].match;
  kept.pairs[0].state = compare::PairState::Rejected;
  kept.pairs[3].state = compare::PairState::Accepted;
  compare::FunctionMatch manual;
  manual.a = kept.pairs[1].match.a;
  manual.b = kept.pairs[2].match.b;
  manual.by = compare::Matcher::Manual;
  kept.pairs.erase(kept.pairs.begin() + 1, kept.pairs.begin() + 3);
  kept.pairs.push_back({manual, compare::PairState::Accepted});
  test::TempDir sidecar;
  REQUIRE(compare::keep_matches(sidecar.path(), kept));
  // Another pair of programs, kept beside it.
  REQUIRE(compare::keep_matches(sidecar.path(), compare::kept_from(*m, "a-id", "c-id")));
  auto read = compare::read_matches(sidecar.path(), "a-id", "/other.gpr::b-id", *o.program, *c.program);
  REQUIRE_MESSAGE(read, (read ? "" : read.error().message));
  CHECK(read->dropped == 0);
  CHECK(read->a_name == "a");
  CHECK(read->a_state == "1");
  CHECK(read->created == 1700000000);
  REQUIRE(read->pairs.size() == kept.pairs.size());
  for (std::size_t i = 0; i < kept.pairs.size(); ++i) {
    CHECK(read->pairs[i].match.a == kept.pairs[i].match.a);
    CHECK(read->pairs[i].match.b.str() == kept.pairs[i].match.b.str());
    CHECK(read->pairs[i].match.by == kept.pairs[i].match.by);
    CHECK(read->pairs[i].match.confidence == doctest::Approx(kept.pairs[i].match.confidence));
    CHECK(read->pairs[i].state == kept.pairs[i].state);
  }
  CHECK(read->data.size() == kept.data.size());
  CHECK(read->found == kept.found);
  CHECK(read->matched().size() == kept.pairs.size() - 1);
  const auto listed = compare::list_matches(sidecar.path());
  REQUIRE(listed.size() == 2);
  int with_decisions = 0;
  for (const compare::KeptSummary& k : listed) {
    if (k.b_id != "/other.gpr::b-id") continue;
    ++with_decisions;
    CHECK(k.accepted == 2);
    CHECK(k.rejected == 1);
    CHECK(k.pairs == static_cast<int>(kept.pairs.size()));
  }
  CHECK(with_decisions == 1);
  // Matched again with the decisions: the manual and accepted pairs first, the rejected never.
  auto again = compare::match_programs(*o.model, *c.model, read->decided({}));
  REQUIRE(again);
  CHECK(again->fixed == 2);
  bool has_manual = false;
  for (const compare::FunctionMatch& f : again->functions) {
    CHECK_FALSE((f.a == rejected.a && f.b.str() == rejected.b.str()));
    if (f.a == manual.a && f.b.str() == manual.b.str()) {
      has_manual = true;
      CHECK(f.by == compare::Matcher::Manual);
      CHECK(f.confidence == 1.0);
    }
  }
  CHECK(has_manual);
  const compare::KeptMatches carried = read->rematched(*again);
  int states[3] = {0, 0, 0};
  for (const compare::KeptPair& p : carried.pairs) ++states[static_cast<int>(p.state)];
  CHECK(states[static_cast<int>(compare::PairState::Rejected)] == 1);
  CHECK(states[static_cast<int>(compare::PairState::Accepted)] == 2);
  bool accepted_kept = false;
  for (const compare::KeptPair& p : carried.pairs) accepted_kept = accepted_kept || (p.match.a == accepted.a && p.state == compare::PairState::Accepted);
  CHECK(accepted_kept);
  // Forgotten: gone, the other kept.
  REQUIRE(compare::forget_matches(sidecar.path(), "a-id", "/other.gpr::b-id"));
  CHECK_FALSE(compare::read_matches(sidecar.path(), "a-id", "/other.gpr::b-id", *o.program, *c.program));
  CHECK(compare::list_matches(sidecar.path()).size() == 1);
  CHECK_FALSE(compare::forget_matches(sidecar.path(), "a-id", "/other.gpr::b-id"));
}
