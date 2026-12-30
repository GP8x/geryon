// The decompiler's p-code graphs in a tab: Ghidra's four, the slice graph and the stage graphs,
// linked both ways to the listing, the C and the P-code panel.

#include "geryon/ui/pcode_graph_tab.hh"

#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/compat/compat.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "graph/graph_bar.hh"

namespace geryon::ui {

namespace {

using decomp::PcodeGraphKind;
using Item = decomp::PcodeGraph::Item;

std::string_view type_of(PcodeGraphKind kind) { return kind == PcodeGraphKind::ControlFlow ? decomp::kPcodeControlFlowType : decomp::kPcodeDataFlowType; }

std::shared_ptr<const graph::AttributedGraph> placeholder(PcodeGraphKind kind) {
  auto g = std::make_shared<graph::AttributedGraph>();
  g->type = std::string(type_of(kind));
  return g;
}

}  // namespace

PcodeGraphTab::PcodeGraphTab(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, Request request, QWidget* parent)
    : GraphTab(workspace, placeholder(request.kind), GraphStyle::for_type(type_of(request.kind)), parent),
      settings_(workspace.store()),
      document_(std::move(document)),
      entry_(function.entry),
      request_(std::move(request)) {
  setObjectName(QStringLiteral("PcodeGraphTab"));
  // The style it's in, and stepping to the one before or after it.
  auto* bar = bar_layout();
  styles_ = named_choice(tr("How far the decompiler has simplified it"), this);
  styles_->setObjectName(QStringLiteral("PcodeGraphStyle"));
  previous_ = bar_icon("chevron-left", tr("Previous Style"), tr("The focus kept on the same op"), this);
  next_ = bar_icon("chevron-right", tr("Next Style"), tr("The focus kept on the same op"), this);
  for (QWidget* part : std::initializer_list<QWidget*>{styles_, previous_, next_}) bar->addWidget(part);
  QWidget* row = nullptr;
  if (auto* box = qobject_cast<QVBoxLayout*>(layout())) row = add_graph_bar(this, box, bar);
  connect(previous_, &QToolButton::clicked, this, [this] { step_style(-1); });
  connect(next_, &QToolButton::clicked, this, [this] { step_style(1); });
  connect(styles_, &ChoiceChip::picked, this, [this](int i) { set_simplification_style(styles_->data_of(i).toString().toStdString()); });
  if (row != nullptr) row->setVisible(steps());
  update_bar();

  connect(view(), &GraphView::focus_changed, this, &PcodeGraphTab::vertex_focused);
  connect(view(), &GraphView::selection_changed, this, &PcodeGraphTab::vertices_selected);
  connect(this, &GraphTab::shown, this, &PcodeGraphTab::focus_kept);
  connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this] {
    result_.reset();
    request_decompile();
  });
  pcode_settings_ = workspace.store().subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (key.starts_with("graph.pcode.") || key == keys::program_graph_code_lines.name) {
        QMetaObject::invokeMethod(this, [this] {
          update_bar();
          build();
        }, Qt::QueuedConnection);
        return;
      }
    }
  });
  if (request_.at) focus_op_ = FocusOp{*request_.at, std::nullopt};
  request_decompile();
}

PcodeGraphTab::~PcodeGraphTab() = default;

const program::Function* PcodeGraphTab::function() const {
  if (document_ == nullptr || !document_->loaded()) return nullptr;
  const auto& entries = document_->listing().functions().entries();
  const auto it = entries.find(entry_);
  return it != entries.end() ? it->second : nullptr;
}

QString PcodeGraphTab::title() const {
  QString name;
  if (const program::Function* f = function(); f != nullptr && f->symbol != nullptr) name = QString::fromStdString(document_->listing().symbols().name(*f->symbol));
  QString what;
  switch (request_.kind) {
    case PcodeGraphKind::ControlFlow: what = tr("Control Flow"); break;
    case PcodeGraphKind::DataFlow: what = tr("Data Flow"); break;
    case PcodeGraphKind::Combined: what = tr("Data and Control Flow"); break;
    case PcodeGraphKind::Selected:
      what = tr("Data Flow at %1").arg(request_.at ? QString::fromStdString(program::ghidra_address_string(*request_.at)) : QString());
      break;
    case PcodeGraphKind::Slice: {
      // The slice graph's own name says what it's of.
      const graph::AttributedGraph& g = graph();
      if (!g.name.empty()) return QString::fromStdString(g.name) + (request_.style == "decompile" ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(request_.style)));
      what = request_.forward ? tr("Forward Slice") : tr("Backward Slice");
      break;
    }
  }
  QString out = what + QStringLiteral(": ") + name;
  if (request_.style != "decompile") out += QStringLiteral(" (%1)").arg(QString::fromStdString(request_.style));
  return out;
}

QString PcodeGraphTab::short_title() const {
  // A slice's own name says what it's of.
  const program::Function* f = function();
  if (request_.kind == PcodeGraphKind::Slice || f == nullptr || f->symbol == nullptr) return title();
  const QString style = request_.style == "decompile" ? QString() : QStringLiteral(", ") + QString::fromStdString(request_.style);
  return tr("%1 (%2)").arg(QString::fromStdString(document_->listing().symbols().name(*f->symbol)), kind_word() + style);
}

QString PcodeGraphTab::kind_word() const {
  switch (request_.kind) {
    case PcodeGraphKind::ControlFlow: return tr("control flow");
    case PcodeGraphKind::DataFlow: return tr("data flow");
    case PcodeGraphKind::Combined: return tr("data and control flow");
    case PcodeGraphKind::Selected: return tr("data flow at %1").arg(request_.at ? QString::fromStdString(program::ghidra_address_string(*request_.at)) : QString());
    case PcodeGraphKind::Slice: break;
  }
  return tr("slice");
}

QString PcodeGraphTab::tip() const {
  QString out = GraphTab::tip();
  if (!graph().name.empty()) out = QString::fromStdString(graph().name) + QStringLiteral("\n") + out;
  return out + QStringLiteral("\n") + tr("Simplification style: %1").arg(QString::fromStdString(request_.style));
}

std::vector<std::string> PcodeGraphTab::styles() const {
  std::vector<std::string> out;
  if (document_ == nullptr || !document_->loaded()) return out;
  const auto& roots = document_->listing().program().profile().decompiler_roots;
  for (const std::string& style : settings_of_stages()) {
    if (std::ranges::any_of(roots, [&](const compat::DecompilerRoot& r) { return r.name == style; }) && std::ranges::find(out, style) == out.end()) out.push_back(style);
  }
  // The style on show is always one of them.
  if (std::ranges::find(out, request_.style) == out.end()) out.push_back(request_.style);
  return out;
}

std::vector<std::string> PcodeGraphTab::settings_of_stages() const {
  std::vector<std::string> out;
  for (const std::string& s : settings_.get(keys::graph_pcode_stages)) out.push_back(s);
  return out;
}

void PcodeGraphTab::update_bar() {
  styles_->clear();
  const std::vector<std::string> all = styles();
  for (const std::string& s : all) styles_->add(QString::fromStdString(s), QString::fromStdString(s), tr("Simplification style: %1").arg(QString::fromStdString(s)));
  const auto at = std::ranges::find(all, request_.style);
  const int index = at != all.end() ? static_cast<int>(at - all.begin()) : -1;
  styles_->set_current(index);
  previous_->setEnabled(index > 0);
  next_->setEnabled(index >= 0 && index + 1 < static_cast<int>(all.size()));
}

void PcodeGraphTab::retarget(std::shared_ptr<ProgramDocument> document, const program::Function& function, Request request) {
  if (document != document_) {
    disconnect(document_.get(), nullptr, this, nullptr);
    document_ = std::move(document);
    connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this] {
      result_.reset();
      request_decompile();
    });
  }
  entry_ = function.entry;
  request_ = std::move(request);
  focus_op_.reset();
  if (request_.at) focus_op_ = FocusOp{*request_.at, std::nullopt};
  result_.reset();
  pcode_.reset();
  update_bar();
  Q_EMIT title_changed();
  request_decompile();
}

void PcodeGraphTab::set_simplification_style(const std::string& style) {
  if (style == request_.style || !steps()) return;
  request_.style = style;
  update_bar();
  Q_EMIT title_changed();
  request_decompile();
}

void PcodeGraphTab::step_style(int delta) {
  const std::vector<std::string> all = styles();
  const auto at = std::ranges::find(all, request_.style);
  if (at == all.end()) return;
  const auto index = (at - all.begin()) + delta;
  if (index < 0 || index >= static_cast<std::ptrdiff_t>(all.size())) return;
  set_simplification_style(all[static_cast<std::size_t>(index)]);
}

void PcodeGraphTab::link(ListingView* listing, DecompilerView* decompiler) {
  if (listing_ != nullptr) disconnect(listing_, nullptr, this, nullptr);
  if (decompiler_ != nullptr) disconnect(decompiler_, nullptr, this, nullptr);
  listing_ = listing;
  decompiler_ = decompiler;
  if (listing_ != nullptr) {
    connect(listing_, &ListingView::cursor_moved, this, &PcodeGraphTab::follow_address);
    connect(listing_, &ListingView::selection_changed, this, [this] {
      if (listing_ != nullptr) follow_selection(listing_->selection());
    });
  }
  if (decompiler_ != nullptr) {
    connect(decompiler_, &DecompilerView::token_selected, this, [this](int op, int varnode) {
      // Only the function this graph is of: the C's tree is the decompile style's.
      const std::shared_ptr<const decomp::DecodedFunction>& shown = decompiler_->function();
      if (shown == nullptr || result_ == nullptr || result_->function == nullptr || request_.style != "decompile") return;
      if (shown.get() != result_->function.get() && (!shown->tree || shown->tree->ops.empty() || function() == nullptr ||
                                                     document_->listing().function_containing(shown->tree->ops.front().address) != function())) {
        return;
      }
      follow_token(op, varnode);
    });
  }
}

decomp::PcodeGraphOptions PcodeGraphTab::options() const {
  decomp::PcodeGraphOptions o;
  o.max_code_lines = static_cast<int>(settings_.get(keys::program_graph_code_lines));
  o.branches = settings_.get(keys::graph_pcode_branches);
  o.slots = settings_.get(keys::graph_pcode_slots);
  o.variables = settings_.get(keys::graph_pcode_variables);
  return o;
}

void PcodeGraphTab::request_decompile() {
  const program::Function* f = function();
  if (f == nullptr) {
    problem_ = tr("The function is gone.");
    pcode_.reset();
    replace(placeholder(request_.kind), GraphStyle::for_type(type_of(request_.kind)));
    return;
  }
  waiting_ = true;
  const std::uint64_t asked = ++asked_;
  const QPointer<PcodeGraphTab> self(this);
  document_->decompile_style(*f, request_.style, [self, asked](std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || self->asked_ != asked) return;
    self->waiting_ = false;
    self->result_ = std::move(result);
    self->build();
  });
}

void PcodeGraphTab::build() {
  if (waiting_) return;
  const decomp::DecodedFunction* d = result_ != nullptr ? result_->function.get() : nullptr;
  const program::Function* f = function();
  if (d == nullptr || !d->tree || f == nullptr) {
    problem_ = result_ != nullptr && !result_->error.isEmpty() ? result_->error : tr("The decompiler gave no syntax tree.");
    pcode_.reset();
    auto empty = std::make_shared<graph::AttributedGraph>();
    empty->name = problem_.toStdString();
    empty->type = std::string(type_of(request_.kind));
    replace(empty, GraphStyle::for_type(empty->type));
    Q_EMIT title_changed();
    return;
  }
  problem_.clear();
  const listing::ListingModel& m = document_->listing();
  const auto global_name = [&m](std::uint64_t id) {
    const program::Symbol* s = m.symbols().find(static_cast<std::int64_t>(id));
    return s != nullptr ? m.symbols().name(*s) : std::string();
  };
  const decomp::PcodeGraphSource source{*d->tree, d->locals, m.program().addresses(), decomp::pcode_register_names(m.program()),
                                        f->symbol != nullptr ? m.symbols().name(*f->symbol) : std::string(), global_name};
  const decomp::PcodeGraphOptions o = options();
  decomp::PcodeGraph made;
  switch (request_.kind) {
    case PcodeGraphKind::ControlFlow: made = decomp::pcode_control_flow_graph(source, o, request_.at); break;
    case PcodeGraphKind::DataFlow: made = decomp::pcode_data_flow_graph(source, o); break;
    case PcodeGraphKind::Combined: made = decomp::pcode_combined_graph(source, o); break;
    case PcodeGraphKind::Selected: made = decomp::pcode_selected_graph(source, o, request_.at.value_or(f->entry)); break;
    case PcodeGraphKind::Slice: {
      const int v = d->tree->varnode(request_.varnode_ref);
      std::vector<int> from = request_.whole_variable ? decomp::pcode_variable_instances(*d->tree, v) : std::vector<int>{};
      if (from.empty() && v >= 0) from.push_back(v);
      std::string what = "varnode " + std::to_string(request_.varnode_ref);
      if (v >= 0) {
        const decomp::HighVarnode& n = d->tree->varnodes[static_cast<std::size_t>(v)];
        if (const std::string name = n.high >= 0 ? decomp::pcode_variable_name(source, n.high) : std::string(); !name.empty() && name != "UNNAMED") what = name;
      }
      made = decomp::pcode_slice_graph(source, o, from, request_.forward, what);
      break;
    }
  }
  auto g = std::make_shared<graph::AttributedGraph>(std::move(made.graph));
  made.graph = {};
  GraphStyle style = GraphStyle::for_type(g->type);
  style.label_attribute = made.label_attribute;
  style.shape_attribute = made.shape_attribute;
  style.edge_label_attribute = made.edge_label_attribute;
  style.edge_type_attribute = made.edge_type_attribute;
  if (!focus_op_ && made.focus && request_.at) focus_op_ = FocusOp{*request_.at, std::nullopt};
  pcode_ = std::make_unique<decomp::PcodeGraph>(std::move(made));
  replace(std::move(g), std::move(style));
  Q_EMIT title_changed();
}

std::optional<graph::Vertex> PcodeGraphTab::vertex_for(const FocusOp& at) const {
  if (pcode_ == nullptr || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return std::nullopt;
  const decomp::HighTree& tree = *result_->function->tree;
  if (request_.kind == PcodeGraphKind::ControlFlow) {
    // The block of the op itself; for an address alone, the first block covering it, as Ghidra's
    // PCodeCfgDisplayListener finds it.
    if (at.uniq) {
      if (const int op = decomp::pcode_matching_op(tree, at.address, *at.uniq); op >= 0) {
        if (auto v = pcode_->vertex_of(Item::Kind::Block, tree.ops[static_cast<std::size_t>(op)].block)) return v;
      }
    }
    if (const int block = decomp::pcode_block_at(tree, at.address); block >= 0) return pcode_->vertex_of(Item::Kind::Block, block);
    return std::nullopt;
  }
  // A data flow graph's op: the same one, else the nearest there, else (for an address alone) the
  // first there that's graphed.
  if (const int op = decomp::pcode_matching_op(tree, at.address, at.uniq.value_or(0)); op >= 0) {
    if (auto v = pcode_->vertex_of(Item::Kind::Op, op)) return v;
  }
  for (const int op : decomp::pcode_ops_in_order(tree)) {
    if (tree.ops[static_cast<std::size_t>(op)].address != at.address) continue;
    if (auto v = pcode_->vertex_of(Item::Kind::Op, op)) return v;
  }
  return std::nullopt;
}

graph::Vertex PcodeGraphTab::focused_vertex() const { return vertex_of(view()->focused()); }

int PcodeGraphTab::focused_varnode() const {
  const graph::Vertex v = focused_vertex();
  if (v == graph::kNoVertex || pcode_ == nullptr || v >= pcode_->items.size() || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return -1;
  const Item& item = pcode_->items[v];
  if (item.kind != Item::Kind::Varnode) return -1;
  return result_->function->tree->varnodes[static_cast<std::size_t>(item.index)].ref;
}

void PcodeGraphTab::focus_kept() {
  if (pcode_ == nullptr) return;
  std::optional<graph::Vertex> v;
  if (focus_op_) v = vertex_for(*focus_op_);
  if (!v) v = pcode_->focus;
  if (v) {
    if (const graph::Vertex d = drawn_of(*v); d != graph::kNoVertex) {
      following_ = true;
      view()->set_focused(d, true);
      following_ = false;
    }
  }
  Q_EMIT graph_ready();
}

void PcodeGraphTab::vertex_focused(graph::Vertex drawn) {
  if (following_ || pcode_ == nullptr || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  const graph::Vertex v = vertex_of(drawn);
  if (v == graph::kNoVertex || v >= pcode_->items.size()) return;
  const decomp::HighTree& tree = *result_->function->tree;
  const Item& item = pcode_->items[v];
  std::optional<program::Address> at;
  int uniq = -1, ref = -1;
  bool navigates = true;  // what Ghidra's own listener would do
  switch (item.kind) {
    case Item::Kind::Block: {
      // PCodeCfgDisplayListener.getAddress: the block's start; the op kept is its first.
      if (const auto bounds = decomp::pcode_block_bounds(tree, item.index)) at = bounds->first;
      const decomp::HighBlock& block = tree.blocks[static_cast<std::size_t>(item.index)];
      if (!block.ops.empty()) {
        const decomp::HighOp& first = tree.ops[static_cast<std::size_t>(block.ops.front())];
        uniq = static_cast<int>(first.uniq);
        if (!at) at = first.address;
      }
      break;
    }
    case Item::Kind::Op: {
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(item.index)];
      at = op.address;
      uniq = static_cast<int>(op.uniq);
      break;
    }
    case Item::Kind::Varnode: {
      // PCodeDfgDisplayListener.getAddress: the address in its id, its writer's; an input has none.
      const decomp::HighVarnode& n = tree.varnodes[static_cast<std::size_t>(item.index)];
      ref = n.ref;
      const int op = n.def >= 0 ? n.def : !n.reads.empty() ? n.reads.front() : -1;
      navigates = n.def >= 0;
      if (op >= 0) {
        at = tree.ops[static_cast<std::size_t>(op)].address;
        uniq = static_cast<int>(tree.ops[static_cast<std::size_t>(op)].uniq);
      }
      break;
    }
  }
  if (!at) return;
  focus_op_ = FocusOp{*at, uniq >= 0 ? std::optional(static_cast<std::uint32_t>(uniq)) : std::nullopt};
  const bool linked = settings_.get(keys::graph_pcode_link);
  following_ = true;  // the listing's and decompiler's echoes aren't followed
  if (listing_ != nullptr && (linked || navigates)) listing_->go_to(*at);
  if (linked && decompiler_ != nullptr && request_.style == "decompile") (void)decompiler_->show_token(item.kind == Item::Kind::Varnode ? -1 : uniq, ref);
  following_ = false;
  if (linked) Q_EMIT located(*at, uniq, ref, QString::fromStdString(request_.style));
}

void PcodeGraphTab::follow_address(program::Address a) {
  if (following_ || pcode_ == nullptr) return;
  // Ghidra's data flow listener maps no address to a vertex.
  if (!settings_.get(keys::graph_pcode_link) && request_.kind != PcodeGraphKind::ControlFlow) return;
  if (function() == nullptr || document_->listing().function_containing(a) != function()) return;
  // Where the focus is already: the listing answering a vertex focused here, or a move within it.
  if (focus_op_ && focus_op_->address == a) return;
  focus_op_ = FocusOp{a, std::nullopt};
  if (const auto v = vertex_for(*focus_op_)) {
    if (const graph::Vertex d = drawn_of(*v); d != graph::kNoVertex) {
      following_ = true;
      view()->set_focused(d, true);
      following_ = false;
    }
  }
}

void PcodeGraphTab::vertices_selected() {
  if (following_ || pcode_ == nullptr || listing_ == nullptr || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  const decomp::HighTree& tree = *result_->function->tree;
  program::AddressSet set;
  for (const graph::Vertex drawn : view()->selected()) {
    const graph::Vertex v = vertex_of(drawn);
    if (v == graph::kNoVertex || v >= pcode_->items.size()) continue;
    const Item& item = pcode_->items[v];
    if (item.kind == Item::Kind::Block) {
      if (const auto bounds = decomp::pcode_block_bounds(tree, item.index)) set.add(bounds->first, bounds->second);
    } else if (item.kind == Item::Kind::Op) {
      set.add(tree.ops[static_cast<std::size_t>(item.index)].address);
    } else if (const int def = tree.varnodes[static_cast<std::size_t>(item.index)].def; def >= 0) {
      set.add(tree.ops[static_cast<std::size_t>(def)].address);
    }
  }
  if (set.empty()) return;
  following_ = true;
  listing_->set_selection(std::move(set));
  following_ = false;
}

void PcodeGraphTab::follow_selection(const program::AddressSet& selection) {
  if (following_ || pcode_ == nullptr || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  const bool control_flow = request_.kind == PcodeGraphKind::ControlFlow;
  if (!control_flow && !settings_.get(keys::graph_pcode_link)) return;
  const decomp::HighTree& tree = *result_->function->tree;
  std::vector<graph::Vertex> drawn;
  for (graph::Vertex v = 0; v < pcode_->items.size(); ++v) {
    const Item& item = pcode_->items[v];
    bool in = false;
    if (item.kind == Item::Kind::Block) {
      const auto bounds = decomp::pcode_block_bounds(tree, item.index);
      in = bounds && selection.intersects(bounds->first, bounds->second);
    } else if (item.kind == Item::Kind::Op) {
      in = selection.contains(tree.ops[static_cast<std::size_t>(item.index)].address);
    }
    if (in) {
      if (const graph::Vertex d = drawn_of(v); d != graph::kNoVertex) drawn.push_back(d);
    }
  }
  following_ = true;
  view()->set_selected(drawn);
  following_ = false;
}

void PcodeGraphTab::follow_token(int op_uniq, int varnode_ref, const std::string& style) {
  if (following_ || pcode_ == nullptr || style != request_.style || !settings_.get(keys::graph_pcode_link)) return;
  if (result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  const decomp::HighTree& tree = *result_->function->tree;
  std::optional<graph::Vertex> v;
  const int varnode = varnode_ref >= 0 ? tree.varnode(varnode_ref) : -1;
  if (varnode >= 0 && request_.kind != PcodeGraphKind::ControlFlow) v = pcode_->vertex_of(Item::Kind::Varnode, varnode);
  int op = op_uniq >= 0 ? tree.op(static_cast<std::uint32_t>(op_uniq)) : -1;
  if (op < 0 && varnode >= 0) {
    const decomp::HighVarnode& n = tree.varnodes[static_cast<std::size_t>(varnode)];
    op = n.def >= 0 ? n.def : !n.reads.empty() ? n.reads.front() : -1;
  }
  if (op >= 0) {
    const decomp::HighOp& o = tree.ops[static_cast<std::size_t>(op)];
    focus_op_ = FocusOp{o.address, o.uniq};
    if (!v) v = vertex_for(*focus_op_);
  }
  if (!v) return;
  if (const graph::Vertex d = drawn_of(*v); d != graph::kNoVertex) {
    following_ = true;
    view()->set_focused(d, true);
    following_ = false;
  }
}

}  // namespace geryon::ui
