// The window's side of the p-code graphs: opening them from the decompiler, the Graph menu and
// the P-code panel, their commands, and linking each to the listing, the C and the P-code panel.

#include <QMenu>
#include <QStatusBar>

#include "command_needs.hh"
#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/pcode_graph_tab.hh"
#include "geryon/ui/pcode_panel.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using decomp::PcodeGraphKind;

/// The first style a stage graph opens at: graph.pcode.stages's first.
std::string first_stage(const settings::Store& store) {
  const settings::StringList stages = store.get(keys::graph_pcode_stages);
  return stages.empty() ? std::string("firstpass") : stages.front();
}

}  // namespace

PcodeGraphTab* MainWindow::current_pcode_graph() const {
  return open_tab_of<PcodeGraphTab>(*editor_);
}

PcodeGraphTab* MainWindow::open_pcode_graph(PcodeGraphKind kind, const std::string& style, int varnode_ref, bool forward) {
  // What it's of: the p-code graph in front's function, else the decompiler's, else the
  // listing's at its cursor; where: the decompiler's cursor, else the listing's.
  std::shared_ptr<ProgramDocument> document;
  const program::Function* function = nullptr;
  std::optional<program::Address> at;
  if (auto* front = qobject_cast<PcodeGraphTab*>(editor_->current_page()); front != nullptr && front->function() != nullptr) {
    document = front->document();
    function = front->function();
    if (const auto& focus = front->focus_op()) at = focus->address;
  }
  DecompilerTab* decompiler = current_decompiler();
  const auto from_decompiler = [&] {
    if (function != nullptr || decompiler == nullptr || decompiler->document() == nullptr || decompiler->function() == nullptr) return;
    document = decompiler->document();
    function = decompiler->function();
    if (decompiler->view() != nullptr) at = decompiler->view()->cursor_address();
  };
  if (editor_->current_page() == decompiler) from_decompiler();
  ProgramTab* listing = editor_->current_tab();
  if (function == nullptr && listing != nullptr && listing->view() != nullptr && listing->document() != nullptr && listing->document()->loaded()) {
    document = listing->document();
    const program::Address cursor = listing->view()->cursor_address();
    function = document->listing().function_containing(cursor);
    if (const auto unit = document->listing().containing(cursor)) at = *unit;
  }
  from_decompiler();
  if (function == nullptr || document == nullptr) {
    refuse(tr("The p-code graphs are of a function: put the cursor in one"));
    return nullptr;
  }
  if (listing == nullptr || listing->document() != document) {
    listing = nullptr;
    for (ProgramTab* t : editor_->tabs()) {
      if (t->document() == document) listing = t;
    }
  }
  if ((kind == PcodeGraphKind::Slice) && varnode_ref < 0) {
    refuse(tr("A slice graph starts from a variable or varnode: put the decompiler's cursor on one"));
    return nullptr;
  }
  PcodeGraphTab::Request request;
  request.kind = kind;
  request.style = style;
  request.at = at;
  request.varnode_ref = varnode_ref;
  request.forward = forward;
  // Graph Control Flow reads Reuse Graph (PCodeCfgAction, under a name the Graph menu doesn't
  // keep it by, so Ghidra's always makes a new one, a bug not carried over): graph.display.reuse,
  // here, in place of the control flow graph in front, else the first unpinned one. Graph Data
  // Flow never reuses.
  if (kind == PcodeGraphKind::ControlFlow && store_.get(keys::graph_display_reuse) == "reuse") {
    PcodeGraphTab* reused = nullptr;
    const auto candidate = [](EditorTab* t) {
      auto* p = qobject_cast<PcodeGraphTab*>(t);
      return p != nullptr && !p->pinned() && p->request().kind == PcodeGraphKind::ControlFlow ? p : nullptr;
    };
    reused = candidate(editor_->current_page());
    for (EditorTab* t : editor_->all_tabs()) {
      if (reused == nullptr) reused = candidate(t);
    }
    if (reused != nullptr) {
      reused->retarget(document, *function, std::move(request));
      DecompilerTab* linked = current_decompiler();
      reused->link(listing != nullptr ? listing->view() : nullptr, linked != nullptr && linked->document() == document ? linked->view() : nullptr);
      editor_->open_tab(reused);
      return reused;
    }
  }
  auto* tab = new PcodeGraphTab(*workspace_, document, *function, std::move(request));
  editor_->add_tab(tab, listing != nullptr ? editor_->group_of(listing) : nullptr);
  attach(tab);
  return tab;
}

void MainWindow::attach_pcode_graph(PcodeGraphTab* tab) {
  // The view's keys, the generic display's and the p-code graphs' own commands work in it.
  for (QAction* a : commands_->actions()) {
    const QString id = CommandRegistry::id_of(a);
    const bool view_command = id == QStringLiteral("graph.zoom_in") || id == QStringLiteral("graph.zoom_out") || id == QStringLiteral("graph.fit") || id == QStringLiteral("graph.actual_size") ||
                              id == QStringLiteral("graph.successor") || id == QStringLiteral("graph.predecessor") || id == QStringLiteral("graph.export_image") ||
                              id == QStringLiteral("graph.export") || id == QStringLiteral("graph.select_targets") || id == QStringLiteral("graph.select_sources") ||
                              id == QStringLiteral("graph.select_component") || id == QStringLiteral("graph.invert_selection") || id == QStringLiteral("graph.hide_selected") ||
                              id == QStringLiteral("graph.hide_unselected") || id == QStringLiteral("graph.show_hidden") || id == QStringLiteral("graph.filter") ||
                              id == QStringLiteral("graph.selection_as_graph");
    if (view_command || id.startsWith(QStringLiteral("graph.pcode."))) commands_->extend_scope(id, tab);
  }
  // Its context menu (graph.pcode.menu).
  connect(tab->view(), &GraphView::context_menu_requested, this, [this, tab](graph::Vertex clicked, QPoint global) {
    ItemMenu menu(this);
    menu.set_icons(ItemMenu::Icons::OnButtons);
    bool separator = false;
    for (const std::string& id : store_.get(keys::graph_pcode_menu)) {
      if (id == "-") {
        separator = !menu.actions().isEmpty();
        continue;
      }
      QAction* a = commands_->action(QString::fromStdString(id));
      if (a == nullptr || !tab->applies(id) || (clicked == graph::kNoVertex && id.starts_with("graph.pcode.slice_"))) continue;
      if (separator) menu.addSeparator();
      separator = false;
      menu.addAction(a);
    }
    add_context_actions(menu, QStringLiteral("graph"));
    if (!menu.actions().isEmpty()) menu.exec(global);
  });
  // Linked to the listing and the decompiler of its program, and to the P-code panel.
  ListingView* listing = nullptr;
  for (ProgramTab* t : editor_->tabs()) {
    if (t->document() == tab->document() && t->view() != nullptr) listing = t->view();
  }
  DecompilerTab* decompiler = current_decompiler();
  tab->link(listing, decompiler != nullptr && decompiler->document() == tab->document() ? decompiler->view() : nullptr);
  if (panels_ != nullptr && panels_->pcode() != nullptr) {
    PcodePanel* pcode = panels_->pcode();
    connect(tab, &PcodeGraphTab::located, pcode, [pcode](program::Address, int op, int varnode, const QString& style) { pcode->select_in_style(style.toStdString(), op, varnode); });
    connect(pcode, &PcodePanel::high_selected, tab, [tab](const QString& style, int op, int varnode) { tab->follow_token(op, varnode, style.toStdString()); });
  }
}

void MainWindow::add_pcode_graph_commands() {
  const QString category = tr("Graph");
  const auto open = [this](PcodeGraphKind kind) {
    return [this, kind] { (void)open_pcode_graph(kind); };
  };
  // Ghidra's decompiler actions (PCodeCfgAction, PCodeDfgAction) and its two scripts'.
  commands_->add(QStringLiteral("graph.pcode.control_flow"), tr("Graph Control Flow"), category, open(PcodeGraphKind::ControlFlow), "workflow");
  commands_->add(QStringLiteral("graph.pcode.data_flow"), tr("Graph Data Flow"), category, open(PcodeGraphKind::DataFlow), "split");
  commands_->add(QStringLiteral("graph.pcode.combined"), tr("Graph Data and Control Flow"), category, open(PcodeGraphKind::Combined));
  commands_->add(QStringLiteral("graph.pcode.selected"), tr("Graph Data Flow at the Address"), category, open(PcodeGraphKind::Selected));
  commands_->add(QStringLiteral("graph.pcode.stages"), tr("Stage Graphs"), category, [this] { (void)open_pcode_graph(PcodeGraphKind::ControlFlow, first_stage(store_)); }, "layers");
  // A slice graph: from the p-code graph in front's focused varnode, else the decompiler's
  // variable at its cursor (all of its instances).
  const auto slice = [this](bool forward) {
    return [this, forward] {
      if (auto* front = qobject_cast<PcodeGraphTab*>(editor_->current_page())) {
        if (const int ref = front->focused_varnode(); ref >= 0) {
          (void)open_pcode_graph(PcodeGraphKind::Slice, front->simplification_style(), ref, forward);
          return;
        }
      }
      DecompilerTab* decompiler = current_decompiler();
      const decomp::CToken* token = decompiler != nullptr && decompiler->view() != nullptr ? decompiler->view()->cursor_token() : nullptr;
      (void)open_pcode_graph(PcodeGraphKind::Slice, "decompile", token != nullptr ? token->varnode : -1, forward);
    };
  };
  commands_->add(QStringLiteral("graph.pcode.slice_forward"), tr("Graph Forward Slice"), category, slice(true));
  commands_->add(QStringLiteral("graph.pcode.slice_backward"), tr("Graph Backward Slice"), category, slice(false));
  // Stepping a p-code graph between simplification styles.
  commands_->add(QStringLiteral("graph.pcode.previous_style"), tr("Previous Simplification Style"), category, [this] {
    if (PcodeGraphTab* tab = current_pcode_graph()) tab->step_style(-1);
  }, "chevron-left", graph_scope_);
  commands_->add(QStringLiteral("graph.pcode.next_style"), tr("Next Simplification Style"), category, [this] {
    if (PcodeGraphTab* tab = current_pcode_graph()) tab->step_style(1);
  }, "chevron-right", graph_scope_);
  // The P-code panel's Graph button: its function in its style.
  if (panels_ != nullptr && panels_->pcode() != nullptr) {
    connect(panels_->pcode(), &PcodePanel::graph_requested, this, [this](const QString& kind, const QString& style, int varnode) {
      const std::string s = style.isEmpty() ? std::string("decompile") : style.toStdString();
      if (kind == QLatin1String("control_flow")) (void)open_pcode_graph(PcodeGraphKind::ControlFlow, s);
      if (kind == QLatin1String("data_flow")) (void)open_pcode_graph(PcodeGraphKind::DataFlow, s);
      if (kind == QLatin1String("combined")) (void)open_pcode_graph(PcodeGraphKind::Combined, s);
      if (kind == QLatin1String("stages")) (void)open_pcode_graph(PcodeGraphKind::ControlFlow, first_stage(store_));
      if (kind == QLatin1String("slice_forward") || kind == QLatin1String("slice_backward")) {
        (void)open_pcode_graph(PcodeGraphKind::Slice, s, varnode, kind == QLatin1String("slice_forward"));
      }
    });
  }
}

}  // namespace geryon::ui
