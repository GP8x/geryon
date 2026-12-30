// The window's side of the Data Graph and the type graph: opening them, their commands, and what
// a Data Graph tab is told when it joins the window.

#include <QItemSelectionModel>
#include <QMenu>
#include <QStatusBar>
#include <QTreeView>

#include "command_needs.hh"
#include "geryon/analysis/data_graph.hh"
#include "geryon/analysis/type_graph.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/data_graph_tab.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

void MainWindow::open_data_graph() {
  // Display Data Graph (Ghidra's Ctrl+G): on data in the listing, the outermost data holding it.
  ProgramTab* listing = editor_->current_tab();
  if (listing == nullptr || listing->view() == nullptr || listing->document() == nullptr || !listing->document()->loaded()) return;
  const program::Address at = listing->view()->cursor_address();
  const listing::ListingModel& model = listing->document()->listing();
  const std::optional<program::Address> unit = model.containing(at);
  if (!unit || model.is_instruction(*unit)) {
    refuse(tr("The Data Graph starts from data: put the cursor on some"));
    return;
  }
  auto* tab = new DataGraphTab(*workspace_, listing, at);
  if (!tab->valid()) {
    delete tab;
    return;
  }
  attach(tab);
  editor_->add_tab(tab, editor_->group_of(listing));
}

DataGraphTab* MainWindow::current_data_graph() const {
  return open_tab_of<DataGraphTab>(*editor_);
}

void MainWindow::open_type_graph(bool from_panel) {
  // Display as Graph: each type a graph of its own, as TypeGraphTask gives each a new display.
  struct Source {
    const program::DataTypeManager* types = nullptr;
    std::int64_t id = 0;
    ProgramDocument* program = nullptr;
    ArchiveDocument* archive = nullptr;
  };
  std::vector<Source> sources;
  DataTypesPanel* panel = panels_ != nullptr ? panels_->data_types() : nullptr;
  const auto panel_selection = [&] {
    if (panel == nullptr) return;
    for (const QModelIndex& index : panel->view()->selectionModel()->selectedRows()) {
      const DataTypesModel::Item item = panel->tree_model()->item(index);
      if (item.kind == DataTypesModel::NodeKind::Type && item.types != nullptr) sources.push_back({item.types, item.id, item.program, item.archive});
    }
  };
  // The panel's, when it's where the command came from; else the type editor in front's; else
  // the data at the listing's cursor's type; else the panel's selection all the same.
  if (panel != nullptr && (from_panel || panel->view()->hasFocus())) panel_selection();
  if (sources.empty()) {
    if (auto* editor = qobject_cast<TypeEditorTab*>(editor_->current_page())) {
      const TypeEditorTab::Target& t = editor->target();
      if (const std::optional<std::int64_t> id = editor->original()) {
        if (t.program != nullptr && t.program->loaded()) sources.push_back({&t.program->listing().types(), *id, t.program.get(), nullptr});
        if (t.archive != nullptr) sources.push_back({&t.archive->types(), *id, nullptr, t.archive});
      }
    }
  }
  if (sources.empty()) {
    // A type named in the C, at its cursor.
    if (auto* decompiler = qobject_cast<DecompilerTab*>(editor_->current_page()); decompiler != nullptr && decompiler->document() != nullptr) {
      const decomp::CToken* token = decompiler->view()->cursor_token();
      if (const std::optional<std::int64_t> id = token != nullptr ? decompiler->type_of(*token) : std::nullopt) {
        sources.push_back({&decompiler->document()->listing().types(), *id, decompiler->document().get(), nullptr});
      }
    }
  }
  if (sources.empty()) {
    if (ProgramTab* listing = editor_->current_tab(); listing != nullptr && listing->view() != nullptr && listing->document() != nullptr && listing->document()->loaded() &&
                                                      editor_->current_page() == listing) {
      const listing::ListingModel& model = listing->document()->listing();
      const program::Address at = listing->view()->cursor_address();
      if (const auto unit = model.containing(at)) {
        if (const auto id = model.data_type_id_at(*unit)) sources.push_back({&model.types(), *id, listing->document().get(), nullptr});
      }
    }
  }
  if (sources.empty()) panel_selection();
  const analysis::TypeGraphOptions options = type_graph_options(store_);
  int shown = 0;
  for (const Source& s : sources) {
    if (!analysis::type_graph_offered(*s.types, s.id, options)) continue;
    const listing::ListingModel* listing = s.program != nullptr && s.program->loaded() ? &s.program->listing() : nullptr;
    auto g = std::make_shared<graph::AttributedGraph>(analysis::type_graph(*s.types, s.id, options, listing));
    // A vertex double-clicked shows its type in the Data Types panel.
    QPointer<ProgramDocument> program(s.program);
    QPointer<ArchiveDocument> archive(s.archive);
    const program::DataTypeManager* types = s.types;
    std::map<std::string, std::string> paths;
    for (const auto& v : g->vertices) {
      const auto path = v.get("Path");
      paths[v.id] = path ? std::string(*path) : std::string();
    }
    if (std::ranges::any_of(paths, [](const auto& kv) { return kv.second.empty(); })) {
      // Ghidra's graph names vertices only: a composite of that name.
      for (const program::DataTypeRecord& t : types->all()) {
        if (t.kind != program::TypeKind::Composite) continue;
        const auto it = paths.find(types->name(t.id));
        if (it != paths.end() && it->second.empty()) it->second = types->path(t.id);
      }
    }
    show_graph(g, shown > 0 ? QStringLiteral("new") : QString(), [this, program, archive, paths](const QString& id) {
      DataTypesPanel* p = panels_ != nullptr ? panels_->data_types() : nullptr;
      const auto it = paths.find(id.toStdString());
      if (p == nullptr || it == paths.end() || it->second.empty()) return;
      if (!p->reveal(program, archive, it->second)) refuse(tr("%1 isn't in the Data Types panel").arg(QString::fromStdString(it->second)));
    });
    ++shown;
  }
  if (shown == 0) refuse(tr("Display as Graph graphs a structure, a union or a pointer to one: select one in the Data Types panel"));
}

void MainWindow::attach_data_graph(DataGraphTab* tab) {
  // The view's keys, and the Data Graph's own commands', work in it.
  for (QAction* a : commands_->actions()) {
    const QString id = CommandRegistry::id_of(a);
    const bool view_command = id == QStringLiteral("graph.zoom_in") || id == QStringLiteral("graph.zoom_out") || id == QStringLiteral("graph.fit") || id == QStringLiteral("graph.actual_size") ||
                              id == QStringLiteral("graph.successor") || id == QStringLiteral("graph.predecessor") || id == QStringLiteral("graph.export_image") ||
                              id == QStringLiteral("graph.export");
    if (view_command || (id.startsWith(QStringLiteral("graph.data_graph.")) && id != QStringLiteral("graph.data_graph.open"))) commands_->extend_scope(id, tab);
  }
  // Its context menu (graph.data.menu).
  connect(tab->view(), &GraphView::context_menu_requested, this, [this](graph::Vertex clicked, QPoint global) {
    ItemMenu menu(this);
    menu.set_icons(ItemMenu::Icons::OnButtons);
    // Beside the cards, nothing that's about one.
    const auto of_a_card = [](std::string_view id) { return id.starts_with("graph.data_graph.") && id != "graph.data_graph.home" && id != "graph.data_graph.relayout"; };
    bool separator = false;
    for (const std::string& id : store_.get(keys::graph_data_menu)) {
      if (id == "-") {
        separator = !menu.actions().isEmpty();
        continue;
      }
      QAction* a = clicked != graph::kNoVertex || !of_a_card(id) ? commands_->action(QString::fromStdString(id)) : nullptr;
      if (a == nullptr) continue;
      if (separator) menu.addSeparator();
      separator = false;
      menu.addAction(a);
    }
    add_context_actions(menu, QStringLiteral("graph"));
    if (!menu.actions().isEmpty()) menu.exec(global);
  });
}

void MainWindow::add_data_graph_commands() {
  const QString category = tr("Graph");
  commands_->add(QStringLiteral("graph.data_graph.open"), tr("Data Graph"), category, [this] { open_data_graph(); }, "database");
  commands_->add(QStringLiteral("graph.type_graph.open"), tr("Display Type as Graph"), category, [this] { open_type_graph(); }, "network");
  if (panels_ != nullptr) {
    if (DataTypesPanel* panel = panels_->data_types()) connect(panel, &DataTypesPanel::type_graph_requested, this, [this] { open_type_graph(true); });
  }
  // What the Data Graph's commands act on: the focused vertex of the one in front (else its root).
  // One that finds nothing to do says `nothing`.
  const auto on = [this](auto act, const QString& nothing) {
    return [this, act, nothing] {
      if (DataGraphTab* tab = current_data_graph(); tab != nullptr && !act(*tab)) refuse(nothing);
    };
  };
  commands_->add(QStringLiteral("graph.data_graph.outgoing"), tr("Add All Outgoing References"), category, on([](DataGraphTab& t) { return t.add_all_outgoing(t.current_vertex()); }, tr("Choose a vertex of data first")),
                 "arrow-right", graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.incoming"), tr("Add All Incoming References"), category, on([](DataGraphTab& t) { return t.add_all_incoming(t.current_vertex()); }, tr("Choose a vertex of data first")),
                 "arrow-left", graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.delete"), tr("Delete Selected Vertices"), category, on([](DataGraphTab& t) { return t.delete_vertices(t.selected_vertices()); }, tr("Select vertices other than the home one first")), "trash",
                 graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.set_root"), tr("Set Vertex as Original Source"), category, on([](DataGraphTab& t) { return t.set_root(t.current_vertex()); }, tr("Choose data other than the home vertex first")), {},
                 graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.reset_location"), tr("Restore Location"), category, on([](DataGraphTab& t) { return t.reset_location(t.current_vertex()); }, tr("The vertex is where it was placed")), {},
                 graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.expand_fully"), tr("Expand Fully"), category, on([](DataGraphTab& t) { return t.expand_fully(t.current_vertex()); }, tr("Choose a row that opens first")), {},
                 graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.expand_all"), tr("Expand All"), category, on([](DataGraphTab& t) { return t.expand_all(t.current_vertex()); }, tr("Nothing in it opens")), "chevrons-up-down",
                 graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.collapse_all"), tr("Collapse All"), category, on([](DataGraphTab& t) { return t.collapse_all(t.current_vertex()); }, tr("Nothing in it is open")),
                 "chevrons-down-up", graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.home"), tr("Select Home Vertex"), category, on([](DataGraphTab& t) {
    const auto stands = [&t] { return std::pair(t.view()->focused(), t.view()->destination()); };
    const auto stood = stands();
    t.select_home();
    return stands() != stood;
  }, tr("The home vertex is chosen")), "pin", graph_scope_);
  commands_->add(QStringLiteral("graph.data_graph.relayout"), tr("Relayout Graph"), category, on([](DataGraphTab& t) { return t.relayout(); }, tr("No vertex was moved")), "rotate-ccw", graph_scope_);
}

}  // namespace geryon::ui
