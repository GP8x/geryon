// Function Call Trees: Ghidra's CallTreeProvider, on the shared call API.

#include "geryon/program/symbols.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/call_trees_panel.hh"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSplitter>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "tree_place.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace calls = analysis::calls;

namespace {

constexpr int kNodeRole = Qt::UserRole + 40;
constexpr int kKeyRole = kNodeRole + 1;  ///< what the row is: its function, or where it leads

QString sites_text(const calls::TreeNode& n) {
  QStringList out;
  for (std::size_t i = 0; i < n.sites.size() && i < 4; ++i) out << QString::fromStdString(program::ghidra_address_string(n.sites[i]));
  if (n.sites.size() > 4) out << QObject::tr("… %n more", nullptr, static_cast<int>(n.sites.size() - 4));
  return out.join(QStringLiteral(", "));
}

QTreeWidget* make_tree(QWidget* parent, const QString& header) {
  auto* tree = new QTreeWidget(parent);
  tree->setColumnCount(2);
  tree->setHeaderLabels({header, QObject::tr("Call sites")});
  (void)use_row_design(tree);
  tree->header()->setStretchLastSection(true);
  // The names column is fitted to the rows in sight when a function is shown, as the cursor
  // moves: a function called from thousands of places would otherwise have a thousand rows
  // measured each time (Qt's default), a frame's time several times over.
  tree->header()->setResizeContentsPrecision(0);
  tree->setUniformRowHeights(true);
  tree->setContextMenuPolicy(Qt::CustomContextMenu);
  return tree;
}

}  // namespace

CallTreesPanel::CallTreesPanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  setObjectName(QStringLiteral("CallTreesPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  title_ = new PanelAbout(store_, this);
  pin_ = title_->add_pin(tr("Pin: stay on this function"));
  bar->addWidget(title_);
  filter_ = panel_filter(this);
  bar->addWidget(filter_);
  const auto button = [&](std::string_view icon_name, const QString& name) {
    QToolButton* b = bar_icon(icon_name, name, {}, this);
    bar->addWidget(b);
    return b;
  };
  QToolButton* expand = button("chevrons-up-down", tr("Expand Nodes to Depth Limit"));
  QToolButton* refresh = button("refresh-cw", tr("Refresh"));
  QToolButton* settings = button("settings", tr("Options"));
  for (QToolButton* rare : {expand, refresh, settings}) rare->setProperty("rare", true);  // under the ··· menu
  layout->addLayout(bar);
  auto* split = new QSplitter(Qt::Horizontal, this);
  incoming_ = make_tree(split, tr("Called from"));
  outgoing_ = make_tree(split, tr("Calls"));
  split->addWidget(incoming_);
  split->addWidget(outgoing_);
  stack_ = new EmptyStack(split, this);
  layout->addWidget(stack_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);
  connect(expand, &QToolButton::clicked, this, &CallTreesPanel::expand_to_depth);
  connect(refresh, &QToolButton::clicked, this, &CallTreesPanel::refresh);
  connect(pin_, &QToolButton::toggled, this, [this](bool on) {
    if (!on) cursor_moved();
  });
  // Ghidra's toggles, kept as settings (its saved tool state).
  connect(settings, &QToolButton::clicked, this, [this, settings] {
    ItemMenu menu(this);
    const auto toggle = [&](const QString& text, const settings::Key<bool>& key) {
      QAction* a = menu.addAction(text);
      a->setCheckable(true);
      a->setChecked(store_.get(key));
      connect(a, &QAction::toggled, this, [this, &key](bool on) { (void)store_.set(key.name, on, settings::Scope::User); });
    };
    toggle(tr("Unify Functions (Filter Duplicates)"), keys::call_trees_unify);
    toggle(tr("Filter Non-calls"), keys::call_trees_filter_non_calls);
    toggle(tr("Filter Thunks"), keys::call_trees_filter_thunks);
    toggle(tr("Show Namespace"), keys::call_trees_show_namespace);
    toggle(tr("Navigate on Selection"), keys::call_trees_navigate);
    menu.exec(settings->mapToGlobal(QPoint(0, settings->height())));
  });
  filtering_ = new RowsFilter(store_, filter_, nullptr, [this](const TextFilter& f) { return show_matching(f); });
  use_panel_keys(filter_, incoming_);
  for (QTreeWidget* tree : {incoming_, outgoing_}) {
    connect(tree, &QTreeWidget::itemExpanded, this, [this, tree](QTreeWidgetItem* item) {
      load(item);
      fit_name_column(tree);
    });
    connect(tree, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* item, int column) {
      const Node* n = node_of(item);
      if (n == nullptr) return;
      // The call site from the second column, else the function.
      if (column == 1 && !n->node.sites.empty()) {
        Q_EMIT activated(n->node.sites.front());
      } else if (n->node.function != nullptr) {
        Q_EMIT activated(n->node.function->entry);
      } else {
        Q_EMIT activated(n->node.target);
      }
    });
    connect(tree, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) {
      if (!store_.get(keys::call_trees_navigate)) return;
      // An incoming node at its call site in the caller; an outgoing one at what it calls.
      const Node* n = node_of(item);
      if (n == nullptr || item->parent() == nullptr) return;
      Q_EMIT activated(n->incoming ? n->node.source : n->node.function != nullptr ? n->node.function->entry : n->node.target);
    });
    connect(tree, &QTreeWidget::customContextMenuRequested, this, [this, tree](QPoint at) { item_menu(tree, at); });
    // A click goes there (a call site's, to it), and the trees stay about the function they're
    // about; a double click, or Enter, takes them along.
    connect(tree, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int column) {
      const Node* n = node_of(item);
      if (n == nullptr || item->parent() == nullptr || !click_goes(store_)) return;
      const program::Address to = column == 1 && !n->node.sites.empty() ? n->node.sites.front() : n->node.function != nullptr ? n->node.function->entry : n->node.target;
      staying_ = true;
      Q_EMIT picked(to);
      staying_ = false;
    });
  }
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (!key.starts_with("calls.trees.") && !key.starts_with("appearance.code_font.")) continue;
      QMetaObject::invokeMethod(this, [this] { build(); }, Qt::QueuedConnection);
      return;
    }
  });
  build();  // no program yet
}

CallTreesPanel::~CallTreesPanel() = default;

bool CallTreesPanel::pinned() const { return pin_->isChecked(); }

void CallTreesPanel::set_pinned(bool pinned) { pin_->setChecked(pinned); }

void CallTreesPanel::set_filter(const QString& text) { filter_->setText(text); }

calls::TreeOptions CallTreesPanel::options() const {
  calls::TreeOptions o;
  o.depth = static_cast<int>(store_.get(keys::call_trees_depth));
  o.filter_duplicates = store_.get(keys::call_trees_unify);
  o.filter_non_calls = store_.get(keys::call_trees_filter_non_calls);
  o.filter_thunks = store_.get(keys::call_trees_filter_thunks);
  o.show_namespace = store_.get(keys::call_trees_show_namespace);
  return o;
}

void CallTreesPanel::set_view(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  if (view == view_ && document == document_) return;
  view_ = view;
  if (document != document_) {
    document_ = std::move(document);
    reader_.reset();  // made when the program's loaded and wanted
    function_ = nullptr;
  }
  if (pinned() && function_ != nullptr) return;
  cursor_moved();
}

void CallTreesPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (stale_) refresh();
  if (dirty_) cursor_moved();
}

void CallTreesPanel::cursor_moved() {
  if (staying_) return;
  if (pinned() && function_ != nullptr) return;
  if (!isVisible()) {
    dirty_ = true;
    return;
  }
  dirty_ = false;
  if (reader_ == nullptr && document_ != nullptr && document_->loaded()) reader_ = std::make_unique<calls::ListingReader>(document_->listing());
  if (view_ == nullptr || reader_ == nullptr) {
    show_function(nullptr);
    return;
  }
  // CallTreeProvider.setLocation: the function holding the cursor, else the one the code there
  // refers to.
  const program::Function* f = calls::tree_function(*reader_, view_->cursor_address());
  if (f != function_) show_function(f);
}

void CallTreesPanel::refresh() {
  if (document_ == nullptr || !document_->loaded()) return;
  if (!isVisible()) {
    stale_ = true;
    return;
  }
  stale_ = false;
  // What's open stays open, by what each row is.
  const auto key = [](const QModelIndex& i) { return i.data(kKeyRole).toString(); };
  const TreePlace in(incoming_, key), out(outgoing_, key);
  // Built again from the program as it is: the function found again by its entry.
  reader_ = std::make_unique<calls::ListingReader>(document_->listing());
  function_ = document_->listing().function_at(entry_);
  build();
  in.restore();
  out.restore();
}

void CallTreesPanel::show_function(const program::Function* f) {
  function_ = f;
  if (f != nullptr) entry_ = f->entry;
  build();
}

void CallTreesPanel::build() {
  incoming_->clear();
  outgoing_->clear();
  nodes_.clear();
  if (function_ == nullptr || reader_ == nullptr) {
    title_->set({});
    footer_->clear();
    if (view_ == nullptr && !opening_.isEmpty()) {
      stack_->show_working(tr("Opening %1").arg(opening_), tr("Reading the program"));
    } else if (view_ == nullptr) {
      stack_->show_empty(EmptyPicture::Tree, tr("No program open"), tr("Open a program to see what its functions call and what calls them."));
    } else {
      stack_->show_empty(EmptyPicture::Tree, tr("No function here"), tr("Put the cursor in a function to see its callers and what it calls."));
    }
    return;
  }
  stack_->show_content();
  const calls::TreeOptions o = options();
  title_->set({}, QString::fromStdString(calls::outgoing_root_name(*reader_, *function_, o)).section(QStringLiteral(" - "), 1));
  // The roots, the function's name over both; their children at once.
  for (const bool in : {true, false}) {
    Node root;
    root.incoming = in;
    root.node.kind = in ? calls::NodeKind::Incoming : calls::NodeKind::Outgoing;
    root.node.function = function_;
    root.node.target = function_->entry;
    root.node.name = (in ? tr("Incoming calls") : tr("Outgoing calls")).toStdString();
    QTreeWidgetItem* item = add(nullptr, std::move(root));
    (in ? incoming_ : outgoing_)->addTopLevelItem(item);
    item->setExpanded(true);
  }
  apply_filter();
  for (QTreeWidget* tree : {incoming_, outgoing_}) fit_name_column(tree);
}

CallTreesPanel::Node* CallTreesPanel::node_of(QTreeWidgetItem* item) {
  if (item == nullptr) return nullptr;
  bool ok = false;
  const qulonglong i = item->data(0, kNodeRole).toULongLong(&ok);
  return ok && i < nodes_.size() ? nodes_[i].get() : nullptr;
}

QTreeWidgetItem* CallTreesPanel::add(QTreeWidgetItem* parent, Node node) {
  auto* item = new QTreeWidgetItem;
  const bool recursive = node.node.function != nullptr && calls::in_path(node.path, node.node.function);
  QString text = QString::fromStdString(node.node.name);
  if (recursive) text += tr(" (recursive)");
  item->setText(0, text);
  item->setFont(0, code_font());
  item->setText(1, sites_text(node.node));
  QString tip;
  if (node.node.kind == calls::NodeKind::External) tip = tr("External function");
  if (node.node.kind == calls::NodeKind::DeadEnd) tip = tr("A reference to no function");
  if (!node.node.call && node.node.kind != calls::NodeKind::DeadEnd && parent != nullptr) tip = tr("Referenced, not called");
  if (!tip.isEmpty()) item->setToolTip(0, tip);
  item->setData(0, kNodeRole, static_cast<qulonglong>(nodes_.size()));
  item->setData(0, kKeyRole, parent == nullptr ? QStringLiteral("root") : QString::fromStdString((node.node.function != nullptr ? node.node.function->entry : node.node.target).str()));
  if (!node.node.sites.empty()) {
    item->setData(1, LookRole, static_cast<int>(CellLook::Address));
    item->setData(1, LinkRole, true);
  }
  // What the function is, its mark before its name.
  if (node.node.function != nullptr && node.node.function->symbol != nullptr && document_ != nullptr && document_->loaded()) {
    const RowKind kind = symbol_kind(document_->listing(), *node.node.function->symbol);
    item->setData(0, KindRole, static_cast<int>(kind.kind));
    item->setData(0, GenericRole, kind.generic);
  }
  // What can be opened shows that it can before its children are found.
  if (node.node.expandable()) item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
  nodes_.push_back(std::make_unique<Node>(std::move(node)));
  if (parent != nullptr) parent->addChild(item);
  return item;
}

void CallTreesPanel::load(QTreeWidgetItem* item) {
  Node* n = node_of(item);
  if (n == nullptr || n->loaded || !n->node.expandable() || n->node.function == nullptr || reader_ == nullptr) return;
  n->loaded = true;
  const calls::TreeOptions o = options();
  const calls::TreeChildren children = n->incoming ? calls::incoming_children(*reader_, *n->node.function, o) : calls::outgoing_children(*reader_, *n->node.function, o);
  std::vector<const program::Function*> path = n->path;
  path.push_back(n->node.function);
  const bool incoming = n->incoming;
  for (const calls::TreeNode& c : children.nodes) {
    Node child;
    child.node = c;
    child.incoming = incoming;
    child.path = path;
    add(item, std::move(child));
  }
  if (children.nodes.empty()) item->setChildIndicatorPolicy(QTreeWidgetItem::DontShowIndicatorWhenChildless);
  if (!filter_->text().isEmpty()) apply_filter();
}

void CallTreesPanel::expand_to_depth() {
  // CallNode.loadAll: each node down to the depth limit opened, but not past a recursive one.
  const calls::TreeOptions o = options();
  for (QTreeWidget* tree : {incoming_, outgoing_}) {
    std::vector<std::pair<QTreeWidgetItem*, int>> stack;
    for (int i = 0; i < tree->topLevelItemCount(); ++i) stack.emplace_back(tree->topLevelItem(i), 1);
    while (!stack.empty()) {
      auto [item, length] = stack.back();
      stack.pop_back();
      const Node* n = node_of(item);
      if (n == nullptr || !calls::loads_children(length, o)) continue;
      if (length > 1 && n->node.function != nullptr && calls::in_path(n->path, n->node.function)) continue;
      load(item);
      item->setExpanded(true);
      for (int i = 0; i < item->childCount(); ++i) stack.emplace_back(item->child(i), length + 1);
    }
  }
}

void CallTreesPanel::apply_filter() { filtering_->run(); }

int CallTreesPanel::show_matching(const TextFilter& f) {
  // A node shows when its name has the text, or one below it (found so far) does.
  int matching = 0;
  const auto visit = [&](const auto& self, QTreeWidgetItem* item) -> bool {
    bool any = false;
    for (int i = 0; i < item->childCount(); ++i) any = self(self, item->child(i)) || any;
    const bool mine = f.empty() || f.matches(item->text(0)) || item->parent() == nullptr;
    if (mine && item->parent() != nullptr) ++matching;
    item->setData(0, MatchRole, f.empty() || item->parent() == nullptr ? QVariant() : QVariant::fromValue(f.spans(item->text(0))));
    item->setHidden(!(mine || any));
    return mine && item->parent() != nullptr ? true : any;
  };
  for (QTreeWidget* tree : {incoming_, outgoing_}) {
    for (int i = 0; i < tree->topLevelItemCount(); ++i) visit(visit, tree->topLevelItem(i));
  }
  // Over both trees, with a function in them: nothing in either.
  const bool filled = incoming_->topLevelItemCount() + outgoing_->topLevelItemCount() > 0;
  if (filled && matching == 0 && !f.empty()) {
    stack_->show_empty(EmptyPicture::Search, tr("Nothing matches \"%1\"").arg(filter_->text()), tr("No call opened so far has it in its name."), {filtering_->clear_action()}, false);
  } else if (filled) {
    stack_->show_content();
  }
  say_count();
  return matching;
}

void CallTreesPanel::say_count() {
  // What's under each root: a node further down is said with the one it's under.
  QStringList parts;
  const auto count = [&parts](const QTreeWidget* tree, const QString& many, const QString& one) {
    const QTreeWidgetItem* root = tree->topLevelItem(0);
    if (root == nullptr) return;
    int shown = 0;
    for (int i = 0; i < root->childCount(); ++i) shown += root->child(i)->isHidden() ? 0 : 1;
    parts << count_words(shown, root->childCount(), many, one);
  };
  count(incoming_, tr("callers"), tr("caller"));
  count(outgoing_, tr("callees"), tr("callee"));
  footer_->set_text(parts.join(QStringLiteral(" \u00b7 ")));
}

void CallTreesPanel::item_menu(QTreeWidget* tree, QPoint at) {
  QTreeWidgetItem* item = tree->itemAt(at);
  const Node* n = node_of(item);
  if (n == nullptr) return;
  ItemMenu menu(this);
  if (n->node.function != nullptr) {
    const program::Address entry = n->node.function->entry;
    menu.addAction(tr("Go to the Function"), this, [this, entry] { Q_EMIT activated(entry); });
    const program::Function* f = n->node.function;
    menu.addAction(tr("Show Call Trees for It"), this, [this, f] {
      set_pinned(true);
      show_function(f);
    });
  }
  if (!n->node.sites.empty()) {
    ItemMenu* sites = menu.addMenu(tr("Go to a Call Site"));
    for (const program::Address& a : n->node.sites) sites->addAction(QString::fromStdString(a.str()), this, [this, a] { Q_EMIT activated(a); });
  }
  if (n->node.expandable()) {
    menu.addAction(tr("Expand Nodes to Depth Limit"), this, [this] { expand_to_depth(); });
  }
  // CallTreeProvider's Collapse All, and Select Call Source and Destination: over the tree's
  // selected nodes, their call sites, or their functions' bodies, made the listing's selection.
  menu.addAction(tr("Collapse All"), this, [tree] { tree->collapseAll(); });
  menu.addSeparator();
  for (const bool sources : {true, false}) {
    menu.addAction(sources ? tr("Select Call Sources") : tr("Select Call Destinations"), this, [this, tree, sources] {
      if (view_ == nullptr) return;
      program::AddressSet chosen;
      for (QTreeWidgetItem* i : tree->selectedItems()) {
        const Node* each = node_of(i);
        if (each == nullptr) continue;
        if (sources) {
          for (const program::Address& a : each->node.sites) {
            const auto unit = view_->model().defined_unit(a);
            chosen.add(unit ? unit->first : a, unit ? unit->last : a);
          }
        } else if (each->node.function != nullptr) {
          for (const auto& [first, last] : each->node.function->body) chosen.add(first, last);
        }
      }
      if (!chosen.empty()) view_->set_selection(chosen);
    });
  }
  menu.exec(tree->viewport()->mapToGlobal(at));
}

}  // namespace geryon::ui
