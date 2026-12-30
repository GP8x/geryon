#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/program_trees_panel.hh"

#include <QAction>
#include <QAbstractItemModel>
#include <QHBoxLayout>
#include <QEvent>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMimeData>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QStackedWidget>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QVBoxLayout>
#include <algorithm>
#include <functional>
#include <map>
#include <set>

#include "geryon/analysis/block_models.hh"
#include "geryon/analysis/overlays.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/organize.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"
#include "tree_place.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

using program::Address;
using program::AddressSet;

struct ProgramTreesPanel::Node {
  bool fragment = false;
  std::int64_t id = 0;  ///< a module's id, or a fragment's (positive)
  QString name;
  std::optional<QString> comment;
  int parents = 1;  ///< how many folders hold it
  Node* parent = nullptr;
  int row = 0;
  std::vector<std::unique_ptr<Node>> children;
  AddressSet set;

  [[nodiscard]] QString path() const {
    if (parent == nullptr) return QStringLiteral("/");
    const QString above = parent->path();
    return (above == QLatin1String("/") ? above : above + QLatin1Char('/')) + name;
  }
  [[nodiscard]] std::int64_t group() const { return fragment ? -id : id; }
};

/// An Organize asked from the panel, while it runs, waits its turn, or waits for analysis.
struct ProgramTreesPanel::Organizing {
  CopyTaskId id = 0;  ///< none while it waits for analysis
  QPointer<ProgramDocument> document;
  QString title;  ///< its line's and its row's: "Organizing heap_lists by Dominance"
  bool stopping = false;
  std::uint64_t serial = 0;
  /// Waiting for analysis to be over, then started with these options.
  bool waiting = false;
  changeset::OrganizeOptions options{};
  QMetaObject::Connection analysis_over{};
};

namespace {

/// A fragment as a pick's row: its name, its folder and its size.
PickRow fragment_row(const ProgramTreesPanel::Node& m) {
  const std::uint64_t bytes = m.set.count();
  return {m.name, m.parent != nullptr ? m.parent->path() : QString(), QObject::tr("%n byte(s)", nullptr, static_cast<int>(bytes))};
}

constexpr int kName = 0, kSize = 1, kStart = 2, kColumns = 3;
const QString kMime = QStringLiteral("application/x-geryon-tree-path");

changeset::Item tree_item(std::string op, changeset::Value::Object fields) {
  changeset::Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return item;
}

changeset::Value text(const QString& s) { return changeset::Value::text(s.toStdString()); }

}  // namespace

/// The nodes of one tree, a group shown under each folder that holds it.
class ProgramTreesModel : public QAbstractItemModel {
 public:
  using Node = ProgramTreesPanel::Node;
  std::function<void(Node*, const QString&)> renamed;
  std::function<void(const QString& path, Node* onto, int row, bool copy)> dropped;

  void reset(std::unique_ptr<Node> root) {
    beginResetModel();
    root_ = std::move(root);
    endResetModel();
  }
  [[nodiscard]] Node* root() const { return root_.get(); }
  [[nodiscard]] Node* node(const QModelIndex& i) const { return i.isValid() ? static_cast<Node*>(i.internalPointer()) : nullptr; }
  [[nodiscard]] QModelIndex index_of(Node* n) const {
    if (n == nullptr) return {};
    return createIndex(n->row, 0, n);
  }
  [[nodiscard]] Node* find(const QString& path) const {
    if (root_ == nullptr) return nullptr;
    if (path == QLatin1String("/")) return root_.get();
    Node* at = root_.get();
    for (const QString& part : path.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
      auto it = std::ranges::find_if(at->children, [&](const std::unique_ptr<Node>& c) { return c->name == part; });
      if (it == at->children.end()) return nullptr;
      at = it->get();
    }
    return at;
  }

  QModelIndex index(int row, int column, const QModelIndex& parent) const override {
    if (root_ == nullptr || row < 0 || column < 0 || column >= kColumns) return {};
    if (!parent.isValid()) return row == 0 ? createIndex(0, column, root_.get()) : QModelIndex();
    Node* p = node(parent);
    if (p == nullptr || row >= static_cast<int>(p->children.size())) return {};
    return createIndex(row, column, p->children[static_cast<std::size_t>(row)].get());
  }
  QModelIndex parent(const QModelIndex& child) const override {
    Node* n = node(child);
    if (n == nullptr || n->parent == nullptr) return {};
    return createIndex(n->parent->row, 0, n->parent);
  }
  int rowCount(const QModelIndex& parent) const override {
    if (root_ == nullptr) return 0;
    if (!parent.isValid()) return 1;
    if (parent.column() != 0) return 0;
    return static_cast<int>(node(parent)->children.size());
  }
  int columnCount(const QModelIndex&) const override { return kColumns; }
  QVariant headerData(int section, Qt::Orientation o, int role) const override {
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
      case kName: return QObject::tr("Name");
      case kSize: return QObject::tr("Size");
      case kStart: return QObject::tr("Start");
      default: return {};
    }
  }
  QVariant data(const QModelIndex& i, int role) const override {
    Node* n = node(i);
    if (n == nullptr) return {};
    if (role == Qt::DisplayRole || role == Qt::EditRole) {
      switch (i.column()) {
        case kName: return n->name;
        case kSize: return n->set.empty() ? QString() : number_text(n->set.count());
        case kStart: return n->set.empty() ? QString() : QString::fromStdString(program::ghidra_address_string(n->set.first()));
        default: return {};
      }
    }
    if (role == Qt::DecorationRole && i.column() == kName) {
      return icon(n->fragment ? "file" : (n->parent == nullptr ? "folder-tree" : "folder"));
    }
    if (role == Qt::ToolTipRole && i.column() == kName) {
      QStringList lines{n->path()};
      if (n->parents > 1) lines << QObject::tr("In %1 folders").arg(n->parents);
      if (n->comment && !n->comment->isEmpty()) lines << *n->comment;
      if (n->fragment) lines << QObject::tr("%n range(s)", nullptr, static_cast<int>(n->set.ranges().size()));
      return lines.join(QLatin1Char('\n'));
    }
    if (role == Qt::FontRole && i.column() == kName && n->parents > 1) {
      QFont f;
      f.setItalic(true);  // shown in more than one place
      return f;
    }
    if (role == Qt::TextAlignmentRole && i.column() == kSize) return QVariant(Qt::AlignRight | Qt::AlignVCenter);
    if (role == Qt::FontRole && i.column() == kStart) return code_font();
    return {};
  }
  Qt::ItemFlags flags(const QModelIndex& i) const override {
    Node* n = node(i);
    if (n == nullptr) return Qt::ItemIsDropEnabled;
    Qt::ItemFlags f = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
    if (i.column() == kName) f |= Qt::ItemIsEditable;
    if (n->parent != nullptr) f |= Qt::ItemIsDragEnabled;
    if (!n->fragment) f |= Qt::ItemIsDropEnabled;
    return f;
  }
  bool setData(const QModelIndex& i, const QVariant& value, int role) override {
    Node* n = node(i);
    if (n == nullptr || role != Qt::EditRole || i.column() != kName) return false;
    const QString name = value.toString().trimmed();
    if (name.isEmpty() || name == n->name) return false;
    if (renamed) renamed(n, name);
    return false;  // the tree is read again once the rename is applied
  }
  Qt::DropActions supportedDropActions() const override { return Qt::MoveAction | Qt::CopyAction; }
  QStringList mimeTypes() const override { return {kMime}; }
  QMimeData* mimeData(const QModelIndexList& list) const override {
    for (const QModelIndex& i : list) {
      if (Node* n = node(i); n != nullptr && n->parent != nullptr) {
        auto* m = new QMimeData;
        m->setData(kMime, n->path().toUtf8());
        return m;
      }
    }
    return nullptr;
  }
  bool dropMimeData(const QMimeData* data, Qt::DropAction action, int row, int, const QModelIndex& parent) override {
    if (data == nullptr || !data->hasFormat(kMime) || dropped == nullptr) return false;
    Node* onto = node(parent);
    if (onto == nullptr) return false;
    dropped(QString::fromUtf8(data->data(kMime)), onto, row, action == Qt::CopyAction);
    return false;  // read again once applied
  }

 private:
  std::unique_ptr<Node> root_;
};

ProgramTreesPanel::ProgramTreesPanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // The bar: the tree shown, the filter, the trees' menu and the follow toggle.
  QHBoxLayout* bar = bar_layout();
  picker_ = new ChoiceChip(tr("The program tree shown"), this);
  bar->addWidget(picker_);
  filter_ = panel_filter(this);
  setFocusProxy(filter_);
  bar->addWidget(filter_);
  QToolButton* trees = bar_icon("folder-tree", tr("Trees"), tr("make, rename or delete a tree"), this);
  trees->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(trees);
  menu->addAction(tr("New Tree"), this, &ProgramTreesPanel::new_tree);
  menu->addAction(tr("Rename Tree…"), this, &ProgramTreesPanel::rename_tree);
  menu->addAction(tr("Delete Tree"), this, &ProgramTreesPanel::delete_tree);
  trees->setMenu(menu);
  bar->addWidget(trees);
  // Ghidra's navigation toggle: the fragment the cursor is in, selected as it moves.
  bar->addWidget(follow_toggle(store_, keys::program_trees_follow, this));
  layout->addLayout(bar);
  // While the program shown is being organized: what's under way over the tree, which stays in
  // use meanwhile, and Stop.
  organizing_bar_ = new QWidget(this);
  organizing_bar_->setObjectName(QStringLiteral("ProgramTreesOrganizing"));
  auto* organizing_row = new QHBoxLayout(organizing_bar_);
  organizing_row->setContentsMargins(space(Space::XS), 0, space(Space::XS), space(Space::XS));
  organizing_row->setSpacing(space(Space::XS));
  organizing_row->addWidget(new ProgressMark(organizing_bar_));
  organizing_text_ = new QLabel(organizing_bar_);
  organizing_text_->setObjectName(QStringLiteral("ProgramTreesOrganizingText"));
  organizing_text_->setProperty("quiet", true);
  // A narrow panel cuts the line short rather than growing for it.
  organizing_text_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  organizing_row->addWidget(organizing_text_, 1);
  organizing_stop_ = new QPushButton(icon("circle-stop", "ui.secondary_text"), tr("Stop"), organizing_bar_);
  organizing_stop_->setObjectName(QStringLiteral("ProgramTreesOrganizingStop"));
  organizing_stop_->setProperty("quiet", true);
  organizing_stop_->setFocusPolicy(Qt::NoFocus);
  organizing_stop_->setCursor(Qt::PointingHandCursor);
  organizing_row->addWidget(organizing_stop_);
  organizing_bar_->hide();
  layout->addWidget(organizing_bar_);
  connect(organizing_stop_, &QPushButton::clicked, this, [this] {
    const ProgramDocument* shown = document_.lock().get();
    const auto it = std::ranges::find_if(organizing_, [&](const Organizing& o) { return shown != nullptr && o.document.data() == shown; });
    if (it == organizing_.end()) return;
    if (it->waiting) {
      // Waiting for analysis: it never runs.
      QObject::disconnect(it->analysis_over);
      organizing_.erase(it);
      show_organizing();
      return;
    }
    it->stopping = true;  // Stop is off until it has stopped; its row says Stopping meanwhile
    // A queued one's `done` runs inside this, and the list changes.
    stop_copy_task(it->id);
    show_organizing();
  });

  model_ = new ProgramTreesModel;
  model_->setParent(this);
  proxy_ = new TextFilterProxy(kName, this);
  proxy_->setSourceModel(model_);
  view_ = new QTreeView(this);
  view_->setModel(proxy_);
  view_->setUniformRowHeights(true);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  view_->setEditTriggers(QAbstractItemView::EditKeyPressed);
  view_->setDragDropMode(QAbstractItemView::DragDrop);
  view_->setDefaultDropAction(Qt::MoveAction);
  view_->setDropIndicatorShown(true);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  view_->header()->setStretchLastSection(false);
  view_->header()->setSectionResizeMode(kName, QHeaderView::Stretch);
  view_->header()->setSectionResizeMode(kSize, QHeaderView::ResizeToContents);
  // Start as wide as a usual address: fitted to its longest (an overlay's, a file's), a narrow pane
  // left the names no room. A longer one is cut; a double-click shows it whole in the listing.
  view_->header()->setSectionResizeMode(kStart, QHeaderView::Interactive);
  start_width_ = QFontMetrics(code_font()).horizontalAdvance(QStringLiteral("0000000000")) + 2 * space(Space::S);
  view_->header()->resizeSection(kStart, start_width_);
  view_->viewport()->installEventFilter(this);
  connect(proxy_, &QAbstractItemModel::modelReset, this, &ProgramTreesPanel::fit_columns);
  empty_ = new EmptyState(this);
  new_tree_ = new QAction(tr("New Tree"), this);
  connect(new_tree_, &QAction::triggered, this, &ProgramTreesPanel::new_tree);
  stack_ = new QStackedWidget(this);
  stack_->addWidget(empty_);
  stack_->addWidget(view_);
  layout->addWidget(stack_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  // Edits from the model's own calls (an inline rename, a drop) are applied once the view is
  // done with them: they make the nodes again.
  const auto later = [this](std::string label, std::vector<changeset::Item> items) {
    QMetaObject::invokeMethod(this, [this, label = std::move(label), items = std::move(items)]() mutable {
      if (const QString error = apply(label, std::move(items)); !error.isEmpty()) Q_EMIT message(error);
    }, Qt::QueuedConnection);
  };
  model_->renamed = [this, later](Node* n, const QString& name) {
    later("Rename " + n->name.toStdString(), {tree_item("group_rename", {{"name", text(n->name)}, {"new_name", text(name)}, {"tree", text(tree())}})});
  };
  model_->dropped = [this, later](const QString& path, Node* onto, int row, bool copy) {
    Node* n = model_->find(path);
    if (n == nullptr || n->parent == nullptr || onto->fragment) return;
    std::vector<changeset::Item> items;
    const QString t = tree();
    if (copy) {
      changeset::Value::Object f{{"name", text(n->name)}, {"tree", text(t)}};
      if (onto->parent != nullptr) f.emplace_back("parent", text(onto->name));
      items.push_back(tree_item("group_link", std::move(f)));
    } else if (onto != n->parent) {
      changeset::Value::Object f{{"name", text(n->name)}, {"tree", text(t)}};
      if (n->parent->parent != nullptr) f.emplace_back("from", text(n->parent->name));
      if (onto->parent != nullptr) f.emplace_back("to", text(onto->name));
      items.push_back(tree_item("group_reparent", std::move(f)));
    }
    // Dropped between two rows: put where it fell, which counts the one it leaves when it moves
    // within the folder.
    if (row >= 0) {
      int index = row;
      if (!copy && onto == n->parent && n->row < row) --index;
      if (copy || onto != n->parent) index = std::min(index, static_cast<int>(onto->children.size()));
      changeset::Value::Object f{{"name", text(n->name)}, {"index", changeset::Value::integer(index)}, {"tree", text(t)}};
      if (onto->parent != nullptr) f.emplace_back("parent", text(onto->name));
      items.push_back(tree_item("group_move", std::move(f)));
    }
    if (items.empty()) return;
    later(copy ? "Copy " + n->name.toStdString() : "Move " + n->name.toStdString(), std::move(items));
  };

  connect(picker_, &ChoiceChip::current_changed, this, [this] {
    if (!picking_) rebuild(picker_->current_text(), QString());
  });
  use_panel_keys(filter_, view_);
  unfiltered_ = new FilterPlace(view_, [](const QModelIndex& i) { return i.data().toString(); });
  filtering_ = new RowsFilter(store_, filter_, view_, [this](const TextFilter& f) {
    unfiltered_->before(!f.empty());
    proxy_->set(f);
    if (!f.empty()) view_->expandAll();
    unfiltered_->after(!f.empty());
    int shown = 0, all = 0;
    const std::function<void(const Node&)> count = [&](const Node& n) {
      if (n.fragment) {
        ++all;
        if (f.empty() || f.matches(n.name)) ++shown;
      }
      for (const auto& c : n.children) count(*c);
    };
    if (const Node* root = model_->root(); root != nullptr) count(*root);
    all == 0 ? footer_->clear() : footer_->set_count(shown, all, tr("fragments"), tr("fragment"));
    return proxy_->rowCount();
  });
  connect(view_, &QTreeView::activated, this, [this](const QModelIndex& i) {
    Node* n = model_->node(proxy_->mapToSource(i));
    if (n == nullptr || n->set.empty()) return;
    if (store_.get(keys::program_trees_double_click)) {
      const QString label = tree() + QStringLiteral(": ") + n->path();
      if (store_.get(keys::program_trees_view) == "ghidra") {
        Q_EMIT view_wanted(n->set, label);
      } else {
        Q_EMIT scope_wanted(n->set, label);
      }
      return;
    }
    Q_EMIT activated(n->set.first());
  });
  connect(view_, &QTreeView::clicked, this, [this](const QModelIndex& i) {
    if (!click_goes(store_)) return;
    Node* n = model_->node(proxy_->mapToSource(i));
    if (n != nullptr && !n->set.empty()) Q_EMIT picked(n->set.first());
  });
  connect(view_, &QTreeView::customContextMenuRequested, this, &ProgramTreesPanel::show_menu);
  // What's open and current is kept a moment after it changes.
  keep_timer_ = new QTimer(this);
  keep_timer_->setSingleShot(true);
  keep_timer_->setInterval(400);
  connect(keep_timer_, &QTimer::timeout, this, &ProgramTreesPanel::keep_state);
  const auto keep_soon = [this] {
    if (!restoring_ && !picking_) keep_timer_->start();
  };
  connect(view_, &QTreeView::expanded, this, keep_soon);
  connect(view_, &QTreeView::collapsed, this, keep_soon);
  connect(view_->selectionModel(), &QItemSelectionModel::currentChanged, this, keep_soon);
  show_none();
}

void ProgramTreesPanel::fit_columns() {
  // The names first: Start goes, then Size, where a short name wouldn't have its room beside them.
  QHeaderView* header = view_->header();
  int room = view_->viewport()->width() - 18 * view_->fontMetrics().averageCharWidth();
  room -= std::max(header->sectionSizeHint(kSize), static_cast<const QAbstractItemView*>(view_)->sizeHintForColumn(kSize));
  header->setSectionHidden(kSize, room < 0);
  if (room >= 0) room -= header->isSectionHidden(kStart) ? start_width_ : header->sectionSize(kStart);
  if (!header->isSectionHidden(kStart)) start_width_ = header->sectionSize(kStart);
  header->setSectionHidden(kStart, room < 0);
}

bool ProgramTreesPanel::eventFilter(QObject* watched, QEvent* event) {
  if (watched == view_->viewport() && event->type() == QEvent::Resize) fit_columns();
  return QWidget::eventFilter(watched, event);
}

void ProgramTreesPanel::set_opening(const QString& name) {
  opening_ = name;
  if (document_.lock() == nullptr) show_none();
}

void ProgramTreesPanel::show_none() {
  picker_->hide();  // no trees to choose from
  if (!opening_.isEmpty()) {
    empty_->set_working(tr("Opening %1").arg(opening_), tr("Reading the program"));
  } else {
    empty_->set_empty(EmptyPicture::Tree, tr("No program open"), tr("Open a program to see its trees: its memory grouped into folders and fragments."));
  }
  stack_->setCurrentWidget(empty_);
  footer_->clear();
}

ProgramTreesPanel::~ProgramTreesPanel() = default;

void ProgramTreesPanel::hideEvent(QHideEvent* event) {
  keep_state();
  QWidget::hideEvent(event);
}

void ProgramTreesPanel::set_document(const std::shared_ptr<ProgramDocument>& given, ListingView* view) {
  // A program with no listing in front (still loading, or a decompiler's tab) shows nothing.
  const std::shared_ptr<ProgramDocument> document = view != nullptr && given != nullptr && given->loaded() ? given : nullptr;
  const bool same = document != nullptr && document == document_.lock();
  if (!same) keep_state();
  document_ = document;
  listing_ = view;
  show_organizing();
  if (same) return;
  // The tree shown and the folders open last time.
  QString tree_name, current;
  std::set<QString> open;
  if (document != nullptr) {
    const QJsonObject kept = document->ui_state(QStringLiteral("program_trees"));
    tree_name = kept.value(QStringLiteral("tree")).toString();
    current = kept.value(QStringLiteral("current")).toString();
    for (const QJsonValue& v : kept.value(QStringLiteral("open")).toArray()) open.insert(v.toString());
  }
  restoring_ = std::move(open);
  rebuild(tree_name, current);
  restoring_.reset();
}

void ProgramTreesPanel::keep_state() {
  const std::shared_ptr<ProgramDocument> document = document_.lock();
  if (document == nullptr || model_->root() == nullptr) return;
  QJsonArray open;
  std::function<void(Node*)> walk = [&](Node* n) {
    const QModelIndex i = proxy_->mapFromSource(model_->index_of(n));
    if (i.isValid() && view_->isExpanded(i)) open.append(n->path());
    for (auto& c : n->children) {
      if (!c->fragment) walk(c.get());
    }
  };
  walk(model_->root());
  document->set_ui_state(QStringLiteral("program_trees"), QJsonObject{{QStringLiteral("tree"), tree()}, {QStringLiteral("current"), current_path()}, {QStringLiteral("open"), open}});
}

QString ProgramTreesPanel::tree() const { return picker_->current_text(); }

QStringList ProgramTreesPanel::trees() const {
  QStringList out;
  for (int i = 0; i < picker_->count(); ++i) out << picker_->text_of(i);
  return out;
}

void ProgramTreesPanel::show_tree(const QString& name) {
  picker_->set_current(picker_->find_text(name));
}

void ProgramTreesPanel::refresh() {
  rebuild(tree(), current_path());
}

void ProgramTreesPanel::rebuild(const QString& keep_tree, const QString& keep_path) {
  const std::shared_ptr<ProgramDocument> document = document_.lock();
  if (document == nullptr) {
    model_->reset(nullptr);
    picking_ = true;
    picker_->clear();
    picking_ = false;
    show_none();
    return;
  }
  // What's open now (or was last time), to open again.
  std::set<QString> open = restoring_.value_or(std::set<QString>{});
  if (!restoring_ && model_->root() != nullptr) {
    std::function<void(Node*)> walk = [&](Node* n) {
      const QModelIndex i = proxy_->mapFromSource(model_->index_of(n));
      if (i.isValid() && view_->isExpanded(i)) open.insert(n->path());
      for (auto& c : n->children) {
        if (!c->fragment) walk(c.get());
      }
    };
    walk(model_->root());
  }
  auto trees = document->program().program_trees();
  if (!trees) {
    empty_->set_empty(EmptyPicture::Tree, tr("Can't read the trees"), QString::fromStdString(trees.error().message));
    stack_->setCurrentWidget(empty_);
    footer_->clear();
  footer_->clear();
    return;
  }
  picking_ = true;
  picker_->clear();
  for (const program::ProgramTree& t : *trees) picker_->add(QString::fromStdString(t.name));
  int index = keep_tree.isEmpty() ? 0 : picker_->find_text(keep_tree);
  if (index < 0) index = 0;
  picker_->set_current(index);
  picking_ = false;
  picker_->setVisible(!trees->empty());
  if (trees->empty()) {
    model_->reset(nullptr);
    empty_->set_empty(EmptyPicture::Tree, tr("No program trees"), tr("A tree groups the program's memory into folders and fragments. A new one starts with a fragment for each memory block."),
                      {new_tree_});
    stack_->setCurrentWidget(empty_);
    footer_->clear();
  footer_->clear();
    return;
  }
  const program::ProgramTree& t = (*trees)[static_cast<std::size_t>(index)];
  // How many folders hold each group, and each group's addresses (a folder's: its children's).
  std::map<std::int64_t, int> parents;
  for (const auto& [_, list] : t.children) {
    for (const std::int64_t c : list) ++parents[c];
  }
  std::map<std::int64_t, AddressSet> sets;
  std::function<const AddressSet&(std::int64_t, int)> set_of = [&](std::int64_t group, int depth) -> const AddressSet& {
    if (auto it = sets.find(group); it != sets.end()) return it->second;
    AddressSet s;
    if (group < 0) {
      if (auto r = t.ranges.find(-group); r != t.ranges.end()) {
        for (const auto& [first, last] : r->second) s.add(first, last);
      }
    } else if (depth < 256) {
      if (auto c = t.children.find(group); c != t.children.end()) {
        for (const std::int64_t child : c->second) s.add(set_of(child, depth + 1));
      }
    }
    return sets.emplace(group, std::move(s)).first->second;
  };
  std::function<std::unique_ptr<Node>(std::int64_t, Node*, int)> make = [&](std::int64_t group, Node* parent, int depth) {
    auto n = std::make_unique<Node>();
    n->fragment = group < 0;
    n->id = group < 0 ? -group : group;
    const auto& names = n->fragment ? t.fragments : t.modules;
    if (auto it = names.find(n->id); it != names.end()) n->name = QString::fromStdString(it->second);
    if (auto it = t.comments.find(group); it != t.comments.end()) n->comment = QString::fromStdString(it->second);
    n->parents = std::max(1, parents[group]);
    n->parent = parent;
    n->set = set_of(group, 0);
    if (!n->fragment && depth < 256) {
      if (auto c = t.children.find(group); c != t.children.end()) {
        for (const std::int64_t child : c->second) {
          auto made = make(child, n.get(), depth + 1);
          made->row = static_cast<int>(n->children.size());
          n->children.push_back(std::move(made));
        }
      }
    }
    return n;
  };
  model_->reset(make(0, nullptr, 0));
  stack_->setCurrentWidget(view_);
  refilter();
  view_->expand(proxy_->mapFromSource(model_->index_of(model_->root())));
  for (const QString& path : open) {
    if (Node* n = model_->find(path)) view_->expand(proxy_->mapFromSource(model_->index_of(n)));
  }
  if (!keep_path.isEmpty()) select_path(keep_path);
}

void ProgramTreesPanel::refilter() { filtering_->run(); }

ProgramTreesPanel::Node* ProgramTreesPanel::current_node() const {
  return model_->node(proxy_->mapToSource(view_->currentIndex()));
}

std::vector<ProgramTreesPanel::Node*> ProgramTreesPanel::selected_nodes() const {
  std::vector<Node*> out;
  for (const QModelIndex& i : view_->selectionModel()->selectedRows(kName)) {
    if (Node* n = model_->node(proxy_->mapToSource(i))) out.push_back(n);
  }
  if (out.empty()) {
    if (Node* n = current_node()) out.push_back(n);
  }
  return out;
}

QString ProgramTreesPanel::current_path() const {
  Node* n = current_node();
  return n != nullptr ? n->path() : QString();
}

bool ProgramTreesPanel::select_path(const QString& path) {
  Node* n = model_->find(path);
  if (n == nullptr) return false;
  const QModelIndex i = proxy_->mapFromSource(model_->index_of(n));
  if (!i.isValid()) return false;
  view_->setCurrentIndex(i);
  view_->scrollTo(i);
  return true;
}

QStringList ProgramTreesPanel::paths() const {
  QStringList out;
  std::function<void(Node*)> walk = [&](Node* n) {
    out << n->path();
    for (auto& c : n->children) walk(c.get());
  };
  if (model_->root() != nullptr) walk(model_->root());
  return out;
}

AddressSet ProgramTreesPanel::selected_addresses() const {
  AddressSet out;
  for (Node* n : selected_nodes()) out.add(n->set);
  return out;
}

QString ProgramTreesPanel::fragment_path_at(Address a) const {
  QString found;
  std::function<bool(Node*)> walk = [&](Node* n) {
    if (!n->set.contains(a)) return false;
    if (n->fragment) {
      found = n->path();
      return true;
    }
    return std::ranges::any_of(n->children, [&](const std::unique_ptr<Node>& c) { return walk(c.get()); });
  };
  if (model_->root() != nullptr) walk(model_->root());
  return found;
}

QString ProgramTreesPanel::apply(const std::string& label, std::vector<changeset::Item> items) {
  const std::shared_ptr<ProgramDocument> document = document_.lock();
  if (document == nullptr) return tr("No program is open.");
  changeset::ChangeSet cs;
  cs.label = label;
  cs.items = std::move(items);
  if (auto done = document->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  refresh();
  return {};
}

QString ProgramTreesPanel::ask(const Prompt& p) {
  if (!answers_.empty()) {
    QString a = answers_.front();
    answers_.erase(answers_.begin());
    return a;
  }
  return prompt(this, p).value_or(QString());
}

QString ProgramTreesPanel::choose(const Pick& k) {
  if (!answers_.empty()) {
    QString a = answers_.front();
    answers_.erase(answers_.begin());
    return a;
  }
  const std::optional<int> at = pick(this, k);
  if (!at || *at < 0 || static_cast<std::size_t>(*at) >= k.rows.size()) return {};
  return k.rows[static_cast<std::size_t>(*at)].title;
}

QString ProgramTreesPanel::unique_name(const QString& base) const {
  std::set<QString> taken;
  std::function<void(Node*)> walk = [&](Node* n) {
    taken.insert(n->name);
    for (auto& c : n->children) walk(c.get());
  };
  if (model_->root() != nullptr) walk(model_->root());
  if (!taken.contains(base)) return base;
  for (int i = 2;; ++i) {
    const QString name = base + QStringLiteral(" (%1)").arg(i);
    if (!taken.contains(name)) return name;
  }
}

void ProgramTreesPanel::begin_rename(Node* n) {
  if (n == nullptr || !answers_.empty()) return;
  const QModelIndex i = proxy_->mapFromSource(model_->index_of(n));
  if (!i.isValid()) return;
  view_->setCurrentIndex(i);
  view_->edit(i);
}

// The folder a new node goes in: the current folder, or a fragment's.
void ProgramTreesPanel::new_folder() {
  Node* at = current_node();
  if (at == nullptr) at = model_->root();
  if (at == nullptr) return;
  if (at->fragment) at = at->parent;
  const QString name = unique_name(tr("New Folder"));
  // The nodes are made again by the edit: the path is taken first.
  const QString parent_path = at->parent == nullptr ? QStringLiteral("/") : at->path() + QLatin1Char('/');
  changeset::Value::Object f{{"name", text(name)}, {"tree", text(tree())}};
  if (at->parent != nullptr) f.emplace_back("parent", text(at->name));
  if (const QString error = apply("New Folder", {tree_item("module_create", std::move(f))}); !error.isEmpty()) {
    Q_EMIT message(error);
    return;
  }
  begin_rename(model_->find(parent_path + name));
}

void ProgramTreesPanel::new_fragment() {
  Node* at = current_node();
  if (at == nullptr) at = model_->root();
  if (at == nullptr) return;
  if (at->fragment) at = at->parent;
  const QString name = unique_name(tr("New Fragment"));
  const QString parent_path = at->parent == nullptr ? QStringLiteral("/") : at->path() + QLatin1Char('/');
  changeset::Value::Object f{{"name", text(name)}, {"tree", text(tree())}};
  if (at->parent != nullptr) f.emplace_back("module", text(at->name));
  if (const QString error = apply("New Fragment", {tree_item("fragment_create", std::move(f))}); !error.isEmpty()) {
    Q_EMIT message(error);
    return;
  }
  begin_rename(model_->find(parent_path + name));
}

void ProgramTreesPanel::rename_current() {
  Node* n = current_node();
  if (n == nullptr) return;
  if (!answers_.empty()) {
    const QString name = ask(Prompt{});
    if (name.isEmpty() || name == n->name) return;
    if (const QString error = apply("Rename " + n->name.toStdString(), {tree_item("group_rename", {{"name", text(n->name)}, {"new_name", text(name)}, {"tree", text(tree())}})});
        !error.isEmpty()) {
      Q_EMIT message(error);
    }
    return;
  }
  begin_rename(n);
}

void ProgramTreesPanel::delete_current() {
  const std::vector<Node*> nodes = selected_nodes();
  if (nodes.empty()) return;
  std::vector<changeset::Item> items;
  const QString t = tree();
  for (Node* n : nodes) {
    if (n->parent == nullptr) {
      Q_EMIT message(tr("The root of a tree can't be deleted; Delete Tree removes the whole tree."));
      return;
    }
    changeset::Value::Object f{{"name", text(n->name)}, {"tree", text(t)}};
    if (n->parent->parent != nullptr) f.emplace_back("parent", text(n->parent->name));
    // A fragment's addresses must stay in the tree: in its last folder, they move to another
    // fragment first, the one beside it offered first.
    if (n->fragment && n->parents == 1 && !n->set.empty()) {
      QStringList others;
      Pick k;
      std::function<void(Node*)> walk = [&](Node* m) {
        if (m->fragment && m->id != n->id && !others.contains(m->name)) {
          if (m->parent == n->parent && (others.empty() || m->row < n->row)) k.current = static_cast<int>(others.size());
          others << m->name;
          k.rows.push_back(fragment_row(*m));
        }
        for (auto& c : m->children) walk(c.get());
      };
      walk(model_->root());
      if (others.isEmpty()) {
        Q_EMIT message(tr("%1 holds the tree's only addresses, so it can't be deleted.").arg(n->name));
        return;
      }
      k.title = n->set.count() == 1 ? tr("Move %1's 1 byte into which fragment?").arg(n->name)
                                    : tr("Move %1's %2 bytes into which fragment?").arg(n->name).arg(n->set.count());
      k.footer = tr("They must stay in the tree; %1 goes once they've moved.").arg(n->name);
      k.what = tr("fragment(s)");
      k.code = true;
      const QString into = choose(k);
      if (into.isEmpty()) return;
      for (const AddressSet::Range& r : n->set.ranges()) {
        items.push_back(tree_item("fragment_move_into", {{"name", text(into)}, {"address", changeset::Value::text(r.first.str())},
                                                         {"end", changeset::Value::text(r.last.str())}, {"tree", text(t)}}));
      }
    } else if (!n->fragment && n->parents == 1 && !n->children.empty()) {
      Q_EMIT message(tr("%1 isn't empty: Merge with Parent moves what's in it up first.").arg(n->name));
      return;
    }
    items.push_back(tree_item("group_remove", std::move(f)));
  }
  const std::string label = nodes.size() == 1 ? "Delete " + nodes.front()->name.toStdString() : "Delete " + std::to_string(nodes.size()) + " Tree Nodes";
  if (const QString error = apply(label, std::move(items)); !error.isEmpty()) Q_EMIT message(error);
}

void ProgramTreesPanel::merge_current() {
  Node* n = current_node();
  if (n == nullptr || n->fragment || n->parent == nullptr) {
    Q_EMIT message(tr("Merge with Parent works on a folder."));
    return;
  }
  changeset::Value::Object f{{"name", text(n->name)}, {"tree", text(tree())}};
  if (n->parent->parent != nullptr) f.emplace_back("parent", text(n->parent->name));
  if (const QString error = apply("Merge " + n->name.toStdString() + " with Parent", {tree_item("group_merge", std::move(f))}); !error.isEmpty()) {
    Q_EMIT message(error);
  }
}

void ProgramTreesPanel::edit_comment() {
  Node* n = current_node();
  if (n == nullptr) return;
  QString comment;
  if (!answers_.empty()) {
    comment = ask(Prompt{});
  } else {
    Prompt p;
    p.title = tr("Edit the comment on %1?").arg(n->name);
    p.value = n->comment.value_or(QString());
    p.accept = tr("Set comment");
    p.hint = tr("Left empty, the comment is deleted.");
    p.multiline = true;
    p.allow_empty = true;
    // Emptied, it deletes the comment (undo brings it back), and the button says so.
    p.live = [had = !p.value.trimmed().isEmpty()](const QString& typed) {
      PromptLive live;
      if (had && typed.trimmed().isEmpty()) live.accept = tr("Delete comment");
      return live;
    };
    const std::optional<QString> got = prompt(this, p);
    if (!got) return;
    comment = *got;
  }
  changeset::Value::Object f{{"name", text(n->name)}, {"tree", text(tree())}};
  if (!comment.isEmpty()) f.emplace_back("comment", text(comment));
  if (const QString error = apply("Comment on " + n->name.toStdString(), {tree_item("group_comment", std::move(f))}); !error.isEmpty()) {
    Q_EMIT message(error);
  }
}

void ProgramTreesPanel::fragment_from_selection() {
  const std::shared_ptr<ProgramDocument> document = document_.lock();
  if (document == nullptr || listing_ == nullptr) return;
  const AddressSet selection = listing_->selection();
  if (selection.empty()) {
    Q_EMIT message(tr("Select the addresses for the fragment in the listing first."));
    return;
  }
  Node* at = current_node();
  if (at == nullptr) at = model_->root();
  if (at == nullptr) return;
  if (at->fragment) at = at->parent;
  // Named after the first label, else the first address, as a selection dropped on a folder is.
  QString base = QString::fromStdString(selection.first().str());
  if (const program::Symbol* s = listing_->model().primary_symbol(selection.first())) base = QString::fromStdString(s->stored_name);
  const QString name = unique_name(base);
  const QString t = tree();
  changeset::Value::Object f{{"name", text(name)}, {"tree", text(t)}};
  if (at->parent != nullptr) f.emplace_back("module", text(at->name));
  std::vector<changeset::Item> items{tree_item("fragment_create", std::move(f))};
  for (const AddressSet::Range& r : selection.ranges()) {
    items.push_back(tree_item("fragment_move_into", {{"name", text(name)}, {"address", changeset::Value::text(r.first.str())},
                                                     {"end", changeset::Value::text(r.last.str())}, {"tree", text(t)}}));
  }
  if (const QString error = apply("New Fragment from Selection", std::move(items)); !error.isEmpty()) Q_EMIT message(error);
}

void ProgramTreesPanel::move_selection_to_fragment() {
  if (listing_ == nullptr) return;
  const AddressSet selection = listing_->selection();
  if (selection.empty()) {
    Q_EMIT message(tr("Select the addresses to move in the listing first."));
    return;
  }
  QStringList fragments;
  Pick k;
  Node* now = current_node();
  std::function<void(Node*)> walk = [&](Node* m) {
    if (m->fragment && !fragments.contains(m->name)) {
      if (now != nullptr && now->fragment && now->id == m->id) k.current = static_cast<int>(fragments.size());
      fragments << m->name;
      k.rows.push_back(fragment_row(*m));
    }
    for (auto& c : m->children) walk(c.get());
  };
  if (model_->root() != nullptr) walk(model_->root());
  if (fragments.isEmpty()) return;
  k.title = tr("Move the selection into which fragment?");
  k.footer = tr("%n byte(s) from the listing's selection.", nullptr, static_cast<int>(selection.count()));
  k.what = tr("fragment(s)");
  k.code = true;
  const QString into = choose(k);
  if (into.isEmpty()) return;
  std::vector<changeset::Item> items;
  for (const AddressSet::Range& r : selection.ranges()) {
    items.push_back(tree_item("fragment_move_into", {{"name", text(into)}, {"address", changeset::Value::text(r.first.str())},
                                                     {"end", changeset::Value::text(r.last.str())}, {"tree", text(tree())}}));
  }
  if (const QString error = apply("Move Selection to " + into.toStdString(), std::move(items)); !error.isEmpty()) Q_EMIT message(error);
}

void ProgramTreesPanel::organize(const QString& kind_name, const QString& model_name, bool selection_only) {
  const std::shared_ptr<ProgramDocument> document = document_.lock();
  if (document == nullptr || listing_ == nullptr) return;
  const std::optional<changeset::OrganizeKind> kind = changeset::organize_kind_named(kind_name.toStdString());
  if (!kind) return;
  changeset::OrganizeOptions options;
  options.kind = *kind;
  options.model = model_name.toStdString();
  options.in_place = store_.get(keys::program_trees_organize_in_place);
  options.counts_in_names = store_.get(keys::program_trees_organize_counts);
  // What's organized: the node's addresses (all of memory for the root), the selection's in
  // them only when asked.
  Node* at = current_node();
  if (at != nullptr && at->parent != nullptr) options.within = at->set;
  if (selection_only) {
    const AddressSet selection = listing_->selection();
    if (selection.empty()) {
      Q_EMIT message(tr("Nothing is selected in the listing."));
      return;
    }
    options.within = options.within ? options.within->intersection(selection) : selection;
  }
  if (options.in_place) {
    options.tree = tree().toStdString();
    if (at != nullptr && at->parent != nullptr) {
      Node* into = at->fragment ? at->parent : at;
      if (into->parent != nullptr) options.into = into->name.toStdString();
    }
  }
  start_organize(*document, options);
}

void ProgramTreesPanel::start_organize(ProgramDocument& document, const changeset::OrganizeOptions& options) {
  // The kind as the menu names it, after its "By": "Dominance", "Subroutine (Isolated Entry)".
  QString by = QString::fromStdString(changeset::organize_tree_name(options.kind, options.model));
  if (by.startsWith(QLatin1String("By "))) by = by.mid(3);
  // Analysis changes the program every moment and holds edits back, so what Organize made
  // meanwhile couldn't be applied: it starts once analysis is over, however that went.
  if (document.analyzing()) {
    Organizing waiting;
    waiting.serial = ++organize_serial_;
    waiting.document = &document;
    waiting.title = tr("Organizing %1 by %2 once analysis is done").arg(document.name(), by);
    waiting.waiting = true;
    waiting.options = options;
    // Once the signal is through: the program is the analysis's last state by then.
    waiting.analysis_over = connect(&document, &ProgramDocument::analysis_finished, this, [this, serial = waiting.serial] {
      const auto it = std::ranges::find(organizing_, serial, &Organizing::serial);
      if (it == organizing_.end()) return;  // stopped meanwhile
      // Another run started meanwhile: it waits for that one too. A program that's gone goes.
      if (it->document == nullptr || it->document->analyzing()) return show_organizing();
      QObject::disconnect(it->analysis_over);
      ProgramDocument* doc = it->document.data();
      const changeset::OrganizeOptions asked = std::move(it->options);
      organizing_.erase(it);
      start_organize(*doc, asked);
    }, Qt::QueuedConnection);
    organizing_.push_back(std::move(waiting));
    show_organizing();
    return;
  }
  const QString title = tr("Organizing %1 by %2").arg(document.name(), by);
  const CopyTaskId id = start_copy_task<changeset::ChangeSet>({
      .programs = {&document},
      .title = title,
      .context = this,
      // On the copy's thread: the folders and fragments, then the edit that writes them, both
      // from the program as it was when Organize started. The addresses given are the
      // document's; the edit is text, the same in either.
      .body = [options](CopyWork& work) -> Result<changeset::ChangeSet> {
        const ProgramCopy& copy = work.copy();
        changeset::OrganizeOptions here = options;
        if (options.within) here.within = copy.from_document(*options.within);
        auto nodes = changeset::organize(copy.listing(), here, [&work] { return work.stopped(); });
        if (!nodes) return std::unexpected(nodes.error());
        if (work.stopped()) return fail(Errc::Canceled, "stopped");
        if (nodes->empty()) return changeset::ChangeSet{};  // nothing to organize there that way
        return changeset::organize_changeset(copy.listing(), here, *nodes);
      },
      // Back on the window's thread; not called if the program closed first.
      .done =
          [this, doc = QPointer<ProgramDocument>(&document), options](CopyDone<changeset::ChangeSet>& done) {
            show_organizing();  // its line goes
            if (doc == nullptr || (!done.result && done.result.error().code == Errc::Canceled)) return;  // the row says Stopped
            const bool shown = document_.lock().get() == doc.data();
            if (!done.result) {
              // The row says why; whoever looks at the panel is told too.
              if (shown && isVisible()) {
                notify_failure(this, tr("Couldn't organize %1").arg(doc->name()), plain_cause(done.result.error()), QString::fromStdString(done.result.error().message), {}, false);
              }
              return;
            }
            const changeset::ChangeSet& cs = *done.result;
            if (cs.items.empty()) {
              done.said = tr("Nothing to organize there that way");
              if (shown) Q_EMIT message(tr("Nothing to organize there that way."));
              return;
            }
            // Made from the program as it was: on a program that has moved on since, it could undo
            // or clash with what was done meanwhile, so it isn't applied.
            if (done.changed_since()) {
              done.failed = true;
              done.said = tr("Not applied: %1 changed while it ran").arg(doc->name());
              Note again;
              again.action = tr("Run again");
              again.act = [panel = QPointer<ProgramTreesPanel>(this), doc, options] {
                if (panel != nullptr && doc != nullptr && doc->loaded()) panel->start_organize(*doc, options);
              };
              notify(this, tr("%1 changed while it was being organized, so nothing was applied").arg(doc->name()), Tone::Warning, std::move(again));
              return;
            }
            // The tree it writes: the one named in place, else the new one its first item makes.
            QString written = options.tree ? QString::fromStdString(*options.tree) : QString();
            if (!options.in_place) {
              for (const auto& [key, value] : cs.items.front().fields) {
                if (key == "name" && value.as_text() != nullptr) written = QString::fromStdString(*value.as_text());
              }
            }
            if (auto applied = doc->apply_changeset(cs); !applied) {
              done.failed = true;
              done.said = QString::fromStdString(applied.error().message);
              if (shown && isVisible()) notify_failure(this, tr("Couldn't organize %1").arg(doc->name()), plain_cause(applied.error()), done.said, {}, false);
              return;
            }
            done.said = tr("Organized into %1").arg(written);
            if (shown) {
              rebuild(written, QString());
              notify(this, tr("Organized into %1").arg(written), Tone::Success);
            } else {
              // Another program is in front: the tree is shown when this one is next.
              QJsonObject kept = doc->ui_state(QStringLiteral("program_trees"));
              kept.insert(QStringLiteral("tree"), written);
              kept.remove(QStringLiteral("current"));
              doc->set_ui_state(QStringLiteral("program_trees"), kept);
            }
          },
  });
  if (id == 0) {
    Q_EMIT message(tr("%1 isn't open, so it can't be organized.").arg(document.name()));
    return;
  }
  organizing_.push_back({.id = id, .document = &document, .title = title, .serial = ++organize_serial_});
  show_organizing();
}

void ProgramTreesPanel::show_organizing() {
  // Those over (done, stopped, their program closed) go.
  std::erase_if(organizing_, [](const Organizing& o) { return o.document == nullptr || (!o.waiting && !copy_task_state(o.id).has_value()); });
  const ProgramDocument* shown = document_.lock().get();
  const auto it = std::ranges::find_if(organizing_, [&](const Organizing& o) { return shown != nullptr && o.document.data() == shown; });
  organizing_bar_->setVisible(it != organizing_.end());
  if (it == organizing_.end()) return;
  organizing_text_->setText(it->title);
  organizing_text_->setToolTip(it->title);
  organizing_stop_->setEnabled(!it->stopping);
}

bool ProgramTreesPanel::organizing() const {
  const ProgramDocument* shown = document_.lock().get();
  return shown != nullptr &&
         std::ranges::any_of(organizing_, [&](const Organizing& o) { return o.document.data() == shown && (o.waiting || copy_task_state(o.id).has_value()); });
}

void ProgramTreesPanel::sort_current(const QString& by) {
  if (listing_ == nullptr) return;
  Node* at = current_node();
  if (at == nullptr) at = model_->root();
  if (at == nullptr) return;
  if (at->fragment) at = at->parent;
  const std::optional<changeset::SortBy> order = changeset::sort_by_named(by.toStdString());
  if (!order) return;
  auto cs = changeset::sort_changeset(listing_->model(), tree().toStdString(), at->path().toStdString(), *order);
  if (!cs) {
    Q_EMIT message(QString::fromStdString(cs.error().message));
    return;
  }
  if (cs->items.empty()) {
    Q_EMIT message(tr("%1 is in that order already.").arg(at->name));
    return;
  }
  if (const QString error = apply(cs->label, std::move(cs->items)); !error.isEmpty()) Q_EMIT message(error);
}

void ProgramTreesPanel::auto_rename() {
  if (listing_ == nullptr) return;
  std::vector<std::string> names;
  for (Node* n : selected_nodes()) {
    if (n->fragment) names.push_back(n->name.toStdString());
  }
  if (names.empty()) return;
  auto cs = changeset::auto_rename_changeset(listing_->model(), tree().toStdString(), names, store_.get(keys::program_trees_rename_function));
  if (!cs) {
    Q_EMIT message(QString::fromStdString(cs.error().message));
    return;
  }
  if (cs->items.empty()) return;
  if (const QString error = apply(cs->label, std::move(cs->items)); !error.isEmpty()) Q_EMIT message(error);
}

void ProgramTreesPanel::rename_from_cursor() {
  if (listing_ == nullptr) return;
  const listing::ListingModel& m = listing_->model();
  const program::Address at = m.containing(listing_->cursor_address()).value_or(listing_->cursor_address());
  const program::Symbol* label = m.primary_symbol(at);
  if (label == nullptr) return Q_EMIT message(tr("No label at the cursor to name the fragment after"));
  const QString path = fragment_path_at(at);
  if (path.isEmpty()) return Q_EMIT message(tr("No fragment of %1 holds the cursor").arg(tree()));
  const QString old_name = path.section(QLatin1Char('/'), -1);
  const QString name = QString::fromStdString(m.symbols().name(*label));
  if (name == old_name) return;
  if (const QString error = apply("Rename Fragment", {tree_item("group_rename", {{"name", text(old_name)}, {"new_name", text(name)}, {"tree", text(tree())}})});
      !error.isEmpty()) {
    Q_EMIT message(error);
  }
}

void ProgramTreesPanel::new_tree() {
  // CreateDefaultTreeCmd's names: "Program Tree", then "Program Tree(1)" and so on.
  QStringList names;
  for (int i = 0; i < picker_->count(); ++i) names << picker_->text_of(i);
  QString name = QStringLiteral("Program Tree");
  for (int i = 1; names.contains(name); ++i) name = QStringLiteral("Program Tree(%1)").arg(i);
  if (const QString error = apply("New Tree", {tree_item("tree_create", {{"name", text(name)}})}); !error.isEmpty()) {
    Q_EMIT message(error);
    return;
  }
  rebuild(name, QString());
}

void ProgramTreesPanel::rename_tree() {
  const QString old = tree();
  if (old.isEmpty()) return;
  Prompt p;
  p.title = tr("Rename the tree %1?").arg(old);
  p.value = old;
  p.accept = tr("Rename");
  p.hint = tr("Its folders and fragments stay as they are.");
  p.check = [taken = trees(), old](const QString& v) {
    const QString name = v.trimmed();
    return name != old && taken.contains(name) ? tr("A tree named %1 already exists").arg(name) : QString();
  };
  const QString name = ask(p).trimmed();
  if (name.isEmpty() || name == old) return;
  if (const QString error = apply("Rename Tree", {tree_item("tree_rename", {{"name", text(old)}, {"new_name", text(name)}})}); !error.isEmpty()) {
    Q_EMIT message(error);
    return;
  }
  rebuild(name, QString());
}

void ProgramTreesPanel::delete_tree() {
  const QString name = tree();
  if (name.isEmpty()) return;
  if (picker_->count() < 2) {
    Q_EMIT message(tr("A program keeps at least one tree, so %1 can't be deleted.").arg(name));
    return;
  }
  // Undo brings the tree back, so it goes without a question.
  if (const QString error = apply("Delete Tree", {tree_item("tree_remove", {{"name", text(name)}})}); !error.isEmpty()) {
    Q_EMIT message(error);
    return;
  }
  Note note;
  note.undo = undo_last(this, document_.lock().get());
  notify(this, tr("Deleted the tree %1").arg(name), Tone::Neutral, std::move(note));
}

std::string ProgramTreesPanel::layer_id(const QString& tree, const QString& path) { return ("tree:" + tree + ":" + path).toStdString(); }

void ProgramTreesPanel::toggle_layer() {
  Node* n = current_node();
  ProgramOverlays* overlays = listing_ != nullptr ? listing_->overlays() : nullptr;
  if (n == nullptr || overlays == nullptr) return;
  const std::string id = layer_id(tree(), n->path());
  if (overlays->remove_script_layer(id)) return;
  if (n->set.empty()) {
    Q_EMIT message(tr("%1 holds no addresses.").arg(n->name));
    return;
  }
  ProgramOverlays::ScriptLayer layer;
  layer.id = id;
  layer.name = (tree() + QStringLiteral(": ") + n->path()).toStdString();
  layer.on = true;
  layer.addresses = n->set;
  if (auto r = overlays->put_script_layer(layer); !r) Q_EMIT message(QString::fromStdString(r.error().message));
}

void ProgramTreesPanel::layer_children() {
  Node* n = current_node();
  ProgramOverlays* overlays = listing_ != nullptr ? listing_->overlays() : nullptr;
  if (n == nullptr || overlays == nullptr) return;
  if (n->fragment) {
    Q_EMIT message(tr("Show Children as Layers works on a folder."));
    return;
  }
  const auto most = static_cast<std::size_t>(store_.get(keys::program_trees_layer_children));
  std::size_t made = 0, left = 0;
  for (const auto& child : n->children) {
    if (child->set.empty()) continue;
    if (made == most) {
      ++left;
      continue;
    }
    ProgramOverlays::ScriptLayer layer;
    layer.id = layer_id(tree(), child->path());
    layer.name = (tree() + QStringLiteral(": ") + child->path()).toStdString();
    layer.on = true;
    layer.addresses = child->set;
    if (auto r = overlays->put_script_layer(layer); !r) {
      Q_EMIT message(QString::fromStdString(r.error().message));
      return;
    }
    ++made;
  }
  if (left > 0) {
    Q_EMIT message(tr("%1 children are layers; %2 more were left out (program_trees.layers.children_max).").arg(made).arg(left));
  } else if (made == 0) {
    Q_EMIT message(tr("%1 has no children with addresses.").arg(n->name));
  }
}

std::vector<std::string> ProgramTreesPanel::layers_shown() const {
  std::vector<std::string> ids;
  ProgramOverlays* overlays = listing_ != nullptr ? listing_->overlays() : nullptr;
  if (overlays == nullptr) return ids;
  const std::string prefix = layer_id(tree(), QString());
  for (const analysis::overlays::Layer* l : overlays->stack().ordered(true)) {
    if (l->id.starts_with(prefix)) ids.push_back(l->id);
  }
  return ids;
}

void ProgramTreesPanel::hide_layers() {
  const std::vector<std::string> ids = layers_shown();
  for (const std::string& id : ids) (void)listing_->overlays()->remove_script_layer(id);
}

void ProgramTreesPanel::show_menu(const QPoint& at) {
  ItemMenu menu(this);
  Node* n = model_->node(proxy_->mapToSource(view_->indexAt(at)));
  const bool ghidra = store_.get(keys::program_trees_view) == "ghidra";
  if (n != nullptr) {
    const QString label = tree() + QStringLiteral(": ") + n->path();
    const AddressSet set = selected_addresses();
    if (!set.empty()) {
      menu.addAction(icon("arrow-right"), tr("Go To"), this, [this, a = set.first()] { Q_EMIT activated(a); });
      if (ghidra) {
        // Ghidra's view: set, added to, taken from (its names as the plugin's).
        menu.addAction(tr("Set View"), this, [this, set, label] { Q_EMIT view_wanted(set, label); });
        const std::shared_ptr<ProgramDocument> doc = document_.lock();
        if (doc != nullptr && doc->scope() && doc->scope()->view) {
          const ProgramDocument::Scope now = *doc->scope();
          menu.addAction(tr("Add to View"), this, [this, now, set] {
            AddressSet grown = now.set;
            grown.add(set);
            Q_EMIT view_wanted(grown, now.label + tr(" and more"));
          });
          menu.addAction(tr("Remove from View"), this, [this, now, set] {
            AddressSet less = now.set;
            less.remove(set);
            Q_EMIT view_wanted(less, now.label);
          });
        }
      } else {
        menu.addAction(icon("crosshair"), tr("Scope to This Node"), this, [this, set, label] { Q_EMIT scope_wanted(set, label); });
      }
      menu.addAction(tr("Select Addresses"), this, [this, set] { Q_EMIT selection_wanted(set); });
      // Overlay layers: the node's addresses over the views, or a folder's children each.
      ItemMenu* layers = menu.addMenu(icon("layers"), tr("Layers"));
      const bool shown = listing_ != nullptr && listing_->overlays() != nullptr && listing_->overlays()->stack().find(layer_id(tree(), n->path())) != nullptr;
      layers->addAction(shown ? tr("Hide Layer") : tr("Show as Layer"), this, &ProgramTreesPanel::toggle_layer);
      if (!n->fragment) layers->addAction(tr("Show Children as Layers"), this, &ProgramTreesPanel::layer_children);
      layers->addAction(tr("Hide the Tree's Layers"), this, &ProgramTreesPanel::hide_layers);
      menu.addSeparator();
    }
  }
  menu.addAction(icon("folder-plus"), tr("New Folder"), this, &ProgramTreesPanel::new_folder);
  menu.addAction(icon("file-plus"), tr("New Fragment"), this, &ProgramTreesPanel::new_fragment);
  menu.addAction(tr("New Fragment from Selection"), this, &ProgramTreesPanel::fragment_from_selection);
  menu.addAction(tr("Move Selection to Fragment…"), this, &ProgramTreesPanel::move_selection_to_fragment);
  if (n != nullptr) {
    menu.addSeparator();
    menu.addAction(icon("pencil"), tr("Rename"), this, &ProgramTreesPanel::rename_current);
    menu.addAction(tr("Comment…"), this, &ProgramTreesPanel::edit_comment);
    if (!n->fragment && n->parent != nullptr) menu.addAction(icon("merge"), tr("Merge with Parent"), this, &ProgramTreesPanel::merge_current);
    if (n->parent != nullptr) menu.addAction(icon("trash"), tr("Delete"), this, &ProgramTreesPanel::delete_current);
  }
  // Organize: into a new tree unless program_trees.organize.in_place says here.
  ItemMenu* organize_menu = menu.addMenu(icon("network"), tr("Organize"));
  ItemMenu* by_subroutine = organize_menu->addMenu(tr("By Subroutine"));
  for (const std::string_view m : analysis::subroutine_model_names()) {
    if (m == analysis::kMultipleEntryModel) continue;  // Ghidra's base model: it splits nothing
    by_subroutine->addAction(QString::fromUtf8(m.data(), static_cast<qsizetype>(m.size())), this,
                             [this, m] { organize(QStringLiteral("subroutine"), QString::fromUtf8(m.data(), static_cast<qsizetype>(m.size()))); });
  }
  organize_menu->addAction(tr("By Dominance"), this, [this] { organize(QStringLiteral("dominance")); });
  organize_menu->addAction(tr("By Complexity Depth"), this, [this] { organize(QStringLiteral("complexity_depth")); });
  organize_menu->addSeparator();
  organize_menu->addAction(tr("By Source File"), this, [this] { organize(QStringLiteral("source_file")); });
  organize_menu->addAction(tr("By Namespace"), this, [this] { organize(QStringLiteral("namespace")); });
  organize_menu->addAction(tr("By Library"), this, [this] { organize(QStringLiteral("library")); });
  organize_menu->addAction(tr("By Tag"), this, [this] { organize(QStringLiteral("tag")); });
  organize_menu->addSeparator();
  ItemMenu* sort = organize_menu->addMenu(tr("Sort"));
  sort->addAction(tr("By Address"), this, [this] { sort_current(QStringLiteral("address")); });
  sort->addAction(tr("By Name"), this, [this] { sort_current(QStringLiteral("name")); });
  sort->addAction(tr("By Name, Numbers as Numbers"), this, [this] { sort_current(QStringLiteral("natural")); });
  if (n != nullptr && n->fragment) organize_menu->addAction(tr("Auto Rename"), this, &ProgramTreesPanel::auto_rename);
  organize_menu->addSeparator();
  QAction* in_place = organize_menu->addAction(tr("In Place, Under This Node"));
  in_place->setCheckable(true);
  in_place->setChecked(store_.get(keys::program_trees_organize_in_place));
  connect(in_place, &QAction::toggled, this, [this](bool on) {
    if (store_.set(keys::program_trees_organize_in_place.name, on, settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  menu.addSeparator();
  menu.addAction(icon("chevrons-up-down"), tr("Expand All"), view_, &QTreeView::expandAll);
  menu.addAction(icon("chevrons-down-up"), tr("Collapse All"), view_, &QTreeView::collapseAll);
  menu.exec(view_->viewport()->mapToGlobal(at));
}

void ProgramTreesPanel::add_commands(CommandRegistry& commands) {
  const QString category = tr("Program Trees");
  commands.add(QStringLiteral("program_trees.new_folder"), tr("New Folder"), category, [this] { new_folder(); }, "folder-plus", this);
  commands.add(QStringLiteral("program_trees.new_fragment"), tr("New Fragment"), category, [this] { new_fragment(); }, "file-plus", this);
  commands.add(QStringLiteral("program_trees.fragment_from_selection"), tr("New Fragment from Selection"), category, [this] { fragment_from_selection(); });
  commands.add(QStringLiteral("program_trees.move_selection"), tr("Move Selection to Fragment…"), category, [this] { move_selection_to_fragment(); });
  commands.add(QStringLiteral("program_trees.rename"), tr("Rename Tree Node"), category, [this] { rename_current(); }, "pencil", this);
  commands.add(QStringLiteral("program_trees.delete"), tr("Delete Tree Node"), category, [this] { delete_current(); }, "trash", this);
  commands.add(QStringLiteral("program_trees.merge"), tr("Merge Folder with Parent"), category, [this] { merge_current(); }, "merge", this);
  commands.add(QStringLiteral("program_trees.comment"), tr("Comment on Tree Node…"), category, [this] { edit_comment(); }, {}, this);
  commands.add(QStringLiteral("program_trees.select"), tr("Select Tree Node's Addresses"), category, [this] {
    if (const AddressSet set = selected_addresses(); !set.empty()) Q_EMIT selection_wanted(set);
  });
  commands.add(QStringLiteral("program_trees.scope"), tr("Scope to Tree Node"), category, [this] {
    const AddressSet set = selected_addresses();
    if (set.empty()) return;
    const QString label = tree() + QStringLiteral(": ") + current_path();
    if (store_.get(keys::program_trees_view) == "ghidra") {
      Q_EMIT view_wanted(set, label);
    } else {
      Q_EMIT scope_wanted(set, label);
    }
  }, "crosshair");
  commands.add(QStringLiteral("program_trees.organize.dominance"), tr("Organize by Dominance"), category, [this] { organize(QStringLiteral("dominance")); }, "network");
  commands.add(QStringLiteral("program_trees.organize.complexity_depth"), tr("Organize by Complexity Depth"), category, [this] { organize(QStringLiteral("complexity_depth")); });
  commands.add(QStringLiteral("program_trees.organize.subroutine"), tr("Organize by Subroutine (Isolated Entry)"), category,
               [this] { organize(QStringLiteral("subroutine"), QString::fromUtf8(analysis::kIsolatedEntryModel.data(), static_cast<qsizetype>(analysis::kIsolatedEntryModel.size()))); });
  commands.add(QStringLiteral("program_trees.organize.source_file"), tr("Organize by Source File"), category, [this] { organize(QStringLiteral("source_file")); });
  commands.add(QStringLiteral("program_trees.organize.namespace"), tr("Organize by Namespace"), category, [this] { organize(QStringLiteral("namespace")); });
  commands.add(QStringLiteral("program_trees.organize.library"), tr("Organize by Library"), category, [this] { organize(QStringLiteral("library")); });
  commands.add(QStringLiteral("program_trees.organize.tag"), tr("Organize by Tag"), category, [this] { organize(QStringLiteral("tag")); });
  commands.add(QStringLiteral("program_trees.organize.selection"), tr("Organize the Selection by Dominance"), category, [this] { organize(QStringLiteral("dominance"), {}, true); });
  commands.add(QStringLiteral("program_trees.sort.address"), tr("Sort Tree Folder by Address"), category, [this] { sort_current(QStringLiteral("address")); });
  commands.add(QStringLiteral("program_trees.sort.name"), tr("Sort Tree Folder by Name"), category, [this] { sort_current(QStringLiteral("name")); });
  commands.add(QStringLiteral("program_trees.auto_rename"), tr("Auto Rename Fragments"), category, [this] { auto_rename(); }, {}, this);
  commands.add(QStringLiteral("program_trees.rename_from_cursor"), tr("Rename Fragment to the Label at the Cursor"), category, [this] { rename_from_cursor(); });
  commands.add(QStringLiteral("program_trees.layer"), tr("Show Tree Node as Layer"), category, [this] { toggle_layer(); }, "layers");
  commands.add(QStringLiteral("program_trees.layer_children"), tr("Show Tree Folder's Children as Layers"), category, [this] { layer_children(); });
  commands.add(QStringLiteral("program_trees.hide_layers"), tr("Hide the Program Tree's Layers"), category, [this] { hide_layers(); });
  commands.add(QStringLiteral("program_trees.new_tree"), tr("New Program Tree"), category, [this] { new_tree(); }, "folder-tree");
  commands.add(QStringLiteral("program_trees.rename_tree"), tr("Rename Program Tree…"), category, [this] { rename_tree(); });
  commands.add(QStringLiteral("program_trees.delete_tree"), tr("Delete Program Tree"), category, [this] { delete_tree(); });
  // What each needs of the tree, said where it can't run.
  commands.set_needs({"program_trees.rename", "program_trees.delete", "program_trees.merge", "program_trees.comment", "program_trees.select", "program_trees.scope",
                      "program_trees.layer", "program_trees.layer_children"},
                     tr("choose it in Program Trees first"), [this] { return current_node() != nullptr; });
  commands.set_needs({"program_trees.select", "program_trees.scope"}, tr("it holds no addresses"), [this] { return !selected_addresses().empty(); });
  commands.set_needs({"program_trees.auto_rename"}, tr("choose a fragment first"),
                     [this] { return std::ranges::any_of(selected_nodes(), [](const Node* n) { return n->fragment; }); });
  commands.set_needs({"program_trees.hide_layers"}, tr("none of its layers is shown"), [this] { return !layers_shown().empty(); });
}

}  // namespace geryon::ui
