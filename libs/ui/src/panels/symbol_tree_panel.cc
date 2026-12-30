#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/symbol_tree_panel.hh"

#include <QAction>
#include <QAbstractItemModel>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPixmap>
#include <QScrollBar>
#include <QSortFilterProxyModel>
#include <QStackedWidget>
#include <QTimer>
#include <QTreeView>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <algorithm>
#include <functional>
#include <map>
#include <memory>

#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "tree_place.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace {

using program::Address;

struct Node {
  enum class Kind { Category, Group, Library, Namespace, Class, Function, Label, Variable };
  QString name;
  Kind kind = Kind::Category;
  std::int64_t id = -1;  ///< the symbol's; -1 for folders and groups
  SymbolTreePanel::Category category = SymbolTreePanel::Category::None;  ///< a top folder's
  Address address;  ///< where it goes; invalid for folders and external symbols
  std::optional<RowKind> kind_mark;  ///< what it is, a symbol's mark; none for folders
  QString trail;                     ///< after its name: a folder's count, a variable's type
  program::Provenance mark = program::Provenance::Default;
  Node* parent = nullptr;
  int row = 0;
  std::vector<std::unique_ptr<Node>> children;

  Node* add(std::unique_ptr<Node> child) {
    child->parent = this;
    child->row = static_cast<int>(children.size());
    children.push_back(std::move(child));
    return children.back().get();
  }
};

bool name_less(const std::unique_ptr<Node>& a, const std::unique_ptr<Node>& b) {
  const int c = a->name.compare(b->name, Qt::CaseInsensitive);
  return c != 0 ? c < 0 : a->name < b->name;
}

/// OrganizationNode.organize: more than `threshold` children are grouped by a prefix one
/// character longer than the one they all share, recursively; prefixes held by one child
/// stay ungrouped.
void organize(Node& n, std::size_t threshold) {
  for (auto& c : n.children) {
    if (c->kind != Node::Kind::Group) organize(*c, threshold);
  }
  if (n.children.size() <= threshold) return;
  qsizetype common = n.children.front()->name.size();
  const QString& first = n.children.front()->name;
  for (const auto& c : n.children) {
    qsizetype i = 0;
    const qsizetype max = std::min(common, c->name.size());
    while (i < max && first.at(i) == c->name.at(i)) ++i;
    common = i;
  }
  const qsizetype unique = common + 1;
  std::map<QString, std::vector<std::unique_ptr<Node>>> by_prefix;
  std::vector<QString> order;
  for (auto& c : n.children) {
    QString prefix = c->name.left(unique);
    auto [it, fresh] = by_prefix.try_emplace(prefix);
    if (fresh) order.push_back(prefix);
    it->second.push_back(std::move(c));
  }
  const std::size_t count = n.children.size();
  n.children.clear();
  // One prefix for all, or one each: no reduction, so they stay as they were.
  const bool reduced = by_prefix.size() > 1 && by_prefix.size() < count;
  for (const QString& prefix : order) {
    auto& group = by_prefix[prefix];
    if (!reduced || group.size() == 1 || prefix.isEmpty()) {
      for (auto& c : group) n.add(std::move(c));
      continue;
    }
    auto g = std::make_unique<Node>();
    g->name = prefix;
    g->kind = Node::Kind::Group;
    Node* added = n.add(std::move(g));
    for (auto& c : group) added->add(std::move(c));
    organize(*added, threshold);
  }
}

}  // namespace

RowKind symbol_kind(const listing::ListingModel& m, const program::Symbol& s) {
  const program::SymbolTable& st = m.symbols();
  const bool generic = s.source == st.default_source;
  if (s.type == st.parameter_type) return {Kind::Parameter, generic};
  if (s.type == st.local_type) return {Kind::Variable, generic};
  if (st.external(s)) return {Kind::Import, false};
  if (s.type == st.function_type) {
    const program::Function* f = m.functions().find(s.id);
    // A thunk's name is its target's, which says what it is.
    if (f != nullptr && f->thunked) return {Kind::Thunk, false};
    return {Kind::Function, generic};
  }
  if (s.type == st.library_type || s.type == st.namespace_type || s.type == st.class_type) return {Kind::Namespace, false};
  if (s.address.valid() && m.defined_data().contains(s.address)) return {Kind::Data, generic};
  return {Kind::Label, generic};
}

/// The tree's nodes, built once per program.
class SymbolTreeModel : public QAbstractItemModel {
 public:
  using QAbstractItemModel::QAbstractItemModel;
  /// True for categories and prefix groups, which hold symbols but aren't one.
  static constexpr int kFolderRole = Qt::UserRole + 1;
  /// The symbol's id, -1 for a folder; and the top folder's SymbolTreePanel::Category.
  static constexpr int kSymbolRole = Qt::UserRole + 2;
  static constexpr int kCategoryRole = Qt::UserRole + 3;

  void set_tinted(bool on) { tinted_ = on; }
  void set_indicators(const Indicators* indicators) {
    indicators_ = indicators;
    badged_.clear();
  }
  /// Indicators changed: the badges are drawn again.
  void redraw() {
    badged_.clear();
    Q_EMIT layoutChanged();
  }

  void build(const listing::ListingModel* m, int threshold) {
    beginResetModel();
    root_ = std::make_unique<Node>();
    by_id_.clear();
    if (m != nullptr) fill(*m, static_cast<std::size_t>(std::max(threshold, 1)));
    // Each symbol's row, Exports' only where it's in no other folder.
    std::function<void(Node*)> index = [&](Node* n) {
      if (n->id >= 0) by_id_.try_emplace(n->id, n);
      for (auto& c : n->children) index(c.get());
    };
    for (auto& top : root_->children) {
      if (top->category != SymbolTreePanel::Category::Exports) index(top.get());
    }
    for (auto& top : root_->children) {
      if (top->category == SymbolTreePanel::Category::Exports) index(top.get());
    }
    endResetModel();
  }

  QModelIndex index(int row, int column, const QModelIndex& parent) const override {
    const Node* p = node(parent);
    if (p == nullptr || row < 0 || row >= static_cast<int>(p->children.size()) || column != 0) return {};
    return createIndex(row, column, p->children[static_cast<std::size_t>(row)].get());
  }
  QModelIndex parent(const QModelIndex& child) const override {
    const Node* n = child.isValid() ? static_cast<const Node*>(child.internalPointer()) : nullptr;
    if (n == nullptr || n->parent == nullptr || n->parent == root_.get()) return {};
    return createIndex(n->parent->row, 0, n->parent);
  }
  int rowCount(const QModelIndex& parent) const override {
    const Node* p = node(parent);
    return p == nullptr ? 0 : static_cast<int>(p->children.size());
  }
  int columnCount(const QModelIndex&) const override { return 1; }
  QVariant data(const QModelIndex& index, int role) const override {
    const Node* n = index.isValid() ? static_cast<const Node*>(index.internalPointer()) : nullptr;
    if (n == nullptr) return {};
    if (role == Qt::DisplayRole) {
      if (n->kind == Node::Kind::Group) return n->name + QStringLiteral("…");
      return n->name;
    }
    if (role == Qt::ToolTipRole && n->kind == Node::Kind::Category && n->category == SymbolTreePanel::Category::Functions) return SymbolTreePanel::tr("The functions in no namespace; the others are in their classes and namespaces");
    if (role == Qt::ToolTipRole && n->address.valid()) {
      return n->name + QStringLiteral("  ") + QString::fromStdString(program::ghidra_address_string(n->address));
    }
    // What a symbol is, its mark before the name (panels.symbol_colors), a state's badge in its
    // corner; else its icon, the badge on it.
    const bool marked = tinted_ && n->kind_mark;
    if (role == KindRole && marked) return static_cast<int>(n->kind_mark->kind);
    if (role == GenericRole && marked) return n->kind_mark->generic;
    if (role == Qt::DecorationRole) return marked ? QVariant() : QVariant(decoration(*n));
    if ((role == BadgeRole || role == BadgeColorRole) && marked) {
      const Indicator* mark = mark_of(*n);
      if (mark == nullptr || !mark->tree_badge || mark->symbol.isEmpty()) return {};
      return role == BadgeRole ? QVariant(mark->symbol) : QVariant(mark->color);
    }
    if (role == TrailRole && !n->trail.isEmpty()) return n->trail;
    if (role == Qt::FontRole && n->kind != Node::Kind::Category) return code_font();
    if (role == Qt::ForegroundRole && mark_of(*n) != nullptr && mark_of(*n)->tint) return mark_of(*n)->color;
    if (role == kFolderRole) return n->kind == Node::Kind::Category || n->kind == Node::Kind::Group;
    if (role == kSymbolRole) return QVariant::fromValue<qlonglong>(n->id);
    if (role == kCategoryRole) {
      const Node* top = n;
      while (top->parent != nullptr && top->parent != root_.get()) top = top->parent;
      return static_cast<int>(top->category);
    }
    return {};
  }
  /// The symbol's row: where it is in Imports, Functions, Labels, Classes or Namespaces, else in
  /// Exports.
  [[nodiscard]] QModelIndex index_of_symbol(std::int64_t id) const {
    const auto it = by_id_.find(id);
    if (it == by_id_.end()) return {};
    return createIndex(it->second->row, 0, it->second);
  }
  QVariant headerData(int, Qt::Orientation, int) const override { return {}; }

  [[nodiscard]] std::optional<Address> address_of(const QModelIndex& index) const {
    const Node* n = index.isValid() ? static_cast<const Node*>(index.internalPointer()) : nullptr;
    if (n == nullptr || !n->address.valid()) return std::nullopt;
    return n->address;
  }
  /// How many symbols it holds that a filter lets by, each once.
  [[nodiscard]] int symbols(const TextFilter& f) const {
    return static_cast<int>(std::ranges::count_if(by_id_, [&](const auto& at) { return f.empty() || f.matches(at.second->name); }));
  }
  /// For tests: the categories' names and child counts.
  [[nodiscard]] const Node* root() const { return root_.get(); }

 private:
  const Node* node(const QModelIndex& index) const {
    if (!index.isValid()) return root_.get();
    return static_cast<const Node*>(index.internalPointer());
  }

  [[nodiscard]] const Indicator* mark_of(const Node& n) const { return indicators_ != nullptr ? indicators_->of(n.mark) : nullptr; }

  /// A node's icon, with its state's mark in the corner if it has a badge.
  [[nodiscard]] QIcon decoration(const Node& n) const {
    const QIcon plain = icon(icon_name(n.kind));
    const Indicator* mark = mark_of(n);
    if (mark == nullptr || !mark->tree_badge || mark->symbol.isEmpty()) return plain;
    const std::pair key{n.kind, n.mark};
    if (const auto it = badged_.find(key); it != badged_.end()) return it->second;
    constexpr int kSize = 32;
    QPixmap drawn = plain.pixmap(kSize, kSize);
    QPainter p(&drawn);
    QFont font = p.font();
    font.setPixelSize(kSize * 2 / 3);  // lint:allow(raw-size): the badge drawn to the icon's size
    font = role_font(TextRole::Strong, font);
    p.setFont(font);
    p.setPen(mark->color);
    p.drawText(QRect(kSize / 3, kSize / 3, kSize * 2 / 3, kSize * 2 / 3), Qt::AlignCenter, mark->symbol);
    p.end();
    return badged_.emplace(key, QIcon(drawn)).first->second;
  }

  static std::string_view icon_name(Node::Kind k) {
    switch (k) {
      case Node::Kind::Category: return "folder";
      case Node::Kind::Group: return "folder-closed";
      case Node::Kind::Library: return "package";
      case Node::Kind::Namespace: return "braces";
      case Node::Kind::Class: return "shapes";
      case Node::Kind::Function: return "square-function";
      case Node::Kind::Label: return "tag";
      case Node::Kind::Variable: return "variable";
    }
    return "file";
  }

  void fill(const listing::ListingModel& m, std::size_t threshold) {
    const program::SymbolTable& st = m.symbols();
    std::map<std::int64_t, std::vector<const program::Symbol*>> children_of;
    std::map<Address, std::vector<const program::Symbol*>> at;
    for (const program::Symbol& s : st.all()) {
      children_of[st.parent_namespace(s)].push_back(&s);
      if (s.address.valid() && !st.external(s)) at[s.address].push_back(&s);
    }
    const auto kind_of = [&st](const program::Symbol& s) {
      if (s.type == st.function_type) return Node::Kind::Function;
      if (s.type == st.library_type) return Node::Kind::Library;
      if (s.type == st.namespace_type) return Node::Kind::Namespace;
      if (s.type == st.class_type) return Node::Kind::Class;
      if (s.type == st.parameter_type || s.type == st.local_type) return Node::Kind::Variable;
      return Node::Kind::Label;
    };
    const auto make = [&](const program::Symbol& s) {
      auto n = std::make_unique<Node>();
      n->name = QString::fromStdString(st.shown_name(s));
      n->kind = kind_of(s);
      n->id = s.id;
      n->mark = st.provenance(s);
      n->kind_mark = symbol_kind(m, s);
      if ((s.type == st.parameter_type || s.type == st.local_type) && s.data_type) n->trail = QString::fromStdString(m.types().display_name(*s.data_type));
      if (s.address.valid() && s.address.space->type != program::SpaceType::External && n->kind != Node::Kind::Variable) {
        n->address = s.address;
      }
      return n;
    };
    // A symbol with what it holds (namespaces, classes, libraries and functions hold others).
    std::function<std::unique_ptr<Node>(const program::Symbol&, int)> with_children = [&](const program::Symbol& s, int depth) {
      auto n = make(s);
      if (depth < 32) {
        if (auto it = children_of.find(s.id); it != children_of.end()) {
          for (const program::Symbol* c : it->second) {
            if (c->id != s.id) n->add(with_children(*c, depth + 1));
          }
        }
      }
      std::ranges::sort(n->children, name_less);
      for (int i = 0; i < static_cast<int>(n->children.size()); ++i) n->children[static_cast<std::size_t>(i)]->row = i;
      return n;
    };
    using Category = SymbolTreePanel::Category;
    const auto category = [&](const QString& name, Category which) {
      auto c = std::make_unique<Node>();
      c->name = name;
      c->category = which;
      return root_->add(std::move(c));
    };
    const auto& global = children_of[0];
    Node* imports = category(QObject::tr("Imports"), Category::Imports);
    Node* exports = category(QObject::tr("Exports"), Category::Exports);
    Node* functions = category(QObject::tr("Functions"), Category::Functions);
    Node* labels = category(QObject::tr("Labels"), Category::Labels);
    Node* classes = category(QObject::tr("Classes"), Category::Classes);
    Node* namespaces = category(QObject::tr("Namespaces"), Category::Namespaces);
    for (const program::Symbol* s : global) {
      if (st.external(*s) && s->type == st.library_type) {
        imports->add(with_children(*s, 0));
      } else if (st.external(*s)) {
        imports->add(make(*s));  // external symbols outside any library
      } else if (s->type == st.function_type) {
        functions->add(with_children(*s, 0));
      } else if (s->type == st.label_type) {
        labels->add(make(*s));
      } else if (s->type == st.class_type) {
        classes->add(with_children(*s, 0));
      } else if (s->type == st.namespace_type) {
        namespaces->add(with_children(*s, 0));
      }
    }
    // Exports: what the external entry points are called (their primary symbols).
    for (const Address& a : m.entry_points()) {
      auto it = at.find(a);
      if (it == at.end()) continue;
      for (const program::Symbol* s : it->second) {
        if (st.primary(*s)) exports->add(make(*s));
      }
    }
    for (const auto& c : root_->children) {
      std::ranges::sort(c->children, name_less);
      for (int i = 0; i < static_cast<int>(c->children.size()); ++i) c->children[static_cast<std::size_t>(i)]->row = i;
      organize(*c, threshold);
    }
    // A folder's count after its name: the symbols in it, its prefix groups' with them.
    const QLocale locale;
    std::function<int(Node&)> count = [&](Node& n) {
      int symbols = 0;
      for (const auto& c : n.children) {
        const int inside = count(*c);
        symbols += c->kind == Node::Kind::Group ? inside : 1;
      }
      const bool folder = n.kind == Node::Kind::Category || n.kind == Node::Kind::Group || n.kind == Node::Kind::Library ||
                          n.kind == Node::Kind::Namespace || n.kind == Node::Kind::Class;
      if (folder && &n != root_.get()) n.trail = locale.toString(symbols);
      return symbols;
    };
    count(*root_);
  }

  std::unique_ptr<Node> root_ = std::make_unique<Node>();
  std::map<std::int64_t, Node*> by_id_;
  bool tinted_ = true;
  const Indicators* indicators_ = nullptr;
  mutable std::map<std::pair<Node::Kind, program::Provenance>, QIcon> badged_;
};

/// What a row is: its symbol, so a renamed one is the same row; a folder that's no symbol, its name.
static QString row_key(const QModelIndex& i) {
  const qlonglong id = i.data(SymbolTreeModel::kSymbolRole).toLongLong();
  return id > 0 ? QString::number(id) : i.data().toString();
}

SymbolTreePanel::SymbolTreePanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  filter_ = panel_filter(this);
  QHBoxLayout* bar = bar_layout();
  bar->addWidget(filter_);
  bar->addWidget(follow_toggle(store_, keys::symbol_tree_follow, this));
  layout->addLayout(bar);
  stack_ = new QStackedWidget(this);
  empty_ = new EmptyState(stack_);
  clear_filter_ = new QAction(tr("Clear the Filter"), this);
  connect(clear_filter_, &QAction::triggered, this, [this] { set_filter(QString()); });
  model_ = new SymbolTreeModel(this);
  model_->set_tinted(store_.get(keys::panel_symbol_colors));
  proxy_ = new TextFilterProxy(0, this, SymbolTreeModel::kFolderRole);
  proxy_->setSourceModel(model_);
  view_ = new QTreeView(stack_);
  view_->setModel(proxy_);
  view_->setHeaderHidden(true);
  view_->setUniformRowHeights(true);
  view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  view_->setFrameShape(QFrame::NoFrame);
  use_row_design(view_);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(view_, &QWidget::customContextMenuRequested, this, [this](QPoint at) {
    // Over a row not selected: that row alone, as a file manager's.
    const QModelIndex under = view_->indexAt(at);
    if (under.isValid() && !view_->selectionModel()->isSelected(under)) {
      view_->selectionModel()->setCurrentIndex(under, QItemSelectionModel::ClearAndSelect);
    }
    Q_EMIT menu_requested(view_->viewport()->mapToGlobal(at));
  });
  stack_->addWidget(empty_);
  stack_->addWidget(view_);
  layout->addWidget(stack_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  debounce_ = new QTimer(this);
  debounce_->setSingleShot(true);
  debounce_->setInterval(150);
  connect(debounce_, &QTimer::timeout, this, &SymbolTreePanel::refilter);
  connect(filter_, &QLineEdit::textChanged, debounce_, qOverload<>(&QTimer::start));
  use_panel_keys(filter_, view_);
  unfiltered_ = new FilterPlace(view_, row_key);
  connect(view_, &QTreeView::activated, this, [this](const QModelIndex& index) {
    if (auto a = model_->address_of(proxy_->mapToSource(index))) Q_EMIT activated(*a);
  });
  connect(view_, &QTreeView::clicked, this, [this](const QModelIndex& index) {
    if (!click_goes(store_)) return;
    if (auto a = model_->address_of(proxy_->mapToSource(index))) {
      Q_EMIT picked(*a);
    } else {
      view_->setExpanded(index, !view_->isExpanded(index));  // a folder has nowhere else to go
    }
  });
  // One click opens a folder: a second mustn't close it again.
  view_->setExpandsOnDoubleClick(!store_.get(keys::panel_single_click));
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& k : changed) {
      if (k == keys::panel_single_click.name) QMetaObject::invokeMethod(this, [this] { view_->setExpandsOnDoubleClick(!store_.get(keys::panel_single_click)); }, Qt::QueuedConnection);
      if (k.starts_with("panels.filter.")) QMetaObject::invokeMethod(this, [this] { refilter(); }, Qt::QueuedConnection);
      if (k == keys::panel_symbol_colors.name) {
        QMetaObject::invokeMethod(this, [this] {
          model_->set_tinted(store_.get(keys::panel_symbol_colors));
          view_->viewport()->update();
        }, Qt::QueuedConnection);
      }
    }
  });
  clear();
}

SymbolTreePanel::~SymbolTreePanel() = default;

std::vector<std::int64_t> SymbolTreePanel::selected_symbols() const {
  QModelIndexList rows = view_->selectionModel()->selectedRows();
  std::ranges::sort(rows, [this](const QModelIndex& a, const QModelIndex& b) { return view_->visualRect(a).top() < view_->visualRect(b).top(); });
  std::vector<std::int64_t> out;
  for (const QModelIndex& i : rows) {
    const std::int64_t id = proxy_->data(i, SymbolTreeModel::kSymbolRole).toLongLong();
    if (id >= 0 && std::ranges::find(out, id) == out.end()) out.push_back(id);
  }
  return out;
}

std::int64_t SymbolTreePanel::current_symbol() const {
  const QModelIndex i = view_->currentIndex();
  return i.isValid() ? proxy_->data(i, SymbolTreeModel::kSymbolRole).toLongLong() : -1;
}

SymbolTreePanel::Category SymbolTreePanel::current_category() const {
  const QModelIndex i = view_->currentIndex();
  return i.isValid() ? static_cast<Category>(proxy_->data(i, SymbolTreeModel::kCategoryRole).toInt()) : Category::None;
}

bool SymbolTreePanel::select_symbol(std::int64_t id) {
  const QModelIndex i = proxy_->mapFromSource(model_->index_of_symbol(id));
  if (!i.isValid()) return false;
  for (QModelIndex up = i.parent(); up.isValid(); up = up.parent()) view_->expand(up);
  view_->selectionModel()->setCurrentIndex(i, QItemSelectionModel::ClearAndSelect);
  view_->scrollTo(i);
  return true;
}

void SymbolTreePanel::set_model(listing::ListingModel* model, int group_threshold) {
  model_->build(model, group_threshold);
  stack_->setCurrentWidget(view_);
  refilter();
}

void SymbolTreePanel::set_indicators(Indicators* indicators) {
  indicators_ = indicators;
  model_->set_indicators(indicators);
  connect(indicators, &Indicators::changed, this, [this] { model_->redraw(); });
}

void SymbolTreePanel::keep_open(const std::function<void()>& rebuild) {
  const TreePlace place(view_, row_key);
  rebuild();
  place.restore();
}

void SymbolTreePanel::clear() {
  model_->build(nullptr, 1);
  empty_->set_empty(EmptyPicture::Tree, tr("No program open"), tr("Open a program to see its symbols: its functions, labels, classes and namespaces."));
  stack_->setCurrentWidget(empty_);
  footer_->clear();
}

const EmptyState* SymbolTreePanel::shown_empty() const { return stack_->currentWidget() == empty_ ? empty_ : nullptr; }

void SymbolTreePanel::show_working(const QString& title, const QString& text) {
  model_->build(nullptr, 1);
  empty_->set_working(title, text);
  stack_->setCurrentWidget(empty_);
  footer_->clear();
}

void SymbolTreePanel::set_filter(const QString& text) {
  filter_->setText(text);
  debounce_->stop();
  refilter();
}

void SymbolTreePanel::refilter() {
  const bool on = !filter_->text().isEmpty();
  unfiltered_->before(on);
  const TextFilter wanted(filter_->text(), store_.get(keys::panel_filter_mode), store_.get(keys::panel_filter_case));
  static_cast<TextFilterProxy*>(proxy_)->set(wanted);
  view_->viewport()->update();  // the rows that stay have other marks
  // Show the matches: open the folders down to them, once the filter narrows them enough.
  if (filter_->text().size() >= 2) view_->expandAll();
  // A program's tree with nothing the filter lets by: say so, and how to see it all again.
  if (stack_->currentWidget() == empty_ && empty_->working()) return;
  if (model_->rowCount({}) == 0) return;
  footer_->set_count(model_->symbols(wanted), model_->symbols({QString(), "contains", false}), tr("symbols"), tr("symbol"));
  if (proxy_->rowCount({}) == 0 && !filter_->text().isEmpty()) {
    empty_->set_empty(EmptyPicture::Search, tr("Nothing matches \"%1\"").arg(filter_->text()), tr("No symbol's name has it."), {clear_filter_}, false);
    stack_->setCurrentWidget(empty_);
  } else {
    stack_->setCurrentWidget(view_);
  }
  unfiltered_->after(on);
}

}  // namespace geryon::ui
