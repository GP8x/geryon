#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/classes_panel.hh"

#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStandardItemModel>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <fstream>
#include <functional>
#include <map>
#include <nlohmann/json.hpp>
#include <set>

#include "geryon/db/writer.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "tree_place.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace {

constexpr int kNsRole = Qt::UserRole + 1;      ///< a class row's namespace id; 0 for a folder
constexpr int kFolderRole = Qt::UserRole + 2;  ///< a namespace that only holds classes
constexpr int kAddressRole = Qt::UserRole + 3;  ///< a detail row's address, as text

QTreeWidget* detail_tree(const QStringList& headers, QWidget* parent) {
  auto* t = new QTreeWidget(parent);
  t->setHeaderLabels(headers);
  t->setRootIsDecorated(true);
  t->setUniformRowHeights(true);
  t->setAlternatingRowColors(false);
  t->header()->setStretchLastSection(true);
  return t;
}

/// The classes among a model's rows, which are in folders and in each other.
int classes_in(const QAbstractItemModel& model, const QModelIndex& parent = {}) {
  int n = 0;
  for (int r = 0; r < model.rowCount(parent); ++r) {
    const QModelIndex i = model.index(r, 0, parent);
    n += (i.data(kFolderRole).toBool() ? 0 : 1) + classes_in(model, i);
  }
  return n;
}

QString tree_text(const QTreeWidget* t) {
  QString out;
  const auto line = [&](const QTreeWidgetItem* item, int depth) {
    QStringList cells;
    for (int c = 0; c < item->columnCount(); ++c) cells << item->text(c);
    out += QString(depth * 2, QLatin1Char(' ')) + cells.join(QLatin1Char('\t')) + QLatin1Char('\n');
  };
  std::function<void(const QTreeWidgetItem*, int)> walk = [&](const QTreeWidgetItem* item, int depth) {
    line(item, depth);
    for (int i = 0; i < item->childCount(); ++i) walk(item->child(i), depth + 1);
  };
  for (int i = 0; i < t->topLevelItemCount(); ++i) walk(t->topLevelItem(i), 0);
  return out;
}

}  // namespace

ClassesPanel::ClassesPanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);

  // The bar: the filter, Recover Classes and the hierarchy graph.
  QHBoxLayout* row = bar_layout();
  filter_ = panel_filter(this);
  row->addWidget(filter_);
  QToolButton* recover = bar_button("boxes", tr("Recover Classes…"), this);
  QToolButton* graph = bar_button("network", tr("Class hierarchy graph"), this);
  row->addWidget(recover);
  row->addWidget(graph);
  connect(recover, &QToolButton::clicked, this, [this] { Q_EMIT recover_wanted(0); });
  connect(graph, &QToolButton::clicked, this, [this] { Q_EMIT graph_wanted(current_ns()); });
  layout->addLayout(row);

  // The review's strip under it: what the run found, then its buttons, Apply last.
  banner_ = new QFrame(this);
  banner_->setObjectName(QStringLiteral("classesReviewBanner"));
  auto* strip = new QVBoxLayout(banner_);
  set_bar_metrics(strip);
  banner_text_ = new QLabel(banner_);
  banner_text_->setWordWrap(true);
  strip->addWidget(banner_text_);
  auto* bar = new QHBoxLayout;
  bar->setSpacing(metrics::bar_spacing);
  strip->addLayout(bar);
  turn_ = new QPushButton(banner_);
  auto* discard = new QPushButton(tr("Discard"), banner_);
  auto* apply = new QPushButton(tr("Apply"), banner_);
  apply->setDefault(true);
  bar->addWidget(turn_);
  bar->addStretch(1);
  bar->addWidget(discard);
  bar->addWidget(apply);
  connect(apply, &QPushButton::clicked, this, &ClassesPanel::apply_wanted);
  connect(discard, &QPushButton::clicked, this, &ClassesPanel::discard_wanted);
  connect(turn_, &QPushButton::clicked, this, [this] { show_changes(changes_->isHidden()); });
  banner_->hide();
  layout->addWidget(banner_);

  auto* split = new QSplitter(Qt::Vertical, this);
  model_ = new QStandardItemModel(this);
  proxy_ = new TextFilterProxy(0, this, kFolderRole);
  proxy_->setSourceModel(model_);
  proxy_->setSortCaseSensitivity(Qt::CaseInsensitive);
  tree_ = new QTreeView(split);
  tree_->setModel(proxy_);
  tree_->setHeaderHidden(true);
  tree_->setUniformRowHeights(true);
  tree_->setSortingEnabled(true);
  tree_->sortByColumn(0, Qt::AscendingOrder);
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(tree_, &QTreeView::customContextMenuRequested, this, &ClassesPanel::show_menu);
  connect(tree_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex&, const QModelIndex&) { show_class(current_ns()); });

  tabs_ = new QTabWidget(split);
  tabs_->setDocumentMode(true);
  overview_ = new QTextBrowser(tabs_);
  overview_->setOpenLinks(false);
  connect(overview_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
    const std::shared_ptr<ProgramDocument> doc = document_.lock();
    if (doc == nullptr) return;
    if (url.scheme() == QStringLiteral("address")) {
      if (const auto a = doc->listing().program().addresses().parse(url.path().toStdString())) Q_EMIT activated(*a);
    } else if (url.scheme() == QStringLiteral("class")) {
      bool ok = false;
      const std::int64_t ns = url.path().toLongLong(&ok);
      if (!ok) return;
      if (const analysis::ClassInfo* c = info_of(ns)) select_class(QString::fromStdString(c->path));
    }
  });
  vftables_ = detail_tree({tr("Vftable or Slot"), tr("Function"), tr("Address")}, tabs_);
  members_ = detail_tree({tr("Offset"), tr("Name"), tr("Type"), tr("Comment")}, tabs_);
  functions_ = detail_tree({tr("Role"), tr("Function"), tr("Address"), tr("Step"), tr("Reason")}, tabs_);
  changes_ = detail_tree({tr("Change"), tr("Address")}, this);
  changes_->header()->setStretchLastSection(false);
  changes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  changes_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  changes_->hide();
  tabs_->addTab(overview_, tr("Overview"));
  tabs_->addTab(vftables_, tr("Vftables"));
  tabs_->addTab(members_, tr("Members"));
  tabs_->addTab(functions_, tr("Functions"));
  for (QTreeWidget* t : {vftables_, members_, functions_, changes_}) {
    connect(t, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* item, int) { go(item, true); });
    connect(t, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int) {
      if (click_goes(store_)) go(item, false);
    });
  }
  split->addWidget(tree_);
  split->addWidget(tabs_);
  split->setStretchFactor(0, 3);
  split->setStretchFactor(1, 2);
  stack_ = new EmptyStack(split, this);
  layout->addWidget(stack_, 1);
  layout->addWidget(changes_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  use_panel_keys(filter_, tree_);
  unfiltered_ = new FilterPlace(tree_, [](const QModelIndex& i) {
    const qlonglong ns = i.data(kNsRole).toLongLong();
    return ns > 0 ? QString::number(ns) : i.data().toString();
  });
  filtering_ = new RowsFilter(store_, filter_, tree_, [this](const TextFilter& f) {
    unfiltered_->before(!f.empty());
    static_cast<TextFilterProxy*>(proxy_)->set(f);
    if (!f.empty()) tree_->expandAll();
    unfiltered_->after(!f.empty());
    show_count();
    return proxy_->rowCount();
  });
  rebuild();  // no program yet
}

ClassesPanel::~ClassesPanel() = default;

void ClassesPanel::set_document(const std::shared_ptr<ProgramDocument>& document, ListingView* view) {
  document_ = document;
  listing_ = view;
  review_.reset();
  refresh();
}

void ClassesPanel::refresh() {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  stored_ = doc != nullptr && doc->loaded() ? analysis::stored_classes(doc->listing()) : std::vector<analysis::ClassInfo>{};
  rebuild();
}

void ClassesPanel::show_review(std::optional<Review> review) {
  review_ = std::move(review);
  if (review_) {
    banner_text_->setText(tr("%n class(es) recovered", nullptr, static_cast<int>(review_->result.classes.size())) + QStringLiteral(" · ") +
                          tr("%n change(s)", nullptr, static_cast<int>(review_->changes.size())));
    fill_changes();
  }
  banner_->setVisible(review_.has_value());
  show_changes(review_.has_value());
  refresh();
}

void ClassesPanel::show_changes(bool on) {
  on = on && review_.has_value();
  stack_->setVisible(!on);
  changes_->setVisible(on);
  turn_->setText(on ? tr("Show classes") : tr("Show changes"));
}

QString ClassesPanel::banner_text() const { return banner_->isVisible() || review_ ? banner_text_->text() : QString(); }

const analysis::ClassInfo* ClassesPanel::info_of(std::int64_t ns) const {
  // A run under review speaks for its classes; the records for the rest.
  if (review_) {
    for (const analysis::ClassInfo& c : review_->result.classes) {
      if (c.ns == ns) return &c;
    }
  }
  for (const analysis::ClassInfo& c : stored_) {
    if (c.ns == ns) return &c;
  }
  return nullptr;
}

void ClassesPanel::set_recover(QAction* recover) {
  recover_ = recover;
  rebuild();
}

void ClassesPanel::rebuild() {
  const std::int64_t keep = current_ns();
  // What's open stays open; a fresh tree starts with its top level open.
  const bool fresh = model_->rowCount() == 0;
  const TreePlace place(tree_, [](const QModelIndex& i) {
    const qlonglong ns = i.data(kNsRole).toLongLong();
    return ns > 0 ? QString::number(ns) : i.data().toString();
  });
  model_->clear();
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr || !doc->loaded()) {
    if (!opening_.isEmpty()) return stack_->show_working(tr("Opening %1").arg(opening_), tr("Reading the program"));
    return stack_->show_empty(EmptyPicture::Tree, tr("No program open"), tr("Open a program to see its C++ classes, their methods and how they derive."));
  }
  const program::SymbolTable& table = doc->listing().symbols();
  // Every class namespace, by its namespaces; a folder for each namespace above one.
  std::map<std::int64_t, QStandardItem*> folders;
  const std::function<QStandardItem*(std::int64_t)> folder_of = [&](std::int64_t ns) -> QStandardItem* {
    if (ns == 0) return model_->invisibleRootItem();
    if (const auto it = folders.find(ns); it != folders.end()) return it->second;
    const program::Symbol* s = table.find(ns);
    if (s == nullptr || s->type == table.library_type) return model_->invisibleRootItem();
    QStandardItem* parent = folder_of(table.parent_namespace(*s));
    auto* item = new QStandardItem(QString::fromStdString(table.name(*s)));
    item->setEditable(false);
    item->setData(QVariant::fromValue<qlonglong>(s->type == table.class_type ? s->id : 0), kNsRole);
    item->setData(s->type != table.class_type, kFolderRole);
    parent->appendRow(item);
    folders[ns] = item;
    return item;
  };
  QModelIndex reselect;
  for (const program::Symbol& s : table.all()) {
    if (s.type != table.class_type) continue;
    QStandardItem* item = folder_of(s.id);
    const analysis::ClassInfo* info = info_of(s.id);
    item->setData(QVariant::fromValue<qlonglong>(s.id), kNsRole);
    item->setData(false, kFolderRole);
    // Recovered or not: a class not recovered yet in the plain text color's lighter shade.
    if (info == nullptr) {
      item->setForeground(palette().brush(QPalette::Disabled, QPalette::Text));
      item->setToolTip(tr("Not recovered yet"));
    } else if (review_ && std::ranges::any_of(review_->result.classes, [&](const analysis::ClassInfo& c) { return c.ns == s.id; })) {
      QFont f = item->font();
      f.setItalic(true);
      item->setFont(f);
      item->setToolTip(tr("Recovered by the run under review"));
    }
  }
  if (model_->rowCount() == 0) {
    stack_->show_empty(EmptyPicture::Tree, tr("No classes"),
                       tr("Recover Classes finds a C++ program's classes from its RTTI and vftables, with their constructors and structures."),
                       recover_ != nullptr ? QList<QAction*>{recover_} : QList<QAction*>{});
  } else {
    stack_->show_content();
  }
  if (fresh) tree_->expandToDepth(0);
  if (!fresh) place.restore();
  if (keep != 0) {
    if (const program::Symbol* s = table.find(keep)) select_class(QString::fromStdString(table.path(*s)));
  }
  show_class(current_ns());
  show_count();
}

void ClassesPanel::show_count() {
  const int all = classes_in(*model_);
  all == 0 ? footer_->clear() : footer_->set_count(filter_->text().isEmpty() ? all : classes_in(*proxy_), all, tr("classes"), tr("class"));
}

std::int64_t ClassesPanel::current_ns() const {
  const QModelIndex i = tree_->currentIndex();
  return i.isValid() ? i.data(kNsRole).toLongLong() : 0;
}

QStringList ClassesPanel::class_paths() const {
  QStringList out;
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr) return out;
  const program::SymbolTable& table = doc->listing().symbols();
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int r = 0; r < proxy_->rowCount(parent); ++r) {
      const QModelIndex i = proxy_->index(r, 0, parent);
      const std::int64_t ns = i.data(kNsRole).toLongLong();
      if (ns != 0) {
        if (const program::Symbol* s = table.find(ns)) out << QString::fromStdString(table.path(*s));
      }
      walk(i);
    }
  };
  walk({});
  return out;
}

bool ClassesPanel::select_class(const QString& path) {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr) return false;
  const program::SymbolTable& table = doc->listing().symbols();
  QModelIndex found;
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int r = 0; r < proxy_->rowCount(parent) && !found.isValid(); ++r) {
      const QModelIndex i = proxy_->index(r, 0, parent);
      const std::int64_t ns = i.data(kNsRole).toLongLong();
      if (ns != 0) {
        if (const program::Symbol* s = table.find(ns); s != nullptr && QString::fromStdString(table.path(*s)) == path) {
          found = i;
          return;
        }
      }
      walk(i);
    }
  };
  walk({});
  if (!found.isValid()) return false;
  tree_->setCurrentIndex(found);
  tree_->scrollTo(found);
  show_class(current_ns());
  return true;
}

QString ClassesPanel::current_class() const {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  const std::int64_t ns = current_ns();
  if (doc == nullptr || ns == 0) return {};
  const program::SymbolTable& table = doc->listing().symbols();
  const program::Symbol* s = table.find(ns);
  return s != nullptr ? QString::fromStdString(table.path(*s)) : QString();
}

void ClassesPanel::set_filter(const QString& text) {
  filter_->setText(text);
  filtering_->run();
}

QString ClassesPanel::address_text(program::Address a) const { return QString::fromStdString(program::ghidra_address_string(a)); }

QString ClassesPanel::function_name(program::Address a) const {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr) return {};
  const program::Symbol* s = doc->listing().primary_symbol(a);
  return s != nullptr ? QString::fromStdString(doc->listing().symbols().name(*s)) : address_text(a);
}

void ClassesPanel::show_class(std::int64_t ns) {
  const analysis::ClassInfo* info = ns != 0 ? info_of(ns) : nullptr;
  fill_overview(info, ns);
  fill_vftables(info);
  fill_members(info);
  fill_functions(info);
  // The classes have the height until one of them is chosen.
  tabs_->setVisible(ns != 0);
}

void ClassesPanel::fill_overview(const analysis::ClassInfo* info, std::int64_t ns) {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr || ns == 0) {
    overview_->setHtml(doc == nullptr ? tr("Open a program to see its classes.") : tr("Pick a class."));
    return;
  }
  const program::SymbolTable& table = doc->listing().symbols();
  const program::Symbol* s = table.find(ns);
  const auto esc = [](const std::string& t) { return QString::fromStdString(t).toHtmlEscaped(); };
  QString html = QStringLiteral("<h3>%1</h3>").arg(s != nullptr ? esc(table.path(*s)) : QString());
  if (info == nullptr) {
    html += QStringLiteral("<p>%1</p>").arg(tr("Not recovered yet. Recover Classes works out its vftables, its constructors and destructors and its structure; "
                                               "its context menu recovers its hierarchy alone."));
    overview_->setHtml(html);
    return;
  }
  QStringList rows;
  const auto row = [&](const QString& k, const QString& v) { rows << QStringLiteral("<tr><td><b>%1</b></td><td>%2</td></tr>").arg(k, v); };
  QStringList parents;
  for (std::size_t i = 0; i < info->parents.size(); ++i) {
    const program::Symbol* p = table.find(info->parents[i]);
    const QString name = p != nullptr ? esc(table.path(*p)) : tr("(gone)");
    QString link = QStringLiteral("<a href=\"class:%1\">%2</a>").arg(info->parents[i]).arg(name);
    if (i < info->virtual_parents.size() && info->virtual_parents[i]) link += tr(" (virtual)");
    parents << link;
  }
  row(tr("Parents"), parents.isEmpty() ? tr("none") : parents.join(QStringLiteral(", ")));
  QStringList children;
  const std::vector<analysis::ClassInfo>& all = review_ ? review_->result.classes : stored_;
  for (const analysis::ClassInfo& c : all) {
    if (std::ranges::find(c.parents, ns) != c.parents.end()) children << QStringLiteral("<a href=\"class:%1\">%2</a>").arg(c.ns).arg(esc(c.path));
  }
  if (!children.isEmpty()) row(tr("Children"), children.join(QStringLiteral(", ")));
  row(tr("Inheritance"), info->virtual_inheritance ? tr("virtual") : info->multiple_inheritance ? tr("multiple") : info->single_inheritance ? tr("single") : tr("none"));
  row(tr("Structure"), info->structure.empty() ? tr("none") : esc(info->structure));
  if (info->descriptor) row(tr("RTTI"), QStringLiteral("<a href=\"address:%1\">%1</a>").arg(address_text(*info->descriptor)));
  row(tr("Vftables"), QString::number(info->vftables.size()));
  row(tr("Functions"), QString::number(info->roles.size()));
  html += QStringLiteral("<table cellspacing=\"4\">") + rows.join(QString()) + QStringLiteral("</table>");
  overview_->setHtml(html);
}

void ClassesPanel::fill_vftables(const analysis::ClassInfo* info) {
  vftables_->clear();
  if (info == nullptr) return;
  for (const analysis::ClassVftable& v : info->vftables) {
    auto* top = new QTreeWidgetItem(vftables_, {QString::fromStdString(v.structure.empty() ? std::string("vftable") : v.structure.substr(v.structure.rfind('/') + 1)),
                                                QString(), address_text(v.address)});
    top->setData(0, kAddressRole, address_text(v.address));
    int slot = 0;
    for (const std::optional<program::Address>& f : v.slots) {
      ++slot;
      auto* item = new QTreeWidgetItem(top, {tr("slot %1").arg(slot), f ? function_name(*f) : tr("(null)"), f ? address_text(*f) : QString()});
      if (f) item->setData(0, kAddressRole, address_text(*f));
    }
  }
  vftables_->expandToDepth(0);
}

void ClassesPanel::fill_members(const analysis::ClassInfo* info) {
  members_->clear();
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (info == nullptr || doc == nullptr || info->structure.empty()) return;
  const program::DataTypeManager& types = doc->listing().types();
  const program::DataTypeRecord* s = types.listed_named(info->structure);
  if (s == nullptr) {
    new QTreeWidgetItem(members_, {QString(), tr("(%1 isn't in the program now)").arg(QString::fromStdString(info->structure))});
    return;
  }
  for (const program::TypeComponent& k : s->components) {
    new QTreeWidgetItem(members_, {QStringLiteral("0x%1").arg(k.offset, 0, 16), QString::fromStdString(k.name.value_or(std::string())),
                                   QString::fromStdString(types.name(k.type)), QString::fromStdString(k.comment.value_or(std::string()))});
  }
}

void ClassesPanel::fill_functions(const analysis::ClassInfo* info) {
  functions_->clear();
  if (info == nullptr) return;
  for (const analysis::ClassRole& r : info->roles) {
    auto* item = new QTreeWidgetItem(functions_, {QString::fromStdString(analysis::role_title(r.role)), function_name(r.function), address_text(r.function),
                                                  QString::fromStdString(r.step), QString::fromStdString(r.reason)});
    item->setData(0, kAddressRole, address_text(r.function));
    item->setToolTip(4, QString::fromStdString(r.reason));
    for (const program::Address link : r.links) {
      auto* child = new QTreeWidgetItem(item, {tr("refers to"), function_name(link), address_text(link)});
      child->setData(0, kAddressRole, address_text(link));
    }
  }
}

void ClassesPanel::fill_changes() {
  changes_->clear();
  if (!review_) return;
  std::map<QString, QTreeWidgetItem*> groups;
  for (const ClassChange& c : review_->changes) {
    QTreeWidgetItem*& group = groups[c.group];
    if (group == nullptr) {
      group = new QTreeWidgetItem(changes_, {c.group});
      group->setFirstColumnSpanned(true);
    }
    auto* item = new QTreeWidgetItem(group, {c.text, c.at ? address_text(*c.at) : QString()});
    item->setToolTip(0, c.text);
    if (c.at) item->setData(0, kAddressRole, address_text(*c.at));
  }
  for (auto& [name, item] : groups) item->setText(0, QStringLiteral("%1 (%2)").arg(name).arg(item->childCount()));
}

void ClassesPanel::go(QTreeWidgetItem* item, bool activate) {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (item == nullptr || doc == nullptr) return;
  const QString text = item->data(0, kAddressRole).toString();
  if (text.isEmpty()) return;
  const auto a = doc->listing().program().addresses().parse(text.toStdString());
  if (!a) return;
  if (activate) {
    Q_EMIT activated(*a);
  } else {
    Q_EMIT picked(*a);
  }
}

bool ClassesPanel::recoverable() const {
  const std::int64_t ns = current_ns();
  return ns != 0 && info_of(ns) == nullptr && !review_;
}

QString ClassesPanel::tab_text(const QString& tab) const {
  if (tab == QStringLiteral("Overview")) return overview_->toPlainText();
  if (tab == QStringLiteral("Vftables")) return tree_text(vftables_);
  if (tab == QStringLiteral("Members")) return tree_text(members_);
  if (tab == QStringLiteral("Functions")) return tree_text(functions_);
  if (tab == QStringLiteral("Changes")) return tree_text(changes_);
  return {};
}

void ClassesPanel::show_menu(const QPoint& at) {
  const std::int64_t ns = current_ns();
  ItemMenu menu(this);
  if (ns != 0) {
    QAction* one = menu.addAction(tr("Recover This Class's Hierarchy…"), this, [this, ns] { Q_EMIT recover_wanted(ns); });
    one->setEnabled(recoverable());
    menu.addAction(tr("Show Hierarchy Graph"), this, [this, ns] { Q_EMIT graph_wanted(ns); });
    menu.addSeparator();
  }
  menu.addAction(tr("Recover Classes…"), this, [this] { Q_EMIT recover_wanted(0); })->setEnabled(!review_);
  menu.addAction(tr("Export C++ Header…"), this, &ClassesPanel::export_header_dialog)->setEnabled(!stored_.empty());
  menu.exec(tree_->viewport()->mapToGlobal(at));
}

QString ClassesPanel::export_header(const QString& file, HeaderScope scope) {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr || !doc->loaded()) return tr("Open a program to export its classes.");
  if (stored_.empty()) return tr("No class is recovered yet: Recover Classes first.");
  std::vector<std::int64_t> chosen;
  const std::int64_t ns = current_ns();
  if (scope != HeaderScope::All) {
    if (ns == 0 || info_of(ns) == nullptr) return tr("Pick a recovered class.");
    chosen.push_back(ns);
    if (scope == HeaderScope::Hierarchy) {
      // Its connected hierarchy: parents and children, theirs, and so on.
      std::set<std::int64_t> seen{ns};
      for (std::size_t i = 0; i < chosen.size(); ++i) {
        const std::int64_t at = chosen[i];
        for (const analysis::ClassInfo& c : stored_) {
          const bool parent_of_it = std::ranges::find(c.parents, at) != c.parents.end();
          const bool child_of_it = c.ns == at;
          if (parent_of_it && seen.insert(c.ns).second) chosen.push_back(c.ns);
          if (child_of_it) {
            for (const std::int64_t p : c.parents) {
              if (seen.insert(p).second) chosen.push_back(p);
            }
          }
        }
      }
    }
  }
  auto editor = doc->editor();
  if (!editor) return QString::fromStdString(editor.error().message);
  analysis::ClassHeaderOptions options;
  options.guard = QFileInfo(file).fileName().toStdString();
  auto header = analysis::class_header(**editor, doc->listing(), chosen, options);
  if (!header) return QString::fromStdString(header.error().message);
  std::ofstream out(file.toStdString(), std::ios::binary);
  out << *header;
  if (!out) return tr("Couldn't write %1").arg(file);
  return {};
}

void ClassesPanel::export_header_dialog() {
  // Which classes, when one is picked; every recovered class else.
  HeaderScope scope = HeaderScope::All;
  if (const analysis::ClassInfo* info = info_of(current_ns()); current_ns() != 0 && info != nullptr) {
    const QString name = QString::fromStdString(info->name);
    const std::size_t count = stored_.size();
    ui::Pick k;
    k.title = tr("Export which classes as a C++ header?");
    k.icon = "file-code";
    k.rows.push_back({tr("Every recovered class"), {}, tr("%n class(es)", nullptr, static_cast<int>(count)), std::nullopt});
    k.rows.push_back({tr("%1's hierarchy").arg(name), {}, {}, std::nullopt});
    k.rows.push_back({tr("%1 and its ancestors").arg(name), {}, {}, std::nullopt});
    const std::optional<int> chosen = ui::pick(this, k);
    if (!chosen) return;
    scope = *chosen == 1 ? HeaderScope::Hierarchy : *chosen == 2 ? HeaderScope::Class : HeaderScope::All;
  }
  const QString file = QFileDialog::getSaveFileName(this, tr("Export C++ Header"), QStringLiteral("classes.hpp"), tr("C++ headers (*.hpp *.h);;All files (*)"));
  if (file.isEmpty()) return;
  const QString problem = export_header(file, scope);
  if (!problem.isEmpty()) return notify_refusal(this, problem);
  notify(this, tr("Wrote %1").arg(QFileInfo(file).fileName()), Tone::Success);
}

void ClassesPanel::add_commands(CommandRegistry& commands) {
  const QString group = tr("Classes");
  commands.add(QStringLiteral("classes.graph"), tr("Class Hierarchy Graph"), group, [this] { Q_EMIT graph_wanted(current_ns()); }, {}, this);
  commands.add(QStringLiteral("classes.recover_hierarchy"), tr("Recover This Class's Hierarchy…"), group, [this] { Q_EMIT recover_wanted(current_ns()); }, {}, this);
  commands.set_need(QStringLiteral("classes.recover_hierarchy"), tr("apply or discard the one in review"), [this](QWidget*) { return !review_; });
  commands.set_need(QStringLiteral("classes.recover_hierarchy"), tr("choose a class not recovered yet"), [this](QWidget*) { return recoverable(); });
  commands.add(QStringLiteral("classes.export_header"), tr("Export C++ Header…"), group, [this] { export_header_dialog(); }, {}, this);
}

// --- What a run changed, for review ------------------------------------------------------------

std::vector<ClassChange> class_changes(const listing::ListingModel& model, const analysis::ClassRecoveryResult& result, const db::Changes& undone) {
  using json = nlohmann::json;
  const program::Program& program = model.program();
  std::vector<ClassChange> out;
  const QString types = QObject::tr("Types made or changed"), functions = QObject::tr("Functions renamed or given a signature");
  const QString made = QObject::tr("Functions made by the fixup"), labels = QObject::tr("Labels and data");
  const QString comments = QObject::tr("Comments"), bookmarks = QObject::tr("Bookmarks"), kept = QObject::tr("Kept by the overwrite policy");
  for (const program::Address a : result.made_functions) out.push_back({made, QString::fromStdString(program::ghidra_address_string(a)), a});
  const auto column = [&](const std::string& table, std::string_view name) -> int {
    const db::TableInfo* t = program.db().find_table(table);
    if (t == nullptr) return -1;
    for (std::size_t i = 0; i < t->schema.columns.size(); ++i) {
      if (t->schema.columns[i].name == name) return static_cast<int>(i);
    }
    return -1;
  };
  const auto text_at = [](const db::Record& r, int i) { return i >= 0 && static_cast<std::size_t>(i) < r.values.size() ? r.values[static_cast<std::size_t>(i)].bytes : std::string(); };
  std::set<std::int64_t> signed_functions;  // a function's signature, once however many records
  std::map<std::string, int> type_counts;
  for (const db::RecordChange& c : undone.records) {
    // The run's record is `before` (what the undo took away), what was there `after`.
    const db::Record* run = c.before ? &*c.before : nullptr;
    const db::Record* was = c.after ? &*c.after : nullptr;
    if (c.table == "Symbols" && run != nullptr) {
      const std::string name = run->values[0].bytes;
      const int type = static_cast<int>(run->values[3].integer);
      const program::Address at = program.decode(run->values[1].integer);
      const bool renamed = was != nullptr && was->values[0].bytes != name;
      const QString what = was == nullptr ? QObject::tr("%1 made").arg(QString::fromStdString(name))
                                          : renamed ? QObject::tr("%1 renamed %2").arg(QString::fromStdString(was->values[0].bytes), QString::fromStdString(name))
                                                    : QObject::tr("%1 moved or changed").arg(QString::fromStdString(name));
      if (type == 5) {  // a function
        out.push_back({functions, what, at.valid() ? std::optional(at) : std::nullopt});
      } else if (type != 6 && type != 7) {  // not a parameter or local: those are the signature's
        out.push_back({labels, what, at.valid() ? std::optional(at) : std::nullopt});
      }
    } else if (c.table == "Function Data") {
      if (!signed_functions.insert(c.key.integer).second) continue;
      const program::Symbol* f = model.symbols().find(c.key.integer);
      const QString name = f != nullptr ? QString::fromStdString(model.symbols().name(*f)) : QString::number(c.key.integer);
      out.push_back({functions, QObject::tr("%1's signature").arg(name), f != nullptr && f->address.valid() ? std::optional(f->address) : std::nullopt});
    } else if (c.table == "Data" && run != nullptr) {
      const program::Address at = program.decode(c.key.integer);
      out.push_back({labels, QObject::tr("data at %1").arg(QString::fromStdString(program::ghidra_address_string(at))), at});
    } else if (c.table == "Comments") {
      const program::Address at = program.decode(c.key.integer);
      out.push_back({comments, QObject::tr("comments at %1").arg(QString::fromStdString(program::ghidra_address_string(at))), at});
    } else if (c.table.starts_with("Bookmarks") && run != nullptr && !run->values.empty()) {
      const program::Address at = program.decode(run->values[0].integer);
      const std::string category = text_at(*run, column(c.table, "Category"));
      const std::string comment = text_at(*run, column(c.table, "Comment"));
      out.push_back({bookmarks, QString::fromStdString(category + (comment.empty() ? "" : ": " + comment)), at});
    } else if (c.table == "Property Map - Geryon Overwritten" && run != nullptr && !run->values.empty()) {
      const json list = json::parse(run->values[0].bytes, nullptr, false);
      if (!list.is_array()) continue;
      const program::Address at = program.decode(c.key.integer);
      for (const json& v : list) {
        if (!v.is_object() || v.value("state", std::string()) != "kept") continue;
        out.push_back({kept, QObject::tr("%1 kept: %2").arg(QString::fromStdString(v.value("kind", std::string())), QString::fromStdString(v.value("before", std::string()))), at});
      }
    } else if (program::is_type_table(c.table) && run != nullptr) {
      const int name_column = column(c.table, "Name");
      const std::string name = text_at(*run, name_column);
      if (name.empty()) {
        ++type_counts[c.table];
      } else {
        out.push_back({types, QObject::tr("%1 %2").arg(QString::fromStdString(name), was == nullptr ? QObject::tr("made") : QObject::tr("changed")), std::nullopt});
      }
    }
  }
  for (const auto& [table, n] : type_counts) out.push_back({types, QObject::tr("%1: %2 records").arg(QString::fromStdString(table)).arg(n), std::nullopt});
  return out;
}

}  // namespace geryon::ui
