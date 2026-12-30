#include "geryon/ui/project_panel.hh"
#include "geryon/ui/item_menu.hh"

#include <QApplication>
#include <QHBoxLayout>
#include <QClipboard>
#include <QDragMoveEvent>
#include <QMimeData>
#include <QUrl>
#include <QDropEvent>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QPointer>
#include <QPushButton>
#include <QStandardItemModel>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTextDocumentFragment>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <map>
#include <set>

#include "geryon/project/filesystem.hh"
#include "geryon/project/naming.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/words.hh"
#include "panels/tree_place.hh"
#include "rows_filter.hh"

namespace geryon::ui {

namespace {

enum Role { FileIndexRole = Qt::UserRole + 1, PathRole, FolderRole };

/// The tree with drag-and-drop moves: dropping selected items on a folder moves them there.
class ProjectTree : public QTreeView {
 public:
  ProjectTree(ProjectPanel* panel, QWidget* parent) : QTreeView(parent), panel_(panel) {
    setDragEnabled(true);
    setAcceptDrops(true);
    setDropIndicatorShown(true);
    setDragDropMode(QAbstractItemView::InternalMove);
    setSelectionMode(QAbstractItemView::ExtendedSelection);
  }

  /// Where an item's name is, as the editor the delegate makes for it would cover it.
  [[nodiscard]] QRect name_rect(const QModelIndex& index) const {
    QAbstractItemDelegate* delegate = itemDelegateForIndex(index);
    if (delegate == nullptr || !index.isValid()) return {};
    QStyleOptionViewItem option;
    initViewItemOption(&option);
    option.rect = visualRect(index);
    QWidget probe;
    delegate->updateEditorGeometry(&probe, option, index);
    return probe.geometry();
  }

 protected:
  void dragEnterEvent(QDragEnterEvent* e) override {
    if (e->source() == nullptr && e->mimeData()->hasUrls()) return e->acceptProposedAction();  // files to import
    QTreeView::dragEnterEvent(e);
  }
  void dragMoveEvent(QDragMoveEvent* e) override {
    const QModelIndex target = indexAt(e->position().toPoint());
    const bool folder = target.isValid() && target.siblingAtColumn(0).data(FolderRole).toBool();
    if (folder && (e->source() == this || (e->source() == nullptr && e->mimeData()->hasUrls()))) {
      e->acceptProposedAction();
    } else {
      e->ignore();
    }
  }
  void dropEvent(QDropEvent* e) override {
    const QModelIndex target = indexAt(e->position().toPoint()).siblingAtColumn(0);
    if (!target.data(FolderRole).toBool()) return e->ignore();
    if (e->source() == nullptr && e->mimeData()->hasUrls()) {
      QStringList files;
      for (const QUrl& u : e->mimeData()->urls()) {
        if (u.isLocalFile()) files << u.toLocalFile();
      }
      e->acceptProposedAction();
      Q_EMIT panel_->import_requested(target.data(PathRole).toString(), files);
      return;
    }
    if (e->source() != this) return e->ignore();
    std::vector<std::string> paths;
    for (const QModelIndex& i : selectionModel()->selectedRows(0)) {
      const QString p = i.data(PathRole).toString();
      if (!p.isEmpty() && p != QStringLiteral("/")) paths.push_back(p.toStdString());
    }
    e->setDropAction(Qt::IgnoreAction);  // the panel rebuilds the tree itself
    e->accept();
    panel_->move_into(paths, target.data(PathRole).toString().toStdString());
  }

 private:
  ProjectPanel* panel_;
};

std::string_view icon_for(const project::FileEntry& f) {
  if (f.link) return "link";
  if (f.item.content_type == "Program") return "binary";
  if (f.item.content_type == "Archive") return "package";
  return "file";
}

}  // namespace

ProjectPanel::ProjectPanel(ProjectSession& session, settings::Store& store, QWidget* parent) : QWidget(parent), session_(session) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  banner_ = new QLabel(this);
  banner_->setObjectName(QStringLiteral("ProjectBanner"));
  banner_->setWordWrap(true);
  banner_->setMargin(6);
  filter_ = panel_filter(this);
  empty_ = new EmptyState(this);
  model_ = new QStandardItemModel(this);
  proxy_ = new TextFilterProxy(0, this);
  proxy_->setSourceModel(model_);
  tree_ = new ProjectTree(this, this);
  tree_->setModel(proxy_);
  tree_->setHeaderHidden(false);
  tree_->setUniformRowHeights(true);
  tree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  tree_->setFrameShape(QFrame::NoFrame);
  // As the other panels have it: the bar first, to ride in the area's title bar; why the
  // project is read-only under it, over the tree.
  QHBoxLayout* bar = bar_layout();
  bar->addWidget(filter_);
  layout->addLayout(bar);
  layout->addWidget(banner_);
  layout->addWidget(tree_, 1);
  layout->addWidget(empty_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  unfiltered_ = new FilterPlace(tree_, [](const QModelIndex& i) { return i.siblingAtColumn(0).data(PathRole).toString(); });
  filtering_ = new RowsFilter(store, filter_, tree_, [this](const TextFilter& f) {
    unfiltered_->before(!f.empty());
    proxy_->set(f);
    if (!f.empty()) tree_->expandAll();
    unfiltered_->after(!f.empty());
    update_count();
    return proxy_->rowCount();
  });
  use_panel_keys(filter_, tree_);
  connect(tree_, &QTreeView::activated, this, [this](const QModelIndex& index) {
    const project::FileEntry* f = file_at(index);
    if (f == nullptr) return;
    const QString path = QString::fromStdString(f->path);
    if ((QApplication::keyboardModifiers() & Qt::ShiftModifier) != 0) {
      Q_EMIT file_activated_other(path);
    } else {
      Q_EMIT file_activated(path);
    }
  });
  connect(tree_, &QTreeView::customContextMenuRequested, this, &ProjectPanel::show_context_menu);
  connect(&session_, &ProjectSession::opened, this, &ProjectPanel::rebuild);
  connect(&session_, &ProjectSession::closed, this, &ProjectPanel::rebuild);
  connect(&session_, &ProjectSession::changed, this, &ProjectPanel::rebuild);
  if (ThemeManager* tm = ThemeManager::instance()) {
    const auto style = [this, tm] {
      banner_->setStyleSheet(QStringLiteral("QLabel#ProjectBanner { background: %1; color: %2; border-bottom: 1px solid %3; }")
                                 .arg(tm->color("ui.panel").name(), tm->color("ui.warning").name(), tm->color("ui.border").name()));
    };
    connect(tm, &ThemeManager::changed, this, style);
    style();
  }
  rebuild();
}

const project::FileEntry* ProjectPanel::file_at(const QModelIndex& proxy_index) const {
  const QVariant v = proxy_->mapToSource(proxy_index).siblingAtColumn(0).data(FileIndexRole);
  if (!v.isValid()) return nullptr;
  const auto i = static_cast<std::size_t>(v.toULongLong());
  return i < files_.size() ? &files_[i] : nullptr;
}

void ProjectPanel::update_count() {
  // The files showing: what has no children and isn't a folder.
  int shown = 0;
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int row = 0; row < proxy_->rowCount(parent); ++row) {
      const QModelIndex index = proxy_->index(row, 0, parent);
      if (file_at(index) != nullptr) ++shown;
      walk(index);
    }
  };
  walk({});
  footer_->set_count(shown, static_cast<qint64>(files_.size()), tr("files"), tr("file"));
}

void ProjectPanel::rebuild() {
  // A name being edited is of the tree as it was.
  if (InPlaceEdit* open = InPlaceEdit::over(tree_->viewport())) open->cancel();
  const std::set<std::string> expanded = expanded_paths();
  const std::optional<std::string> selected = current_path();
  rebuilding_ = true;
  model_->clear();
  files_.clear();
  model_->setHorizontalHeaderLabels({tr("Name"), tr("Type")});
  const project::Project* p = session_.project();
  banner_->setVisible(p != nullptr && !session_.read_only_reason().isEmpty());
  banner_->setText(session_.read_only_reason());
  filter_->setVisible(p != nullptr);
  tree_->setVisible(p != nullptr);
  empty_->setVisible(p == nullptr);
  if (p == nullptr) {
    empty_->set_empty(EmptyPicture::Tree, tr("No project open"), tr("A project keeps the programs you import, your work on them and their history."), no_project_);
    rebuilding_ = false;
    return;
  }
  const bool writable = session_.writable();
  const auto entry = [writable](QStandardItem* item, const std::string& path, bool folder) {
    item->setData(QString::fromStdString(path), PathRole);
    item->setData(folder, FolderRole);
    item->setEditable(false);  // renamed in place, by rename_in_place
    item->setDragEnabled(writable && path != "/");
    item->setDropEnabled(writable && folder);
  };

  auto* root = new QStandardItem(icon("folder-tree"), session_.name());
  root->setToolTip(QString::fromStdString(session_.path().string()));
  entry(root, "/", true);
  auto* root_type = new QStandardItem();
  root_type->setEditable(false);
  model_->appendRow({root, root_type});
  std::map<std::string, QStandardItem*, std::less<>> folders = {{"/", root}};
  // Parents come before children in the walk, but make sure of it anyway.
  std::function<QStandardItem*(const std::string&)> folder_item = [&](const std::string& path) -> QStandardItem* {
    if (auto it = folders.find(path); it != folders.end()) return it->second;
    const auto slash = path.find_last_of('/');
    QStandardItem* parent = folder_item(slash == 0 ? "/" : path.substr(0, slash));
    auto* item = new QStandardItem(icon("folder"), QString::fromStdString(path.substr(slash + 1)));
    item->setToolTip(QString::fromStdString(path));
    entry(item, path, true);
    auto* type = new QStandardItem(tr("Folder"));
    type->setEditable(false);
    parent->appendRow({item, type});
    folders[path] = item;
    return item;
  };
  auto r = p->walk([&](std::string_view folder, const std::vector<project::FileEntry>& files) {
    QStandardItem* parent = folder_item(std::string(folder));
    for (const project::FileEntry& f : files) {
      auto* item = new QStandardItem(icon(icon_for(f)), QString::fromStdString(f.name));
      item->setData(QVariant::fromValue(static_cast<qulonglong>(files_.size())), FileIndexRole);
      item->setToolTip(QString::fromStdString(f.link ? f.path + " → " + f.link->path : f.path));
      entry(item, f.path, false);
      auto* type = new QStandardItem(QString::fromStdString(f.item.content_type));
      type->setEditable(false);
      parent->appendRow({item, type});
      files_.push_back(f);
    }
  });
  if (!r) {
    banner_->setVisible(true);
    banner_->setText(tr("Some of the project couldn't be read: %1").arg(QString::fromStdString(r.error().message)));
  }
  if (expanded.empty()) {
    tree_->expandToDepth(1);  // the project and its top folders
  } else {
    // An edit: keep what was open.
    std::function<void(const QModelIndex&)> reopen = [&](const QModelIndex& parent) {
      for (int row = 0; row < proxy_->rowCount(parent); ++row) {
        const QModelIndex i = proxy_->index(row, 0, parent);
        if (expanded.contains(i.data(PathRole).toString().toStdString())) tree_->expand(i);
        reopen(i);
      }
    };
    reopen({});
  }
  rebuilding_ = false;
  if (selected) select_path(*selected);
  tree_->header()->setStretchLastSection(false);
  tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  // Nothing in the project, not even a folder: how to put a program in it.
  const bool bare = files_.empty() && root->rowCount() == 0;
  if (bare) {
    empty_->set_empty(EmptyPicture::Tree, tr("No programs yet"), tr("Import a file to add its program to the project: an executable, a library, firmware or an archive."),
                      no_files_);
  }
  tree_->setVisible(!bare);
  empty_->setVisible(bare);
  update_count();
}

void ProjectPanel::show_context_menu(const QPoint& pos) {
  const QModelIndex index = tree_->indexAt(pos);
  const std::optional<std::string> path = path_at(index);
  if (!path) return;
  ItemMenu menu(this);
  const bool writable = session_.writable();
  if (const project::FileEntry* f = file_at(index)) {
    const QString file = QString::fromStdString(f->path);
    menu.addAction(tr("Open in Tab"), this, [this, file] { Q_EMIT open_requested(file, false); });
    menu.addAction(tr("Open in New Window"), this, [this, file] { Q_EMIT open_requested(file, true); });
    if (f->item.content_type == "Program") menu.addAction(icon("diff"), tr("Diff Front Program Against This…"), this, [this, file] { Q_EMIT diff_requested(file); });
    if (f->item.content_type == "Program") menu.addAction(tr("Set Language…"), this, [this, file] { Q_EMIT language_requested(file); })->setEnabled(writable);
    if (f->item.content_type == "Program") {
      // Every program selected, the one clicked among them.
      QStringList programs;
      for (const QModelIndex& i : tree_->selectionModel()->selectedRows(0)) {
        if (const project::FileEntry* sel = file_at(i); sel != nullptr && sel->item.content_type == "Program") programs << QString::fromStdString(sel->path);
      }
      if (!programs.contains(file)) programs = {file};
      menu.addAction(programs.size() == 1 ? tr("Load Libraries…") : tr("Load Libraries of %n Programs…", nullptr, static_cast<int>(programs.size())), this,
                     [this, programs] { Q_EMIT libraries_requested(programs); })
          ->setEnabled(writable);
    }
    menu.addSeparator();
  }
  menu.addAction(icon("folder"), tr("New Folder"), this, &ProjectPanel::new_folder)->setEnabled(writable);
  {
    const QModelIndex here = index;
    const QString folder = QString::fromStdString(is_folder_at(here) ? *path : project::split_path(*path).first);
    menu.addAction(icon("import"), tr("Import Files Here…"), this, [this, folder] { Q_EMIT import_requested(folder, {}); })
        ->setEnabled(writable);
  }
  if (*path != "/") {
    menu.addAction(tr("Rename"), this, &ProjectPanel::rename_current)->setEnabled(writable);
    menu.addAction(tr("Delete…"), this, &ProjectPanel::delete_current)->setEnabled(writable);
  }
  menu.addSeparator();
  const std::string copy = *path;
  menu.addAction(tr("Copy Path"), this, [copy] { QApplication::clipboard()->setText(QString::fromStdString(copy)); });
  if (const project::FileEntry* f = file_at(index)) {
    const project::FileEntry file = *f;
    menu.addAction(tr("Properties…"), this, [this, file] { show_properties(file); });
  }
  menu.exec(tree_->viewport()->mapToGlobal(pos));
}

std::optional<std::string> ProjectPanel::path_at(const QModelIndex& proxy_index) const {
  const QString p = proxy_index.siblingAtColumn(0).data(PathRole).toString();
  if (p.isEmpty()) return std::nullopt;
  return p.toStdString();
}

bool ProjectPanel::is_folder_at(const QModelIndex& proxy_index) const {
  return proxy_index.siblingAtColumn(0).data(FolderRole).toBool();
}

std::optional<std::string> ProjectPanel::current_path() const { return path_at(tree_->currentIndex()); }

std::set<std::string> ProjectPanel::expanded_paths() const {
  std::set<std::string> out;
  std::function<void(const QModelIndex&)> visit = [&](const QModelIndex& parent) {
    for (int r = 0; r < proxy_->rowCount(parent); ++r) {
      const QModelIndex i = proxy_->index(r, 0, parent);
      if (tree_->isExpanded(i)) out.insert(i.data(PathRole).toString().toStdString());
      visit(i);
    }
  };
  visit({});
  return out;
}

void ProjectPanel::select_path(const std::string& path, bool edit) {
  const QModelIndexList hits = proxy_->match(proxy_->index(0, 0), PathRole, QString::fromStdString(path), 1,
                                             Qt::MatchExactly | Qt::MatchRecursive);
  if (hits.isEmpty()) return;
  tree_->setCurrentIndex(hits.first());
  tree_->scrollTo(hits.first());
  if (edit) rename_in_place(hits.first(), false);
}

void ProjectPanel::new_folder() {
  if (!session_.writable()) return;
  const QModelIndex current = tree_->currentIndex();
  std::string parent = "/";
  if (auto p = path_at(current)) parent = is_folder_at(current) ? *p : project::split_path(*p).first;
  // "New Folder", then "New Folder (2)" …, as Ghidra names them.
  const project::Project* proj = session_.project();
  auto existing = proj->folders(parent);
  std::string name = "New Folder";
  for (int n = 2; existing && std::ranges::find(*existing, name) != existing->end(); ++n) {
    name = "New Folder (" + std::to_string(n) + ")";
  }
  if (auto r = session_.create_folder(parent, name); !r) {
    return notify_failure(this, tr("Couldn't create a folder in %1").arg(QString::fromStdString(parent)), plain_cause(r.error()), QString::fromStdString(r.error().message),
                          retry_note(this, [this] { new_folder(); }));
  }
  tree_->expand(tree_->currentIndex());
  select_path(project::join_path(parent, name), true);
}

void ProjectPanel::rename_current() {
  const QModelIndex current = tree_->currentIndex().siblingAtColumn(0);
  if (session_.writable() && current.isValid() && path_at(current) != "/") rename_in_place(current, true);
}

void ProjectPanel::rename_in_place(const QModelIndex& proxy_index, bool or_prompt) {
  const QModelIndex at = proxy_index.siblingAtColumn(0);
  const std::optional<std::string> path = path_at(at);
  const project::Project* p = session_.project();
  if (!session_.writable() || p == nullptr || !path || *path == "/") return;
  const auto [parent, old_name] = project::split_path(*path);
  const bool folder = is_folder_at(at);
  const QString name = QString::fromStdString(old_name);
  const QString in = QString::fromStdString(parent).toHtmlEscaped();
  // What else the new name changes: the program it is, or what the folder holds.
  QString reach;
  if (folder) {
    int files = 0, programs = 0;
    (void)p->walk([&](std::string_view f, const std::vector<project::FileEntry>& list) {
      if (f != *path && !std::string(f).starts_with(*path + "/")) return;
      for (const project::FileEntry& e : list) {
        ++files;
        if (e.item.content_type == "Program") ++programs;
      }
    });
    const QString shown = name.toHtmlEscaped();
    if (files == 0) {
      reach = tr("Renames the folder <b>%1</b>, which holds no files").arg(shown);
    } else if (programs == files) {
      reach = files == 1 ? tr("Renames <b>%1</b> and the <b>1 program</b> in it").arg(shown) : tr("Renames <b>%1</b> and the <b>%2 programs</b> in it").arg(shown).arg(files);
    } else {
      reach = files == 1 ? tr("Renames <b>%1</b> and the <b>1 file</b> in it").arg(shown) : tr("Renames <b>%1</b> and the <b>%2 files</b> in it").arg(shown).arg(files);
    }
  } else {
    const project::FileEntry* f = file_at(at);
    reach = f != nullptr && f->item.content_type == "Program" ? tr("Renames the program <b>%1</b> in the project").arg(name.toHtmlEscaped())
                                                              : tr("Renames <b>%1</b> in the project").arg(name.toHtmlEscaped());
  }
  // The names beside it, which it can't take.
  std::set<std::string> folders, files;
  if (const auto here = p->folders(parent)) folders.insert(here->begin(), here->end());
  for (const project::FileEntry& f : files_) {
    if (project::split_path(f.path).first == parent) files.insert(f.name);
  }
  (folder ? folders : files).erase(old_name);
  const auto check = [reach, folders, files, old_name, in](const QString& typed) -> InPlaceEdit::Verdict {
    const std::string n = typed.toStdString();
    if (n == old_name) return {reach, false};
    if (typed.isEmpty()) return {tr("A name can't be empty"), true};
    if (auto valid = project::check_item_name(n); !valid) return {QString::fromStdString(valid.error().message).toHtmlEscaped(), true};
    if (folders.contains(n)) return {tr("A folder named <b>%1</b> is already in %2").arg(typed.toHtmlEscaped(), in), true};
    if (files.contains(n)) return {tr("A file named <b>%1</b> is already in %2").arg(typed.toHtmlEscaped(), in), true};
    return {reach, false};
  };
  const auto apply = [this, from = *path, old_name](const QString& typed) -> QString {
    const std::string n = typed.toStdString();
    if (n == old_name) return {};
    if (auto r = session_.rename(from, n); !r) return QString::fromStdString(r.error().message);
    select_path(project::join_path(project::split_path(from).first, n));
    return {};
  };
  // Not on screen: the name in a prompt, what else changes under it.
  const auto ask_in_prompt = [&] {
    Prompt ask;
    ask.title = folder ? tr("Rename the folder %1?").arg(name) : tr("Rename %1?").arg(name);
    ask.value = name;
    ask.hint = QTextDocumentFragment::fromHtml(reach).toPlainText();
    ask.accept = tr("Rename");
    ask.check = [check](const QString& typed) {
      const InPlaceEdit::Verdict v = check(typed);
      return v.refused ? QTextDocumentFragment::fromHtml(v.text).toPlainText() : QString();
    };
    if (const std::optional<QString> typed = prompt(this, ask)) {
      if (const QString problem = apply(*typed); !problem.isEmpty()) {
        notify_failure(this, tr("Couldn't rename %1").arg(name), plain_cause(problem), problem, retry_note(this, [apply, again = *typed] { (void)apply(again); }));
      }
    }
  };
  if (!tree_->isVisible()) {
    if (or_prompt) ask_in_prompt();
    return;
  }
  tree_->scrollTo(at);
  auto* tree = static_cast<ProjectTree*>(tree_);
  // Where the item's name is drawn. To open on it, all of the name is in view; after, while any of
  // its row is.
  const auto place_in = [this, tree, path = *path, name](bool whole) -> std::optional<InPlace> {
    const QModelIndexList hits = proxy_->match(proxy_->index(0, 0), PathRole, QString::fromStdString(path), 1, Qt::MatchExactly | Qt::MatchRecursive);
    if (hits.isEmpty()) return std::nullopt;
    const QRect cell = tree->name_rect(hits.first());
    if (!cell.isValid() || !tree->viewport()->rect().intersects(cell)) return std::nullopt;
    // The text where the style draws it: past its margin, centered in the row.
    const QFontMetrics fm(tree->font());
    const int margin = tree->style()->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, tree) + 1;
    InPlace place;
    place.host = tree->viewport();
    place.box = QRect(cell.left() + margin, cell.top(), fm.horizontalAdvance(name), cell.height());
    place.baseline = cell.top() + (cell.height() - fm.height()) / 2 + fm.ascent();
    place.font = tree->font();
    place.ink = tree->palette().color(QPalette::Text);
    place.background = tree->palette().color(QPalette::Base);
    place.text = name;
    if (whole && !tree->viewport()->rect().contains(place.box)) return std::nullopt;
    return place;
  };
  const std::optional<InPlace> place = place_in(true);
  if (!place) {
    // Scrolled to, but a tree too narrow to show the name: as when it's out of view.
    if (or_prompt) ask_in_prompt();
    return;
  }
  auto* field = new InPlaceEdit(*place, name);
  field->set_follow([place_in] { return place_in(false); });
  field->set_check(check);
  field->set_apply([apply, field] { return apply(field->text()); });
  field->open();
}

void ProjectPanel::delete_current() {
  const std::optional<std::string> path = current_path();
  if (!session_.writable() || !path || *path == "/") return;
  // Several chosen: all of them, asked about once. What's in a folder chosen goes with it.
  std::vector<std::string> chosen;
  for (const QModelIndex& i : tree_->selectionModel()->selectedRows(0)) {
    if (const std::optional<std::string> p = path_at(i); p && *p != "/") chosen.push_back(*p);
  }
  std::ranges::sort(chosen);
  std::vector<std::string> going;
  for (const std::string& p : chosen) {
    if (std::ranges::none_of(going, [&p](const std::string& in) { return p.starts_with(in + "/"); })) going.push_back(p);
  }
  if (going.size() > 1) return delete_several(going);
  const bool folder = is_folder_at(tree_->currentIndex());
  const QString name = QString::fromStdString(project::split_path(*path).second);
  Ask a;
  a.kind = AskKind::Destructive;
  if (folder) {
    int files = 0;
    if (const project::Project* p = session_.project()) {
      (void)p->walk([&](std::string_view f, const std::vector<project::FileEntry>& list) {
        if (f == *path || std::string(f).starts_with(*path + "/")) files += static_cast<int>(list.size());
      });
    }
    a.title = files == 0   ? tr("Delete the folder %1?").arg(name)
              : files == 1 ? tr("Delete the folder %1 and its 1 file?").arg(name)
                           : tr("Delete the folder %1 and its %2 files?").arg(name).arg(files);
    a.body = tr("Everything in it, subfolders too, is deleted for good: undo can't bring it back.");
    a.accept = tr("Delete folder");
  } else {
    a.title = tr("Delete %1 from the project?").arg(name);
    a.body = tr("It's deleted for good: undo can't bring it back.");
    a.accept = tr("Delete");
  }
  if (!ask(this, a).accepted()) return;
  if (auto r = session_.remove(*path); !r) {
    notify_failure(this, tr("Couldn't delete %1").arg(name), plain_cause(r.error()), QString::fromStdString(r.error().message),
                   retry_note(this, [this, again = *path, name] {
                     if (auto done = session_.remove(again); !done) notify_failure(this, tr("Couldn't delete %1").arg(name), plain_cause(done.error()), QString::fromStdString(done.error().message));
                   }));
  }
}

void ProjectPanel::delete_several(const std::vector<std::string>& paths) {
  QStringList names;
  for (const std::string& p : paths) names << QString::fromStdString(project::split_path(p).second);
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Delete these %1 from the project?").arg(paths.size());
  a.body = tr("%1. They're deleted for good, what's in a folder too: undo can't bring them back.").arg(names.join(QStringLiteral(", ")).toHtmlEscaped());
  a.accept = tr("Delete %1").arg(paths.size());
  if (!ask(this, a).accepted()) return;
  QStringList kept, why;
  for (std::size_t i = 0; i < paths.size(); ++i) {
    if (auto r = session_.remove(paths[i]); !r) {
      kept << names[static_cast<qsizetype>(i)];
      why << QString::fromStdString(r.error().message);
    }
  }
  if (kept.isEmpty()) return notify(this, tr("Deleted %1").arg(names.join(QStringLiteral(", "))), Tone::Success);
  notify_failure(this, tr("Couldn't delete %1").arg(kept.join(QStringLiteral(", "))), plain_cause(why.front()), why.join(QLatin1Char('\n')));
}

void ProjectPanel::move_into(const std::vector<std::string>& paths, const std::string& folder) {
  std::vector<std::pair<std::string, std::string>> moved;  // where each is now, and the folder it was in
  const auto undo = [this, &moved]() -> std::function<void()> {
    if (moved.empty()) return {};
    return [self = QPointer<ProjectPanel>(this), back = moved] {
      if (self != nullptr) self->move_back(back);
    };
  };
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const std::string& p = paths[i];
    if (project::split_path(p).first == folder) continue;  // already there
    if (auto r = session_.move(p, folder); !r) {
      // It stops at the first that fails: say which, why, and what that left; Retry moves it
      // and the rest.
      QString why = plain_cause(r.error());
      const bool more = i + 1 < paths.size();
      QString left;
      if (!moved.empty()) left = more ? tr("Those before it were moved; it and the rest weren't.") : tr("Those before it were moved.");
      else if (more) left = tr("None of them were moved.");
      if (!left.isEmpty()) why = why.isEmpty() ? left : why + QLatin1Char(' ') + left;
      const std::vector<std::string> rest(paths.begin() + static_cast<std::ptrdiff_t>(i), paths.end());
      return notify_failure(this, tr("Couldn't move %1 to %2").arg(QString::fromStdString(project::split_path(p).second), QString::fromStdString(folder)), why,
                            QString::fromStdString(r.error().message), retry_note(this, [this, rest, folder] { move_into(rest, folder); }));
    }
    const auto [was_in, name] = project::split_path(p);
    moved.emplace_back(project::join_path(folder, name), was_in);
  }
  if (moved.empty()) return;
  select_path(moved.front().first);
  const QString where = folder == "/" ? session_.name() : QString::fromStdString(folder);
  notify(this, moved.size() == 1 ? tr("Moved %1 to %2").arg(QString::fromStdString(project::split_path(moved.front().first).second), where) : tr("Moved %1 to %2").arg(moved.size()).arg(where),
         Tone::Success, {.undo = undo()});
}

void ProjectPanel::move_back(const std::vector<std::pair<std::string, std::string>>& moved) {
  QStringList kept, why;
  for (const auto& [now, was_in] : moved) {
    if (auto r = session_.move(now, was_in); !r) {
      kept << QString::fromStdString(project::split_path(now).second);
      why << QString::fromStdString(r.error().message);
    }
  }
  if (!kept.isEmpty()) return notify_failure(this, tr("Couldn't move back %1").arg(kept.join(QStringLiteral(", "))), plain_cause(why.front()), why.join(QLatin1Char('\n')));
  select_path(project::join_path(moved.front().second, project::split_path(moved.front().first).second));
}

void ProjectPanel::show_properties(const project::FileEntry& f) {
  FormDialog dialog(this, QStringLiteral("file_properties"), QSize(560, 0));
  dialog.set_title(QString::fromStdString(f.name));
  dialog.set_state(QString::fromStdString(f.item.content_type));
  dialog.set_icon(f.item.content_type == "Program" ? "binary" : "file", AskKind::Question);
  QFormLayout* form = form_rows(dialog.body());
  QStringList all;
  const auto row = [&](const QString& label, const QString& value) {
    auto* v = new QLabel(value, &dialog);
    v->setTextInteractionFlags(Qt::TextSelectableByMouse);
    v->setWordWrap(true);
    form->addRow(label, v);
    all << label + QStringLiteral(": ") + value;
  };
  const auto& item = f.item;
  row(tr("Path"), QString::fromStdString(f.path));
  row(tr("Size"), size_text(item.length));
  row(tr("Read-only"), item.read_only ? tr("Yes") : tr("No"));
  if (item.version >= 0) row(tr("Version"), QString::number(item.version));
  if (f.versioned) row(tr("Versioned"), tr("Yes (latest version %1)").arg(f.latest_version));
  if (item.checkout_id >= 0) row(tr("Checkout"), tr("%1 (version %2)").arg(item.checkout_id).arg(item.checkout_version));
  if (f.link) row(tr("Links to"), QString::fromStdString(f.link->path) + (f.link->external ? tr(" (another project)") : QString()));
  if (item.file_id) row(tr("File ID"), QString::fromStdString(*item.file_id));
  if (!item.data_dir.empty()) row(tr("Stored in"), QString::fromStdString(item.data_dir.string()));
  QPushButton* copy = dialog.add_secondary(tr("Copy"), false, "copy");
  connect(copy, &QPushButton::clicked, &dialog, [all] { QApplication::clipboard()->setText(all.join(QLatin1Char('\n'))); });
  dialog.exec();
}

}  // namespace geryon::ui
