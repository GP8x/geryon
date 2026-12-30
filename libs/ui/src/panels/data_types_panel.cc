#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/data_types_panel.hh"

#include "geryon/ui/type_preview.hh"

#include <QAction>
#include <QActionGroup>
#include <QClipboard>
#include <QGuiApplication>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSplitter>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>
#include <bit>

#include "geryon/analysis/type_graph.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/type_text.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/data_graph_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "tree_place.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace {

using program::TypeSpan;

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString packing_text(const program::DataTypeRecord& t) {
  if (t.packing < 0) return QObject::tr("none (fixed layout)");
  if (t.packing == 0) return QObject::tr("default");
  return QString::number(t.packing);
}

QString min_alignment_text(const program::DataTypeRecord& t) {
  if (t.min_alignment == 0) return QObject::tr("default");
  if (t.min_alignment < 0) return QObject::tr("machine");
  return QString::number(t.min_alignment);
}

QString kind_text(const program::DataTypeRecord& t) {
  switch (t.kind) {
    case program::TypeKind::Composite: return t.is_union ? QObject::tr("Union") : QObject::tr("Structure");
    case program::TypeKind::Enum: return QObject::tr("Enum");
    case program::TypeKind::Typedef: return QObject::tr("Typedef");
    case program::TypeKind::FunctionDef: return QObject::tr("Function definition");
    case program::TypeKind::Pointer: return QObject::tr("Pointer");
    case program::TypeKind::Array: return QObject::tr("Array");
    default: return QObject::tr("Built-in");
  }
}

/// Says an archive didn't open: its name, why in plain words, and the note's action; without
/// one, a file archive's is choosing another file.
void say_not_opened(QWidget* where, const ArchiveRegistry::Place& place, const Error& error, ui::Note note = {}) {
  const QString raw = qs(error.message);
  if (note.action.isEmpty() && !place.project && !ui::about_ghidra_install(raw)) {
    if (auto* panel = qobject_cast<DataTypesPanel*>(where)) {
      note.action = QObject::tr("Choose another file");
      note.act = [self = QPointer<DataTypesPanel>(panel)] {
        if (self != nullptr) self->open_file_archive();
      };
    }
  }
  ui::notify_failure(where, QObject::tr("Couldn't open %1").arg(place.name()), ui::plain_cause(error), raw, std::move(note));
}

/// The file chosen to be replaced is held by someone else: true to choose another file.
bool choose_another(QWidget* parent, const std::filesystem::path& path, const std::string& holder) {
  ui::Ask a;
  a.kind = ui::AskKind::Error;
  a.title = QObject::tr("Couldn't replace %1").arg(qs(path.filename().string()));
  a.body = QObject::tr("%1 has it open for editing. Choose another name, or close it there first.").arg(qs(holder).toHtmlEscaped());
  a.details = qs(path.string());
  a.accept = QObject::tr("Choose another file");
  a.width = ui::AskWidth::Medium;
  return ui::ask(parent, a).accepted();
}

/// A project path as typed, "/" first.
QString project_path(const QString& typed) {
  QString p = typed.trimmed();
  if (!p.startsWith(QLatin1Char('/'))) p.prepend(QLatin1Char('/'));
  return p;
}

/// Why a new archive can't be at a project path, or "": the folder's and the name's rules, and a
/// name its folder has already.
QString project_path_problem(const project::Project* in, const QString& path) {
  const std::pair<std::string, std::string> parts = project::split_path(path.toStdString());
  const std::string& folder = parts.first;
  const std::string& name = parts.second;
  if (auto r = project::check_folder_path(folder); !r) return qs(r.error().message);
  if (auto r = project::check_item_name(name); !r) return qs(r.error().message);
  if (in != nullptr) {
    if (auto files = in->files(folder); files && std::ranges::any_of(*files, [&](const project::FileEntry& f) { return f.name == name; })) {
      return QObject::tr("%1 already exists in %2").arg(qs(name), qs(folder));
    }
  }
  return {};
}

TypeFilter::Mode mode_of(const std::string& name) {
  if (name == "starts_with") return TypeFilter::Mode::StartsWith;
  if (name == "exact") return TypeFilter::Mode::Exact;
  if (name == "glob") return TypeFilter::Mode::Glob;
  if (name == "regex") return TypeFilter::Mode::Regex;
  return TypeFilter::Mode::Contains;
}

}  // namespace

DataTypesPanel::DataTypesPanel(settings::Store& store, ArchiveRegistry& archives, ProjectSession& session, QWidget* parent)
    : QWidget(parent), store_(store), archives_(archives), session_(session) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // The bar: the filter, the kinds shown, the archive menu, how the filter matches, the preview.
  QHBoxLayout* bar = bar_layout();
  filter_ = panel_filter(this);
  bar->addWidget(filter_);
  archive_menu_ = bar_icon("archive", tr("Archives"), {}, this);
  archive_menu_->setPopupMode(QToolButton::InstantPopup);
  auto* archive_menu = new ItemMenu(archive_menu_);
  connect(archive_menu, &QMenu::aboutToShow, this, [this, archive_menu] {
    archive_menu->clear();
    fill_archive_menu(*archive_menu);
  });
  archive_menu_->setMenu(archive_menu);
  bar->addWidget(archive_menu_);
  mode_ = bar_icon("funnel", tr("How the filter matches"), {}, this);
  mode_->setPopupMode(QToolButton::InstantPopup);
  auto* mode_menu = new ItemMenu(mode_);
  connect(mode_menu, &QMenu::aboutToShow, this, [this, mode_menu] {
    mode_menu->clear();
    const std::string current = store_.get(keys::data_types_filter_mode);
    auto* group = new QActionGroup(mode_menu);
    const std::pair<const char*, QString> modes[] = {{"contains", tr("Contains")}, {"starts_with", tr("Starts with")}, {"exact", tr("Exact")},
                                                     {"glob", tr("Glob (* and ?)")}, {"regex", tr("Regular expression")}};
    for (const auto& [id, title] : modes) {
      QAction* a = mode_menu->addAction(title);
      a->setCheckable(true);
      a->setChecked(current == id);
      group->addAction(a);
      connect(a, &QAction::triggered, this, [this, id = std::string(id)] {
        (void)store_.set(keys::data_types_filter_mode.name, settings::Value(id), settings::Scope::User);
      });
    }
    mode_menu->addSeparator();
    const auto toggle = [&](const settings::Key<bool>& key, const QString& title) {
      QAction* a = mode_menu->addAction(title);
      a->setCheckable(true);
      a->setChecked(store_.get(key));
      connect(a, &QAction::toggled, this, [this, name = key.name](bool on) { (void)store_.set(name, settings::Value(on), settings::Scope::User); });
    };
    toggle(keys::data_types_filter_case, tr("Match case"));
    toggle(keys::data_types_filter_name_only, tr("Name only"));
    toggle(keys::data_types_filter_members, tr("Include data members"));
  });
  mode_->setMenu(mode_menu);
  bar->addWidget(mode_);
  QToolButton* expand = bar_icon("chevrons-up-down", tr("Expand the selection"), {}, this);
  connect(expand, &QToolButton::clicked, this, [this] {
    const QModelIndex at = view_->currentIndex();
    if (at.isValid()) {
      view_->expandRecursively(at);
    } else {
      view_->expandToDepth(0);
    }
  });
  bar->addWidget(expand);
  QToolButton* collapse = bar_icon("chevrons-down-up", tr("Collapse all"), {}, this);
  connect(collapse, &QToolButton::clicked, this, [this] { view_->collapseAll(); });
  bar->addWidget(collapse);
  preview_toggle_ = bar_icon("file-code", tr("Preview"), tr("the selected type as C, under the tree"), this);
  preview_toggle_->setCheckable(true);
  connect(preview_toggle_, &QToolButton::toggled, this, [this](bool on) {
    if (on != store_.get(keys::data_types_preview)) (void)store_.set(keys::data_types_preview.name, settings::Value(on), settings::Scope::User);
  });
  bar->addWidget(preview_toggle_);
  // Ghidra's Data Type Conflict Resolution Mode, as a choice in the bar and a setting.
  conflict_ = bar_icon("merge", tr("When a name is taken"), tr("what a pasted or dropped type's name becomes"), this);
  conflict_->setPopupMode(QToolButton::InstantPopup);
  auto* conflict_menu = new ItemMenu(conflict_);
  connect(conflict_menu, &QMenu::aboutToShow, this, [this, conflict_menu] {
    conflict_menu->clear();
    const std::string current = store_.get(keys::data_types_conflict_mode);
    auto* group = new QActionGroup(conflict_menu);
    const std::pair<const char*, QString> modes[] = {{"rename_and_add", tr("Rename the New or Moved Type")},
                                                     {"use_existing", tr("Use the Existing Type")},
                                                     {"replace_existing", tr("Replace the Existing Type")},
                                                     {"replace_empty_structs", tr("Replace Empty Structures, Else Rename")}};
    for (const auto& [id, title] : modes) {
      QAction* a = conflict_menu->addAction(title);
      a->setCheckable(true);
      a->setChecked(current == id);
      group->addAction(a);
      connect(a, &QAction::triggered, this, [this, id = std::string(id)] {
        (void)store_.set(keys::data_types_conflict_mode.name, settings::Value(id), settings::Scope::User);
      });
    }
  });
  conflict_->setMenu(conflict_menu);
  bar->addWidget(conflict_);
  // Seldom wanted: under the ··· menu, the filter having the bar.
  for (QToolButton* seldom : {expand, collapse, conflict_}) seldom->setProperty("rare", true);
  // The kinds shown, and those whose typedefs are, in one chip's menu. Lit while some are left out.
  kinds_ = bar_chip(tr("All kinds"), tr("The kinds of type shown"), false, this);
  struct Kind {
    unsigned bit;
    const char* icon;
    QString title;
  };
  const std::vector<Kind> kinds = {{TypeFilter::Structures, "braces", tr("Structures")}, {TypeFilter::Unions, "layers", tr("Unions")},
                                   {TypeFilter::Enums, "list-ordered", tr("Enums")},     {TypeFilter::Functions, "square-function", tr("Function definitions")},
                                   {TypeFilter::Arrays, "brackets", tr("Arrays")},       {TypeFilter::Pointers, "asterisk", tr("Pointers")},
                                   {TypeFilter::Other, "binary", tr("Built-ins and other types")}};
  auto* kinds_menu = new ItemMenu(kinds_);
  kinds_->set_menu(kinds_menu);
  connect(kinds_menu, &QMenu::aboutToShow, this, [this, kinds_menu, kinds] {
    kinds_menu->clear();
    const auto fill = [&](ItemMenu* menu, const settings::Key<settings::StringList>& key) {
      const unsigned now = TypeFilter::kinds_of(store_.get(key));
      for (const Kind& kind : kinds) {
        QAction* a = menu->addAction(icon(kind.icon), kind.title);
        a->setCheckable(true);
        a->setChecked((now & kind.bit) != 0);
        connect(a, &QAction::toggled, this, [this, key, bit = kind.bit](bool on) {
          const unsigned was = TypeFilter::kinds_of(store_.get(key));
          settings::StringList names;
          for (const std::string& n : TypeFilter::names_of(on ? (was | bit) : (was & ~bit))) names.push_back(n);
          if (names != store_.get(key)) (void)store_.set(key.name, settings::Value(names), settings::Scope::User);
        });
      }
    };
    fill(kinds_menu, keys::data_types_kinds);
    kinds_menu->addSeparator();
    fill(kinds_menu->addMenu(tr("Typedefs Of")), keys::data_types_typedef_kinds);
  });
  bar->addWidget(kinds_);
  layout->addLayout(bar);
  // The tree, and the preview below it.
  splitter_ = new QSplitter(Qt::Vertical, this);
  model_ = new DataTypesModel(this);
  view_ = new QTreeView(splitter_);
  view_->setModel(model_);
  view_->setHeaderHidden(true);
  view_->setUniformRowHeights(true);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  preview_ = new QTextBrowser(splitter_);
  preview_->setOpenLinks(false);
  preview_->setFrameShape(QFrame::NoFrame);
  preview_->setLineWrapMode(QTextEdit::NoWrap);
  splitter_->setStretchFactor(0, 3);
  splitter_->setStretchFactor(1, 1);
  layout->addWidget(splitter_, 1);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  debounce_ = new QTimer(this);
  debounce_->setSingleShot(true);
  debounce_->setInterval(150);
  connect(debounce_, &QTimer::timeout, this, &DataTypesPanel::refilter);
  connect(filter_, &QLineEdit::textChanged, debounce_, qOverload<>(&QTimer::start));
  use_panel_keys(filter_, view_);
  unfiltered_ = new FilterPlace(view_, [this](const QModelIndex& i) { return model_->key(i); });
  program_edited_ = new QTimer(this);
  program_edited_->setSingleShot(true);
  program_edited_->setInterval(250);
  connect(program_edited_, &QTimer::timeout, model_, &DataTypesModel::refresh_program);
  connect(view_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex& at) {
    selected_ = model_->key(at);
    if (program_ != nullptr) selection_by_program_[program_->path().toStdString()] = selected_;
    show_preview();
  });
  connect(view_, &QTreeView::activated, this, [this] {  // a double click, or Enter
    // A structure or union opens in its editor; another type in the preview.
    if (edit_selected()) return;
    if (!store_.get(keys::data_types_preview)) (void)store_.set(keys::data_types_preview.name, settings::Value(true), settings::Scope::User);
    show_preview();
  });
  connect(view_, &QTreeView::customContextMenuRequested, this, [this](QPoint at) {
    ItemMenu menu;
    fill_menu(menu);
    if (!menu.isEmpty()) menu.exec(view_->viewport()->mapToGlobal(at));
  });
  connect(preview_, &QTextBrowser::anchorClicked, this, &DataTypesPanel::follow_link);
  connect(model_, &DataTypesModel::rename_asked, this, [this](const QModelIndex& at, const QString& name) {
    // After the editor closes: the rename rebuilds the tree under it.
    const QString key = model_->key(at);
    QMetaObject::invokeMethod(this, [this, key, name] {
      const QModelIndex now = model_->from_key(key);
      if (now.isValid()) rename(now, name);
    }, Qt::QueuedConnection);
  });
  view_->setEditTriggers(QAbstractItemView::EditKeyPressed | QAbstractItemView::SelectedClicked);
  // Dragging between categories and archives: within one, a move; from another, a copy.
  view_->setDragEnabled(true);
  view_->setAcceptDrops(true);
  view_->setDropIndicatorShown(true);
  view_->setDragDropMode(QAbstractItemView::DragDrop);
  view_->setDefaultDropAction(Qt::MoveAction);
  connect(model_, &DataTypesModel::drop_asked, this, [this](const QStringList& keys, const QModelIndex& target, Qt::DropAction action) {
    paste_into(keys, action == Qt::MoveAction, target);
  });
  // What was open, and the selection, stay through a rebuild.
  connect(model_, &QAbstractItemModel::modelAboutToBeReset, this, &DataTypesPanel::remember_open);
  connect(model_, &QAbstractItemModel::modelReset, this, &DataTypesPanel::restore_open);
  // With the type chosen gone (filtered out, say), its details go too.
  connect(model_, &QAbstractItemModel::modelReset, this, [this] {
    if (!view_->currentIndex().isValid()) show_preview();
    show_count();
  });

  // The archives: the registry's, followed.
  const auto archives_changed = [this] {
    for (ArchiveDocument* a : archives_.archives()) {
      if (a->property("geryon_followed").toBool()) continue;
      a->setProperty("geryon_followed", true);
      connect(a, &ArchiveDocument::changed, this, [this, a] { model_->refresh(a); });
      connect(a, &ArchiveDocument::state_changed, this, [this, a] {
        const QModelIndex root = model_->root_of(a);
        if (root.isValid()) Q_EMIT model_->dataChanged(root, root);
        show_preview();
      });
    }
    model_->set_archives(archives_.archives(), archives_.missing());
  };
  connect(&archives_, &ArchiveRegistry::changed, this, archives_changed);
  connect(&archives_, &ArchiveRegistry::added, this, archives_changed);
  connect(&archives_, &ArchiveRegistry::added, this, [this] { QMetaObject::invokeMethod(this, [this] { refresh_sync_on_open(); }, Qt::QueuedConnection); });
  connect(&archives_, &ArchiveRegistry::removing, this, [this](ArchiveDocument* leaving) {
    std::vector<ArchiveDocument*> rest;
    for (ArchiveDocument* a : archives_.archives()) {
      if (a != leaving) rest.push_back(a);
    }
    model_->set_archives(rest, archives_.missing());
  });
  model_->set_builtins(archives_.profile());
  archives_changed();

  read_filter_settings();
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::none_of(changed, [](const std::string& k) { return k.starts_with("data_types."); })) return;
    QMetaObject::invokeMethod(this, [this] { read_filter_settings(); }, Qt::QueuedConnection);
  });
}

// The window's own, as every dialog is, but what it works with is the panel's.
DataTypesPanel::~DataTypesPanel() { delete sync_dialog_; }

void DataTypesPanel::read_filter_settings() {
  constexpr unsigned kEveryKind = 2 * TypeFilter::Other - 1;
  const int shown = std::popcount(TypeFilter::kinds_of(store_.get(keys::data_types_kinds)) & kEveryKind);
  const int all = std::popcount(kEveryKind);
  kinds_->setText(shown == all ? tr("All kinds") : tr("%1 of %2 kinds").arg(shown).arg(all));
  kinds_->setProperty("on", shown != all);
  kinds_->updateGeometry();
  kinds_->update();
  const bool preview = store_.get(keys::data_types_preview);
  {
    const QSignalBlocker block(preview_toggle_);
    preview_toggle_->setChecked(preview);
  }
  preview_->setVisible(preview);
  model_->set_counts(store_.get(keys::data_types_counts));
  {
    std::vector<std::string> favorites;
    for (const std::string& f : store_.get(keys::data_types_favorites)) favorites.push_back(f);
    model_->set_favorites(std::move(favorites));
  }
  refilter();
  show_preview();
}

void DataTypesPanel::set_filter(const QString& text) {
  filter_->setText(text);
  debounce_->stop();
  refilter();
}

void DataTypesPanel::refilter() {
  TypeFilter f;
  f.text = filter_->text().trimmed();
  f.mode = mode_of(store_.get(keys::data_types_filter_mode));
  f.match_case = store_.get(keys::data_types_filter_case);
  f.name_only = store_.get(keys::data_types_filter_name_only);
  f.members = store_.get(keys::data_types_filter_members);
  f.kinds = TypeFilter::kinds_of(store_.get(keys::data_types_kinds));
  f.typedef_kinds = TypeFilter::kinds_of(store_.get(keys::data_types_typedef_kinds));
  const TypeFilter& now = model_->filter();
  if (f.text == now.text && f.mode == now.mode && f.match_case == now.match_case && f.name_only == now.name_only && f.members == now.members &&
      f.kinds == now.kinds && f.typedef_kinds == now.typedef_kinds) {
    return;
  }
  const bool narrowing = !f.text.isEmpty();
  unfiltered_->before(narrowing);
  model_->set_filter(f);
  // What matches is shown: every category with a match opened, while there aren't too many.
  if (narrowing && model_->shown_types() <= 500) view_->expandAll();
  unfiltered_->after(narrowing);
  // Which way it matches is its own setting here (the button beside it); the words for nothing left
  // are every panel's.
  if (nothing_ == nullptr) nothing_ = new NothingMatches(view_, filter_);
  nothing_->say(narrowing && model_->shown_types() == 0);
}

void DataTypesPanel::show_count() {
  const int all = model_->all_types();
  // An archive is read once it's opened; only a filter has read them all.
  all == 0 ? footer_->clear() : footer_->set_count(filter_->text().isEmpty() ? all : model_->shown_types(), all, tr("types"), tr("type"));
}

void DataTypesPanel::set_program(const std::shared_ptr<ProgramDocument>& program) {
  ProgramDocument* p = program != nullptr && program->loaded() ? program.get() : nullptr;
  if (program_ == p) return;
  if (program_ != nullptr) disconnect(program_, nullptr, this, nullptr);
  program_ = p;
  if (p != nullptr) {
    connect(p, &QObject::destroyed, this, [this] { model_->set_program(nullptr); });
  }
  model_->set_program(p);
  if (p != nullptr) archives_.open_referenced(p->path(), p->listing().types());
  // With its sources open already, refreshed now; others as they open.
  QMetaObject::invokeMethod(this, [this] { refresh_sync_on_open(); }, Qt::QueuedConnection);
  // The selection as it was in this program.
  if (p != nullptr) {
    if (const auto it = selection_by_program_.find(p->path().toStdString()); it != selection_by_program_.end()) {
      const QModelIndex at = model_->from_key(it->second);
      if (at.isValid()) {
        view_->setCurrentIndex(at);
        view_->scrollTo(at);
      }
    }
  }
}

void DataTypesPanel::program_types_changed() { program_edited_->start(); }

QString DataTypesPanel::program_key() const { return program_ != nullptr ? program_->path() : QString(); }

void DataTypesPanel::remember_open() {
  expanded_.clear();
  const std::function<void(const QModelIndex&)> walk = [&](const QModelIndex& parent) {
    for (int r = 0; r < model_->rowCount(parent); ++r) {
      const QModelIndex at = model_->index(r, 0, parent);
      if (!view_->isExpanded(at)) continue;
      expanded_.push_back(model_->key(at));
      walk(at);
    }
  };
  walk({});
}

void DataTypesPanel::restore_open() {
  for (const QString& key : std::as_const(expanded_)) {
    const QModelIndex at = model_->from_key(key);
    if (at.isValid()) view_->expand(at);
  }
  if (!selected_.isEmpty()) {
    const QString keep = selected_;
    const QModelIndex at = model_->from_key(keep);
    if (at.isValid()) {
      view_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect);
    } else {
      selected_ = keep;  // it may come back
    }
  }
}

bool DataTypesPanel::select(const QString& root, const std::string& path) {
  const QModelIndex at = model_->find(model_->root(root), path);
  if (!at.isValid()) return false;
  for (QModelIndex up = at.parent(); up.isValid(); up = up.parent()) view_->expand(up);
  view_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect);
  view_->scrollTo(at);
  return true;
}

bool DataTypesPanel::reveal(ProgramDocument* program, ArchiveDocument* archive, const std::string& path) {
  const QModelIndex root = archive != nullptr ? model_->root_of(archive) : program != nullptr ? model_->program_root() : QModelIndex();
  if (!root.isValid()) return false;
  const QModelIndex at = model_->find(root, path);
  if (!at.isValid()) return false;
  for (QModelIndex up = at.parent(); up.isValid(); up = up.parent()) view_->expand(up);
  view_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect);
  view_->scrollTo(at);
  Q_EMIT show_wanted();
  return true;
}

ArchiveDocument* DataTypesPanel::current_archive() const { return model_->item(view_->currentIndex()).archive; }

void DataTypesPanel::show_preview() {
  if (!store_.get(keys::data_types_preview)) return;
  if (!view_->currentIndex().isValid()) {
    preview_->setHtml(QStringLiteral("<p>%1</p>").arg(tr("Select a type to see it as C.").toHtmlEscaped()));
    return;
  }
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  QString html;
  const ThemeManager* themes = ThemeManager::instance();
  const QString quiet = themes != nullptr ? themes->color("ui.secondary_text").name() : QString();
  const auto row = [&](const QString& label, const QString& value) {
    html += QStringLiteral("<tr><td style='padding-right:12px; color:%1'>%2</td><td>%3</td></tr>").arg(quiet, label.toHtmlEscaped(), value.toHtmlEscaped());
  };
  if (it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr) {
    const program::DataTypeManager& types = *it.types;
    const program::DataTypeRecord* t = types.find(it.id);
    html += QStringLiteral("<table>");
    if (t != nullptr) row(tr("Kind"), kind_text(*t));
    const int length = types.length(it.id);
    row(tr("Size"), length >= 0 ? QString::number(length) : tr("none fixed"));
    row(tr("Alignment"), QString::number(types.alignment(it.id)));
    if (t != nullptr && t->kind == program::TypeKind::Composite) {
      row(tr("Packing"), packing_text(*t));
      row(tr("Minimum alignment"), min_alignment_text(*t));
    }
    row(tr("Category"), qs(types.type_category(it.id)));
    if (t != nullptr) {
      if (const auto source = types.source_archive_of(*t)) row(tr("Source archive"), qs(source->name));
      if (t->description && !t->description->empty()) row(tr("Description"), qs(*t->description));
      if (t->comment && !t->comment->empty()) row(tr("Description"), qs(*t->comment));
    }
    html += QStringLiteral("</table><hr>");
    program::TypeTextOptions options;
    options.offsets = store_.get(keys::data_types_preview_offsets);
    options.sizes = store_.get(keys::data_types_preview_sizes);
    options.hex = store_.get(keys::data_types_preview_hex);
    html += QStringLiteral("<div style='white-space:pre'><code>") + type_preview_html(types, it.id, options) + QStringLiteral("</code></div>");
  } else if (it.kind == DataTypesModel::NodeKind::Type && it.source == DataTypesModel::SourceKind::BuiltIn && model_->profile() != nullptr &&
             it.id < static_cast<std::int64_t>(model_->profile()->builtins.size())) {
    const compat::BuiltinType& b = model_->profile()->builtins[static_cast<std::size_t>(it.id)];
    // Measured under the program's data organization, else the default.
    std::size_t org = 0;
    if (program_ != nullptr) org = static_cast<std::size_t>(std::max(program_->listing().types().organization_index(), 0));
    html += QStringLiteral("<table>");
    row(tr("Kind"), tr("Built-in"));
    if (org < b.length.size()) row(tr("Size"), b.length[org] >= 0 ? QString::number(b.length[org]) : tr("none fixed"));
    if (org < b.alignment.size()) row(tr("Alignment"), QString::number(b.alignment[org]));
    row(tr("Category"), b.category.empty() ? QStringLiteral("/") : qs(std::string(b.category)));
    row(tr("Class"), qs(std::string(b.class_name)));
    html += QStringLiteral("</table>");
  } else if (it.kind == DataTypesModel::NodeKind::Category || it.kind == DataTypesModel::NodeKind::Root) {
    html += QStringLiteral("<table>");
    if (it.archive != nullptr) {
      row(tr("Archive"), it.archive->location());
      row(tr("State"), it.archive->editable() ? tr("can be changed") : (it.archive->read_only_reason().isEmpty() ? tr("read-only") : it.archive->read_only_reason()));
    }
    if (it.source == DataTypesModel::SourceKind::Missing) {
      row(tr("Archive"), qs(it.place.path));
      row(tr("Missing"), it.why);
    }
    if (it.kind == DataTypesModel::NodeKind::Category) row(tr("Category"), qs(it.path));
    html += QStringLiteral("</table>");
  }
  preview_->setHtml(with_code_font(html));
}

void DataTypesPanel::follow_link(const QUrl& url) {
  if (url.scheme() != QStringLiteral("type")) return;
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.types == nullptr) return;
  const std::int64_t id = url.path().toLongLong();
  // The type in the same source; a built-in, under BuiltInTypes.
  const QModelIndex root = view_->currentIndex().isValid() ? [&] {
    QModelIndex up = view_->currentIndex();
    while (up.parent().isValid()) up = up.parent();
    return up;
  }() : QModelIndex();
  if (!select(model_->data(root, DataTypesModel::SourceRole).toString(), it.types->path(id))) {
    if (!select(QStringLiteral("BuiltInTypes"), it.types->path(id))) notify_refusal(this, tr("%1 isn't shown: the filter hides it").arg(qs(it.types->path(id))));
  }
}

bool DataTypesPanel::confirm_close(ArchiveDocument* archive) { return archives_.confirm_close(this, {archive}); }

void DataTypesPanel::fill_archive_menu(ItemMenu& menu) {
  menu.addAction(icon("book"), tr("Open File Archive…"), this, &DataTypesPanel::open_file_archive);
  QAction* project = menu.addAction(icon("archive"), tr("Open Project Archive…"), this, &DataTypesPanel::open_project_archive);
  project->setEnabled(session_.is_open());
  menu.addAction(icon("file-plus"), tr("New File Archive…"), this, &DataTypesPanel::new_file_archive);
  QAction* new_project = menu.addAction(icon("folder-plus"), tr("New Project Archive…"), this, &DataTypesPanel::new_project_archive);
  new_project->setEnabled(session_.writable_project() != nullptr);
  // The archives the install ships.
  ItemMenu* standard = menu.addMenu(icon("package"), tr("Ghidra's Archives"));
  const std::vector<std::filesystem::path> shipped = archives_.standard_archives();
  for (const std::filesystem::path& file : shipped) {
    const QString label = qs(file.parent_path().filename().string() == "typeinfo" ? file.stem().string()
                                                                                 : file.parent_path().filename().string() + "/" + file.stem().string());
    QAction* a = standard->addAction(label, this, [this, file] { open_standard_archive(file); });
    a->setEnabled(archives_.find({false, file.string()}) == nullptr);
  }
  standard->setEnabled(!shipped.empty());
  ItemMenu* recent = menu.addMenu(tr("Recent Archives"));
  for (const ArchiveRegistry::Place& place : archives_.recent()) {
    QAction* a = recent->addAction(place.name() + QStringLiteral("  —  ") + qs(place.path), this, [this, place] {
      archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
        if (r) return;
        ui::Note note;
        note.action = tr("Remove from recent");
        note.act = [registry = QPointer<ArchiveRegistry>(&archives_), place] {
          if (registry != nullptr) registry->forget_recent(place);
        };
        say_not_opened(this, place, r.error(), std::move(note));
      });
    });
    a->setEnabled(archives_.find(place) == nullptr && (!place.project || session_.is_open()));
  }
  if (!archives_.recent().empty()) {
    recent->addSeparator();
    recent->addAction(tr("Clear Recent Archives"), this, [this] { archives_.clear_recent(); });
  }
  recent->setEnabled(!archives_.recent().empty());
  // Find: the matches in the Search panel.
  ItemMenu* find = menu.addMenu(icon("search"), tr("Find"));
  find->addAction(tr("Data Types by Name…"), this, [this] { ask_and_find(QStringLiteral("name")); });
  find->addAction(tr("Data Types by Size…"), this, [this] { ask_and_find(QStringLiteral("size")); });
  find->addAction(tr("Enums by Value…"), this, [this] { ask_and_find(QStringLiteral("enum_value")); });
  find->addAction(tr("Structures by Size…"), this, [this] { ask_and_find(QStringLiteral("structure_size")); });
  find->addAction(tr("Structures by Offset…"), this, [this] { ask_and_find(QStringLiteral("structure_offset")); });
  menu.addSeparator();
  menu.addAction(tr("Edit Archive Paths…"), this, &DataTypesPanel::edit_archive_paths);
}

void DataTypesPanel::fill_menu(ItemMenu& menu) {
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.source == DataTypesModel::SourceKind::Missing) {
    menu.addAction(tr("Open Again"), this, [this, place = it.place] {
      archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
        if (r) return;
        // The row stays, its preview saying why.
        ui::Note note;
        note.action = tr("Remove");
        note.act = [registry = QPointer<ArchiveRegistry>(&archives_), place] {
          if (registry != nullptr) registry->forget_missing(place);
        };
        ui::notify_error(this, tr("%1 is still missing: %2").arg(place.name(), qs(r.error().message)), {}, std::move(note));
      });
    });
    menu.addAction(icon("x"), tr("Remove"), this, [this, place = it.place] { archives_.forget_missing(place); });
    return;
  }
  ArchiveDocument* archive = it.archive;
  if (it.kind == DataTypesModel::NodeKind::Root && ((archive != nullptr && archive->editable()) || (it.program != nullptr && it.program->read_only_reason().isEmpty()))) {
    ItemMenu* made = menu.addMenu(icon("plus"), tr("New"));
    made->addAction(icon("folder-plus"), tr("Category"), this, &DataTypesPanel::new_category);
    made->addAction(icon("braces"), tr("Structure"), this, &DataTypesPanel::new_structure);
    made->addAction(icon("layers"), tr("Union"), this, &DataTypesPanel::new_union);
    made->addAction(icon("list-ordered"), tr("Enum"), this, &DataTypesPanel::new_enum);
    made->addAction(icon("square-function"), tr("Function Definition"), this, &DataTypesPanel::new_function_definition);
    menu.addSeparator();
  }
  if (archive != nullptr && it.kind == DataTypesModel::NodeKind::Root) {
    if (archive->kind() == ArchiveDocument::Kind::File) {
      if (archive->editable()) {
        menu.addAction(icon("book"), tr("Close for Editing"), this, [this, archive] { set_editing(archive, false); });
      } else {
        QAction* a = menu.addAction(icon("book-open"), tr("Open for Editing"), this, [this, archive] { set_editing(archive, true); });
        a->setEnabled(archive->read_only_reason().isEmpty());
      }
    }
    QAction* save = menu.addAction(icon("save"), tr("Save Archive"), this, [this, archive] { save_archive(archive); });
    save->setEnabled(archive->unsaved());
    if (archive->kind() == ArchiveDocument::Kind::File) {
      menu.addAction(tr("Save Archive As…"), this, [this, archive] { save_archive_as(archive); });
      QAction* copy = menu.addAction(icon("import"), tr("Copy to Project…"), this, [this, archive] { copy_to_project(archive); });
      copy->setEnabled(session_.writable_project() != nullptr);
    } else {
      menu.addAction(tr("Save As File Archive…"), this, [this, archive] { save_as_file_archive(archive); });
    }
    QAction* undo_action = menu.addAction(icon("undo-2"), archive->can_undo() ? tr("Undo %1").arg(archive->undo_name()) : tr("Undo"), this,
                                          [this, archive] { undo(archive); });
    undo_action->setEnabled(archive->can_undo());
    QAction* redo_action = menu.addAction(icon("redo-2"), archive->can_redo() ? tr("Redo %1").arg(archive->redo_name()) : tr("Redo"), this,
                                          [this, archive] { redo(archive); });
    redo_action->setEnabled(archive->can_redo());
    if (archive->editable()) {
      menu.addSeparator();
      menu.addAction(tr("Set Architecture…"), this, [this, archive] { set_architecture(archive); });
      QAction* clear = menu.addAction(tr("Clear Architecture…"), this, [this, archive] { clear_architecture(archive); });
      clear->setEnabled(archive->types().architecture().has_value());
    }
    menu.addSeparator();
    add_sync_actions(menu, it);
    menu.addSeparator();
    menu.addAction(icon("x"), tr("Close Archive"), this, [this, archive] { close_archive(archive); });
    if (archive->kind() == ArchiveDocument::Kind::File) menu.addAction(tr("Delete Archive…"), this, [this, archive] { delete_archive(archive); });
    add_function_type_actions(menu, it);
    add_duplicates_action(menu, it);
    add_export_action(menu, it);
    return;
  }
  const QModelIndex at = view_->currentIndex();
  const bool can_change = model_->modifiable(at) || (it.kind == DataTypesModel::NodeKind::Root && (it.archive != nullptr || it.program != nullptr) &&
                                                     model_->modifiable(at));
  const bool changeable_source = (it.archive != nullptr && it.archive->editable()) || (it.program != nullptr && it.program->read_only_reason().isEmpty());
  if (changeable_source && it.kind != DataTypesModel::NodeKind::Type) {
    // New, in the selected category.
    ItemMenu* made = menu.addMenu(icon("plus"), tr("New"));
    made->addAction(icon("folder-plus"), tr("Category"), this, &DataTypesPanel::new_category);
    made->addAction(icon("braces"), tr("Structure"), this, &DataTypesPanel::new_structure);
    made->addAction(icon("layers"), tr("Union"), this, &DataTypesPanel::new_union);
    made->addAction(icon("list-ordered"), tr("Enum"), this, &DataTypesPanel::new_enum);
    made->addAction(icon("square-function"), tr("Function Definition"), this, &DataTypesPanel::new_function_definition);
    made->addAction(icon("type"), tr("Typedef…"), this, [this] { new_typedef_dialog(); });
  }
  if (it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr) {
    const QString name = QString::fromStdString(it.types->name(it.id));
    if (const program::DataTypeRecord* t = it.types->find(it.id);
        t != nullptr &&
        (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::Enum || t->kind == program::TypeKind::FunctionDef || t->kind == program::TypeKind::Typedef) &&
        (it.archive != nullptr || it.program != nullptr)) {
      menu.addAction(icon("pencil"), tr("Edit…"), this, [this] { (void)edit_selected(); });
    }
    if (changeable_source) {
      ItemMenu* made = menu.addMenu(icon("plus"), tr("New"));
      made->addAction(icon("asterisk"), tr("Pointer to %1").arg(name), this, &DataTypesPanel::new_pointer);
      made->addAction(icon("type"), tr("Typedef on %1").arg(name), this, &DataTypesPanel::new_typedef);
    }
    menu.addAction(icon("link"), tr("Find Uses of %1").arg(name), this, &DataTypesPanel::find_uses);
    if (const program::DataTypeRecord* t = it.types->find(it.id); t != nullptr && t->kind == program::TypeKind::Enum && program_ != nullptr) {
      menu.addAction(icon("tag"), tr("Create Labels from Enums"), this, &DataTypesPanel::create_labels_from_enums);
      if (it.program != nullptr && view_->selectionModel()->selectedIndexes().size() > 1) {
        menu.addAction(icon("list-ordered"), tr("Enum from Selection…"), this, [this] { enum_from_selection(); });
      }
    }
    // Merge…: another of the program's enums, unions or structures merged into this one.
    if (const program::DataTypeRecord* t = it.types->find(it.id);
        t != nullptr && it.program != nullptr && (t->kind == program::TypeKind::Enum || t->kind == program::TypeKind::Composite)) {
      menu.addAction(icon("merge"), tr("Merge…"), this, [this] {
        if (const QString error = merge_selected(); !error.isEmpty()) notify_refusal(this, error);
      });
    }
    menu.addAction(tr("Show Base Type"), this, &DataTypesPanel::show_base_type);
    if (!default_settings_definitions().empty()) menu.addAction(icon("sliders-horizontal"), tr("Settings…"), this, &DataTypesPanel::default_settings);
    QAction* favorite = menu.addAction(tr("Favorite"), this, &DataTypesPanel::toggle_favorite);
    favorite->setCheckable(true);
    favorite->setChecked(model_->favorite(at));
  }
  if (it.kind == DataTypesModel::NodeKind::Type || (it.kind == DataTypesModel::NodeKind::Root && it.program != nullptr)) {
    menu.addSeparator();
    add_sync_actions(menu, it);
  }
  if (can_change && it.kind != DataTypesModel::NodeKind::Root) {
    menu.addSeparator();
    menu.addAction(tr("Rename"), this, &DataTypesPanel::rename_selected);
    if (it.kind == DataTypesModel::NodeKind::Type) menu.addAction(icon("replace"), tr("Replace…"), this, &DataTypesPanel::replace_selected);
    menu.addAction(icon("trash"), tr("Delete"), this, &DataTypesPanel::delete_selected);
  }
  menu.addSeparator();
  if (it.kind == DataTypesModel::NodeKind::Type || it.kind == DataTypesModel::NodeKind::Category) {
    if (can_change) menu.addAction(tr("Cut"), this, &DataTypesPanel::cut_selected);
    menu.addAction(icon("copy"), tr("Copy"), this, &DataTypesPanel::copy_selected);
  }
  if (!clip_.isEmpty() && changeable_source) menu.addAction(tr("Paste"), this, &DataTypesPanel::paste);
  if (it.kind == DataTypesModel::NodeKind::Type || it.kind == DataTypesModel::NodeKind::Category) {
    menu.addAction(tr("Copy Path"), this, [path = it.path] { QGuiApplication::clipboard()->setText(QString::fromStdString(path)); });
  }
  add_function_type_actions(menu, it);
  add_duplicates_action(menu, it);
  add_export_action(menu, it);
  add_graph_action(menu);
}

void DataTypesPanel::add_graph_action(ItemMenu& menu) {
  // DisplayTypeAsGraphAction: enabled where any selected type (under its typedefs) is a composite
  // or a pointer, or with the type graph's additions an array or a function definition.
  const analysis::TypeGraphOptions options = type_graph_options(store_);
  for (const QModelIndex& index : view_->selectionModel()->selectedRows()) {
    const DataTypesModel::Item item = model_->item(index);
    if (item.kind != DataTypesModel::NodeKind::Type || item.types == nullptr || !analysis::type_graph_offered(*item.types, item.id, options)) continue;
    menu.addSeparator();
    menu.addAction(icon("network"), tr("Display as Graph"), this, [this] { Q_EMIT type_graph_requested(); });
    return;
  }
}

void DataTypesPanel::add_duplicates_action(ItemMenu& menu, const DataTypesModel::Item& it) {
  // Find Duplicates: a program's, an archive's or a category's types that have copies.
  if (it.kind == DataTypesModel::NodeKind::Type || (it.program == nullptr && it.archive == nullptr)) return;
  menu.addSeparator();
  menu.addAction(icon("copy"), tr("Find Duplicates"), this,
                 [this, program = it.program, archive = QPointer<ArchiveDocument>(it.archive),
                  category = QString::fromStdString(it.kind == DataTypesModel::NodeKind::Category ? it.path : std::string("/"))] {
                   Q_EMIT duplicates_requested(program, archive, category);
                 });
}

void DataTypesPanel::add_export_action(ItemMenu& menu, const DataTypesModel::Item& it) {
  // ExportToHeaderAction, in Ghidra's "VeryLast" group: types, categories and archives.
  if (it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) return;
  menu.addSeparator();
  menu.addAction(icon("file-code"), tr("Export C Header…"), this, &DataTypesPanel::export_c_header);
  menu.addAction(tr("Export Data Types (ISF)…"), this, &DataTypesPanel::export_isf);
}

void DataTypesPanel::add_function_type_actions(ItemMenu& menu, const DataTypesModel::Item& it) {
  // Ghidra's "VeryLast" group: with a program in front and one archive, program or category
  // (Apply only) selected.
  if (program_ == nullptr || !program_->loaded() || (it.archive == nullptr && it.program == nullptr)) return;
  if (view_->selectionModel()->selectedRows().size() != 1) return;
  const bool root = it.kind == DataTypesModel::NodeKind::Root;
  if (!root && it.kind != DataTypesModel::NodeKind::Category) return;
  menu.addSeparator();
  if (root) menu.addAction(icon("import"), tr("Capture Function Data Types"), this, &DataTypesPanel::capture_function_types);
  menu.addAction(icon("square-function"), tr("Apply Function Data Types"), this, &DataTypesPanel::apply_function_types);
}

void DataTypesPanel::open_file_archive() {
  const QStringList files = QFileDialog::getOpenFileNames(this, tr("Open File Archive"), {}, tr("Data type archives (*.gdt)"));
  for (const QString& f : files) {
    const ArchiveRegistry::Place place{false, std::filesystem::absolute(f.toStdString()).lexically_normal().string()};
    archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
      if (!r) say_not_opened(this, place, r.error());
    });
  }
}

void DataTypesPanel::open_standard_archive(const std::filesystem::path& file) {
  const ArchiveRegistry::Place place{false, file.string()};
  archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
    if (!r) say_not_opened(this, place, r.error());
  });
}

void DataTypesPanel::open_project_archive() {
  const project::Project* project = session_.project();
  if (project == nullptr) return;
  // The project's archives, every folder's (DataTypeArchiveContentHandler's files).
  QStringList paths;
  for (const std::string& path : archives_.project_archives()) paths.push_back(qs(path));
  for (ArchiveDocument* a : archives_.archives()) {
    if (a->kind() == ArchiveDocument::Kind::Project) paths.removeAll(qs(a->project_path()));
  }
  if (paths.isEmpty()) {
    notify_refusal(this, tr("The project has no data type archives that aren't open"));
    return;
  }
  // Each by its name, its folder beside it.
  ui::Pick k;
  k.title = tr("Open which project archive?");
  k.what = tr("project archive(s)");
  k.icon = "archive";
  k.go = tr("open");
  for (const QString& path : std::as_const(paths)) {
    const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
    k.rows.push_back({path.mid(slash + 1), slash <= 0 ? QStringLiteral("/") : path.left(slash), {}, std::nullopt});
  }
  const std::optional<int> chosen = ui::pick(this, k);
  if (!chosen) return;
  const ArchiveRegistry::Place place{true, paths.at(*chosen).toStdString()};
  archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
    if (!r) say_not_opened(this, place, r.error());
  });
}

void DataTypesPanel::new_file_archive() {
  QString suggested;
  while (true) {
    const QString file = QFileDialog::getSaveFileName(this, tr("New File Archive"), suggested, tr("Data type archives (*.gdt)"));
    if (file.isEmpty()) return;
    const std::filesystem::path path = with_archive_extension(std::filesystem::absolute(file.toStdString()).lexically_normal());
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
      // The dialog asked to replace it: Ghidra's PackedDatabase.delete, if no one holds it.
      if (auto holder = project::FileLock::holder(path, "u")) {
        if (!choose_another(this, path, *holder)) return;
        suggested = qs(path.parent_path().string());
        continue;
      }
      if (ArchiveDocument* open = archives_.find({false, path.string()})) archives_.close(open);
      std::filesystem::remove(path, ec);
    }
    if (auto made = archives_.create({false, path.string()}, std::nullopt); !made) {
      ui::Note note;
      note.action = tr("Choose another file");
      note.act = [self = QPointer<DataTypesPanel>(this)] {
        if (self != nullptr) self->new_file_archive();
      };
      ui::notify_error(this, tr("Couldn't create %1").arg(qs(path.filename().string())), qs(made.error().message), std::move(note));
    } else {
      select((*made)->name(), "/");
    }
    return;
  }
}

void DataTypesPanel::new_project_archive() {
  const project::Project* into = session_.writable_project();
  if (into == nullptr) return;
  // A path refused is said under the field, and so is a failure to make it there.
  QString value = QStringLiteral("/NewDataTypeArchive");
  QString failed_at, failure;
  while (true) {
    ui::Prompt p;
    p.title = tr("Create a data type archive in the project?");
    p.value = value;
    p.hint = tr("Where, as /folder/name");
    p.accept = tr("Create archive");
    p.check = [&](const QString& typed) {
      const QString path = project_path(typed);
      return path == failed_at ? failure : project_path_problem(into, path);
    };
    const std::optional<QString> typed = ui::prompt(this, p);
    if (!typed) return;
    const QString path = project_path(*typed);
    auto made = archives_.create({true, path.toStdString()}, std::nullopt);
    if (made) {
      select((*made)->name(), "/");
      return;
    }
    value = *typed;
    failed_at = path;
    failure = qs(made.error().message);
  }
}

namespace {

/// What's copied or written is what's saved: changes not saved yet are saved first, if the user
/// says so. False if they aren't.
bool save_before_copying(QWidget* parent, ArchiveDocument* archive, bool copying) {
  if (!archive->unsaved()) return true;
  ui::Ask a;
  a.title = QObject::tr("Save %1 first?").arg(archive->name());
  a.body = copying ? QObject::tr("What's copied to the project is what's saved, so the changes since the last save are saved first.")
                   : QObject::tr("What's written to the file is what's saved, so the changes since the last save are saved first.");
  a.accept = copying ? QObject::tr("Save and copy") : QObject::tr("Save and write the file");
  if (!ui::ask(parent, a).accepted()) return false;
  if (auto r = archive->save(); !r) {
    ui::notify_error(parent, QObject::tr("Couldn't save %1").arg(archive->name()), qs(r.error().message));
    return false;
  }
  return true;
}

}  // namespace

void DataTypesPanel::copy_to_project(ArchiveDocument* archive) {
  const project::Project* into = session_.writable_project();
  if (archive == nullptr || archive->kind() != ArchiveDocument::Kind::File || into == nullptr) return;
  if (!save_before_copying(this, archive, true)) return;
  const QPointer<ArchiveDocument> keep(archive);
  const QString name = archive->name();
  // A path refused is said under the field, and so is a copy that fails there.
  QString value = QStringLiteral("/") + name;
  QString failed_at, failure;
  while (true) {
    ui::Prompt p;
    p.title = tr("Copy %1 into the project?").arg(name);
    p.value = value;
    p.hint = tr("Where, as /folder/name");
    p.accept = tr("Copy");
    p.check = [&](const QString& typed) {
      const QString path = project_path(typed);
      return path == failed_at ? failure : project_path_problem(into, path);
    };
    const std::optional<QString> typed = ui::prompt(this, p);
    if (!typed || keep == nullptr) return;
    const QString path = project_path(*typed);
    const std::pair<std::string, std::string> parts = project::split_path(path.toStdString());
    auto copied = archives_.copy_to_project(keep->file(), parts.first, parts.second);
    if (copied) {
      const QString where = qs(*copied);
      archives_.open({true, *copied}, [this, name, where](Result<ArchiveDocument*> r) {
        if (!r) {
          ui::notify_error(this, tr("Copied %1 to %2, but couldn't open the copy: %3").arg(name, where, qs(r.error().message)));
          return;
        }
        Q_EMIT message(tr("Copied %1 to %2").arg(name, where));
        select((*r)->name(), "/");
      });
      return;
    }
    value = *typed;
    failed_at = path;
    failure = qs(copied.error().message);
  }
}

void DataTypesPanel::save_as_file_archive(ArchiveDocument* archive) {
  if (archive == nullptr || archive->kind() != ArchiveDocument::Kind::Project) return;
  if (!save_before_copying(this, archive, false)) return;
  QString suggested = archive->name() + QStringLiteral(".gdt");
  while (true) {
    const QString file = QFileDialog::getSaveFileName(this, tr("Save As File Archive"), suggested, tr("Data type archives (*.gdt)"));
    if (file.isEmpty()) return;
    const std::filesystem::path path = with_archive_extension(std::filesystem::absolute(file.toStdString()).lexically_normal());
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
      // The dialog asked to replace it: as New File Archive, if no one holds it.
      if (auto holder = project::FileLock::holder(path, "u")) {
        if (!choose_another(this, path, *holder)) return;
        suggested = qs(path.parent_path().string());
        continue;
      }
      if (ArchiveDocument* open = archives_.find({false, path.string()})) archives_.close(open);
      std::filesystem::remove(path, ec);
    }
    if (auto r = archive->export_file(path); !r) {
      ui::Note note;
      note.action = tr("Choose another file");
      note.act = [self = QPointer<DataTypesPanel>(this), again = QPointer<ArchiveDocument>(archive)] {
        if (self != nullptr && again != nullptr) self->save_as_file_archive(again);
      };
      ui::notify_error(this, tr("Couldn't write %1").arg(qs(path.filename().string())), qs(r.error().message), std::move(note));
    } else {
      notify(this, tr("Saved %1 as %2").arg(archive->name(), qs(path.string())));
    }
    return;
  }
}

void DataTypesPanel::open_archive_files(const std::vector<std::filesystem::path>& files) {
  for (const std::filesystem::path& f : files) {
    const ArchiveRegistry::Place place{false, std::filesystem::absolute(f).lexically_normal().string()};
    archives_.open(place, [this, place](Result<ArchiveDocument*> r) {
      if (!r) {
        say_not_opened(this, place, r.error());
        return;
      }
      select((*r)->name(), "/");
      Q_EMIT show_wanted();
    });
  }
}

void DataTypesPanel::close_archive(ArchiveDocument* archive) {
  if (archive == nullptr || !confirm_close(archive)) return;
  archives_.close(archive);
}

void DataTypesPanel::save_archive(ArchiveDocument* archive) {
  if (archive == nullptr) return;
  if (auto r = archive->save(); !r) {
    // Its changes are still there.
    ui::Note note;
    note.action = tr("Retry");
    note.act = [self = QPointer<DataTypesPanel>(this), again = QPointer<ArchiveDocument>(archive)] {
      if (self != nullptr && again != nullptr) self->save_archive(again);
    };
    ui::notify_failure(this, tr("Couldn't save %1").arg(archive->name()), ui::plain_cause(r.error()), qs(r.error().message), std::move(note));
  } else {
    Q_EMIT message(tr("Saved %1").arg(archive->location()));
  }
}

void DataTypesPanel::save_archive_as(ArchiveDocument* archive) {
  if (archive == nullptr || archive->kind() != ArchiveDocument::Kind::File) return;
  QString suggested = qs(archive->file().parent_path().string());
  while (true) {
    const QString file = QFileDialog::getSaveFileName(this, tr("Save Archive As"), suggested, tr("Data type archives (*.gdt)"));
    if (file.isEmpty()) return;
    const std::filesystem::path path = with_archive_extension(std::filesystem::absolute(file.toStdString()).lexically_normal());
    std::error_code ec;
    if (std::filesystem::exists(path, ec) && !std::filesystem::equivalent(path, archive->file(), ec)) {
      if (auto holder = project::FileLock::holder(path, "u")) {
        if (!choose_another(this, path, *holder)) return;
        suggested = qs(path.parent_path().string());
        continue;
      }
      if (ArchiveDocument* open = archives_.find({false, path.string()})) archives_.close(open);
      std::filesystem::remove(path, ec);
    }
    if (auto r = archive->save_as(path); !r) {
      ui::Note note;
      note.action = tr("Choose another file");
      note.act = [self = QPointer<DataTypesPanel>(this), again = QPointer<ArchiveDocument>(archive)] {
        if (self != nullptr && again != nullptr) self->save_archive_as(again);
      };
      const QString raw = qs(r.error().message);
      ui::notify_failure(this, tr("Couldn't save %1 as %2").arg(archive->name(), qs(path.filename().string())), ui::write_cause(raw, qs(path.string())), raw, std::move(note));
    } else {
      archives_.save_state();
      model_->set_archives(archives_.archives(), archives_.missing());
    }
    return;
  }
}

void DataTypesPanel::delete_archive(ArchiveDocument* archive) {
  if (archive == nullptr || archive->kind() != ArchiveDocument::Kind::File) return;
  const std::filesystem::path file = archive->file();
  const QString name = archive->name();
  const std::size_t types = archive->types().listed().size();
  ui::Ask a;
  a.kind = ui::AskKind::Destructive;
  a.title = tr("Delete the archive %1?").arg(name);
  a.body = types == 1 ? tr("<b>%1</b> is removed from the disk with its 1 type; undo can't bring it back.").arg(qs(file.string()).toHtmlEscaped())
                      : tr("<b>%1</b> is removed from the disk with its %2 types; undo can't bring it back.")
                            .arg(qs(file.string()).toHtmlEscaped(), QString::number(types));
  a.accept = tr("Delete archive");
  const QPointer<ArchiveDocument> keep(archive);
  if (!ui::ask(this, a).accepted() || keep == nullptr) return;
  // PackedDatabase.delete: only while no one else holds it. Open for editing, it's ours already;
  // held by someone else, the archive stays open.
  std::unique_ptr<project::FileLock> lock = archive->take_lock();
  if (lock == nullptr) {
    auto taken = project::FileLock::acquire(file, "u");
    if (!taken) return ui::notify_error(this, tr("Couldn't delete %1").arg(name), qs(taken.error().message));
    lock = std::move(*taken);
  }
  archives_.close(archive);
  std::error_code ec;
  if (!std::filesystem::remove(file, ec)) ui::notify_error(this, tr("Couldn't delete %1").arg(name), ec ? qs(ec.message()) : tr("It isn't there any more"));
}

void DataTypesPanel::set_editing(ArchiveDocument* archive, bool editing) {
  if (archive == nullptr) return;
  const compat::Profile* profile = archives_.profile();
  if (profile == nullptr) return;
  const db::UnpackOptions unpack = db::unpack_options(store_);
  if (editing) {
    // It stays open, read-only.
    if (auto r = archive->open_for_editing(*profile, unpack); !r) {
      ui::notify_error(this, tr("Couldn't open %1 for editing: %2").arg(archive->name(), qs(r.error().message)));
    }
    return;
  }
  // FileArchive.releaseWriteLock: what's unsaved is saved or thrown away first.
  if (!confirm_close(archive)) return;
  if (auto r = archive->close_for_editing(*profile, unpack); !r) {
    ui::notify_error(this, tr("Couldn't close %1 for editing: %2").arg(archive->name(), qs(r.error().message)));
  }
}

void DataTypesPanel::undo(ArchiveDocument* archive) {
  if (archive == nullptr) return;
  const QString step = archive->undo_name();
  if (auto r = archive->undo(); !r) ui::notify_error(this, tr("Couldn't undo %1 in %2: %3").arg(step, archive->name(), qs(r.error().message)));
}

void DataTypesPanel::redo(ArchiveDocument* archive) {
  if (archive == nullptr) return;
  const QString step = archive->redo_name();
  if (auto r = archive->redo(); !r) ui::notify_error(this, tr("Couldn't redo %1 in %2: %3").arg(step, archive->name(), qs(r.error().message)));
}

void DataTypesPanel::edit_archive_paths() { Q_EMIT setting_wanted(QString::fromLatin1(keys::data_types_archive_paths.name)); }

void DataTypesPanel::add_commands(CommandRegistry& commands) {
  const QString category = tr("Data Types");
  const auto selected = [this] { return current_archive(); };
  commands.add(QStringLiteral("data_types.open_file_archive"), tr("Open File Archive…"), category, [this] { open_file_archive(); }, "book");
  commands.add(QStringLiteral("data_types.open_project_archive"), tr("Open Project Archive…"), category, [this] { open_project_archive(); }, "archive");
  commands.add(QStringLiteral("data_types.new_file_archive"), tr("New File Archive…"), category, [this] { new_file_archive(); }, "file-plus");
  commands.add(QStringLiteral("data_types.new_project_archive"), tr("New Project Archive…"), category, [this] { new_project_archive(); }, "folder-plus");
  commands.add(QStringLiteral("data_types.close_archive"), tr("Close Archive"), category, [this, selected] { close_archive(selected()); }, {}, view_);
  commands.add(QStringLiteral("data_types.save_archive"), tr("Save Archive"), category, [this, selected] { save_archive(selected()); }, "save", view_);
  commands.add(QStringLiteral("data_types.save_archive_as"), tr("Save Archive As…"), category, [this, selected] { save_archive_as(selected()); }, {}, view_);
  commands.add(QStringLiteral("data_types.copy_to_project"), tr("Copy Archive to Project…"), category, [this, selected] { copy_to_project(selected()); }, "import",
               view_);
  commands.add(QStringLiteral("data_types.save_as_file_archive"), tr("Save Project Archive as File Archive…"), category,
               [this, selected] { save_as_file_archive(selected()); }, {}, view_);
  commands.add(QStringLiteral("data_types.open_for_editing"), tr("Open Archive for Editing"), category, [this, selected] { set_editing(selected(), true); },
               "book-open", view_);
  commands.add(QStringLiteral("data_types.close_for_editing"), tr("Close Archive for Editing"), category,
               [this, selected] { set_editing(selected(), false); }, "book", view_);
  commands.add(QStringLiteral("data_types.undo"), tr("Undo Archive Change"), category, [this, selected] { undo(selected()); }, "undo-2", view_);
  commands.add(QStringLiteral("data_types.redo"), tr("Redo Archive Change"), category, [this, selected] { redo(selected()); }, "redo-2", view_);
  commands.add(QStringLiteral("data_types.edit_archive_paths"), tr("Edit Archive Paths…"), category, [this] { edit_archive_paths(); });
  commands.add(QStringLiteral("data_types.set_architecture"), tr("Set Archive Architecture…"), category, [this, selected] { set_architecture(selected()); }, {},
               view_);
  commands.add(QStringLiteral("data_types.clear_architecture"), tr("Clear Archive Architecture…"), category, [this, selected] { clear_architecture(selected()); },
               {}, view_);
  commands.add(QStringLiteral("data_types.filter"), tr("Filter Data Types"), category, [this] {
    Q_EMIT show_wanted();
    filter_->setFocus(Qt::ShortcutFocusReason);
    filter_->selectAll();
  }, "funnel");
  // The type operations, their keys Ghidra's while the tree has the focus.
  commands.add(QStringLiteral("data_types.new_category"), tr("New Category"), category, [this] { new_category(); }, "folder-plus", view_);
  commands.add(QStringLiteral("data_types.new_structure"), tr("New Structure"), category, [this] { new_structure(); }, "braces", view_);
  commands.add(QStringLiteral("data_types.new_union"), tr("New Union"), category, [this] { new_union(); }, "layers", view_);
  commands.add(QStringLiteral("data_types.new_enum"), tr("New Enum"), category, [this] { new_enum(); }, "list-ordered", view_);
  commands.add(QStringLiteral("data_types.new_function_definition"), tr("New Function Definition"), category, [this] { new_function_definition(); },
               "square-function", view_);
  commands.add(QStringLiteral("data_types.new_pointer"), tr("New Pointer to the Type"), category, [this] { new_pointer(); }, "asterisk", view_);
  commands.add(QStringLiteral("data_types.new_typedef"), tr("New Typedef on the Type"), category, [this] { new_typedef(); }, "type", view_);
  commands.add(QStringLiteral("data_types.new_typedef_named"), tr("New Typedef…"), category, [this] { new_typedef_dialog(); }, "type", view_);
  commands.add(QStringLiteral("data_types.enum_from_selection"), tr("Enum from Selection…"), category, [this] { enum_from_selection(); }, "list-ordered", view_);
  commands.add(QStringLiteral("data_types.merge"), tr("Merge Data Types…"), category, [this] {
    if (const QString error = merge_selected(); !error.isEmpty()) notify_refusal(this, error);
  }, "merge", view_);
  commands.add(QStringLiteral("data_types.edit"), tr("Edit Data Type"), category, [this] { (void)edit_selected(); }, "pencil", view_);
  commands.add(QStringLiteral("data_types.rename"), tr("Rename Data Type"), category, [this] { rename_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.delete"), tr("Delete Data Types"), category, [this] { delete_selected(); }, "trash", view_);
  commands.add(QStringLiteral("data_types.show_base_type"), tr("Show Base Type"), category, [this] { show_base_type(); }, {}, view_);
  commands.add(QStringLiteral("data_types.default_settings"), tr("Default Settings of the Data Type…"), category, [this] { default_settings(); }, "sliders-horizontal", view_);
  commands.add(QStringLiteral("data_types.find_uses"), tr("Find Uses of the Data Type"), category, [this] { find_uses(); }, "link", view_);
  commands.add(QStringLiteral("data_types.replace"), tr("Replace Data Type…"), category, [this] { replace_selected(); }, "replace", view_);
  commands.add(QStringLiteral("data_types.favorite"), tr("Favorite Data Type"), category, [this] { toggle_favorite(); }, {}, view_);
  commands.add(QStringLiteral("data_types.create_labels_from_enums"), tr("Create Labels from Enums"), category,
               [this] { create_labels_from_enums(); }, "tag", view_);
  commands.add(QStringLiteral("data_types.capture_functions"), tr("Capture Function Data Types"), category, [this] { capture_function_types(); }, "import",
               view_);
  commands.add(QStringLiteral("data_types.apply_functions"), tr("Apply Function Data Types"), category, [this] { apply_function_types(); },
               "square-function", view_);
  commands.add(QStringLiteral("data_types.find_by_name"), tr("Find Data Types by Name…"), category, [this] { ask_and_find(QStringLiteral("name")); }, "search");
  commands.add(QStringLiteral("data_types.find_by_size"), tr("Find Data Types by Size…"), category, [this] { ask_and_find(QStringLiteral("size")); });
  commands.add(QStringLiteral("data_types.find_enums_by_value"), tr("Find Enums by Value…"), category, [this] { ask_and_find(QStringLiteral("enum_value")); });
  commands.add(QStringLiteral("data_types.find_structures_by_size"), tr("Find Structures by Size…"), category,
               [this] { ask_and_find(QStringLiteral("structure_size")); });
  commands.add(QStringLiteral("data_types.find_structures_by_offset"), tr("Find Structures by Offset…"), category,
               [this] { ask_and_find(QStringLiteral("structure_offset")); });
  commands.add(QStringLiteral("data_types.cut"), tr("Cut Data Types"), category, [this] { cut_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.copy"), tr("Copy Data Types"), category, [this] { copy_selected(); }, "copy", view_);
  commands.add(QStringLiteral("data_types.paste"), tr("Paste Data Types"), category, [this] { paste(); }, {}, view_);
  commands.add(QStringLiteral("data_types.clear_cut"), tr("Clear the Cut"), category, [this] { clear_cut(); }, {}, view_);
  // Sync and Compare: Ghidra's have no keys.
  commands.add(QStringLiteral("data_types.commit_to_archive"), tr("Commit Data Type to Archive"), category, [this] { commit_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.update_from_archive"), tr("Update Data Type from Archive"), category, [this] { update_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.revert_changes"), tr("Revert Data Type Changes"), category, [this] { revert_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.disassociate"), tr("Disassociate Data Types from Archive"), category, [this] { disassociate_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.associate"), tr("Associate Data Types with Archive…"), category, [this] { associate_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.compare"), tr("Compare Data Types…"), category, [this] { compare_selected(); }, {}, view_);
  commands.add(QStringLiteral("data_types.compare_with_source"), tr("Compare Data Type with Its Source"), category, [this] { compare_with_source(); }, {}, view_);
  // ExportToHeaderAction: no key of Ghidra's.
  commands.add(QStringLiteral("data_types.export_c_header"), tr("Export C Header…"), category, [this] { export_c_header(); }, "file-code", view_);
  commands.add(QStringLiteral("data_types.export_isf"), tr("Export Data Types (ISF)…"), category, [this] { export_isf(); }, {}, view_);
  // Ghidra's Alt+Up and Alt+Down.
  commands.add(QStringLiteral("data_types.collapse"), tr("Collapse Data Types"), category, [this] {
    const QModelIndex at = view_->currentIndex();
    if (at.isValid() && view_->isExpanded(at)) {
      view_->collapse(at);
    } else {
      view_->collapseAll();
    }
  }, "chevrons-down-up", view_);
  commands.add(QStringLiteral("data_types.expand"), tr("Expand Data Types"), category, [this] {
    const QModelIndex at = view_->currentIndex();
    if (at.isValid()) view_->expandRecursively(at);
  }, "chevrons-up-down", view_);

  // What each needs of the tree, said where it can't run.
  using Kind = DataTypesModel::NodeKind;
  const auto here = [this] { return model_->item(view_->currentIndex()); };
  const auto chosen = [this](auto fits) {
    return [this, fits] { return std::ranges::any_of(view_->selectionModel()->selectedIndexes(), [&](const QModelIndex& at) { return fits(at, model_->item(at)); }); };
  };
  const auto archive = [selected](auto fits) {
    return [selected, fits] {
      ArchiveDocument* a = selected();
      return a != nullptr && fits(*a);
    };
  };
  commands.set_needs({"data_types.close_archive", "data_types.save_archive", "data_types.copy_to_project", "data_types.save_as_file_archive", "data_types.open_for_editing",
                      "data_types.close_for_editing", "data_types.undo", "data_types.redo", "data_types.set_architecture", "data_types.clear_architecture"},
                     tr("choose an archive first"), archive([](ArchiveDocument&) { return true; }));
  commands.set_needs({"data_types.save_archive_as", "data_types.copy_to_project"}, tr("choose a file archive first"),
                     archive([](ArchiveDocument& a) { return a.kind() == ArchiveDocument::Kind::File; }));
  commands.set_needs({"data_types.save_as_file_archive"}, tr("choose a project archive first"), archive([](ArchiveDocument& a) { return a.kind() == ArchiveDocument::Kind::Project; }));
  commands.set_needs({"data_types.copy_to_project"}, tr("open a project first"), [this] { return session_.writable_project() != nullptr; });
  commands.set_needs({"data_types.open_for_editing"}, tr("it's open for editing"), archive([](ArchiveDocument& a) { return !a.editable(); }));
  commands.set_needs({"data_types.close_for_editing", "data_types.set_architecture", "data_types.clear_architecture"}, tr("open the archive for editing first"),
                     archive([](ArchiveDocument& a) { return a.editable(); }));
  commands.set_needs({"data_types.clear_architecture"}, tr("the archive has none"), archive([](ArchiveDocument& a) { return a.types().architecture().has_value(); }));
  commands.set_needs({"data_types.undo"}, tr("nothing to undo in the archive"), archive([](ArchiveDocument& a) { return a.can_undo(); }));
  commands.set_needs({"data_types.redo"}, tr("nothing to redo in the archive"), archive([](ArchiveDocument& a) { return a.can_redo(); }));
  commands.set_needs({"data_types.new_category", "data_types.new_structure", "data_types.new_union", "data_types.new_enum", "data_types.new_function_definition",
                      "data_types.new_typedef_named"},
                     tr("open a program or an archive"), [this] { return new_row().isValid(); });
  commands.set_needs({"data_types.edit", "data_types.show_base_type", "data_types.find_uses", "data_types.replace", "data_types.compare", "data_types.new_pointer",
                      "data_types.new_typedef"},
                     tr("choose a data type first"), [here] {
                       const DataTypesModel::Item it = here();
                       return it.kind == Kind::Type && it.types != nullptr;
                     });
  commands.set_needs({"data_types.edit", "data_types.replace", "data_types.compare", "data_types.new_pointer", "data_types.new_typedef"}, tr("not of a built-in type"), [here] {
    const DataTypesModel::Item it = here();
    return it.program != nullptr || it.archive != nullptr;
  });
  commands.set_needs({"data_types.edit"}, tr("only its name can be changed"), [here] {
    const DataTypesModel::Item it = here();
    const program::DataTypeRecord* t = it.types != nullptr ? it.types->find(it.id) : nullptr;
    return t != nullptr && (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::Enum || t->kind == program::TypeKind::FunctionDef || t->kind == program::TypeKind::Typedef);
  });
  commands.set_needs({"data_types.replace", "data_types.new_pointer", "data_types.new_typedef"}, tr("open it for editing first"), [this] { return model_->modifiable(view_->currentIndex()); });
  commands.set_needs({"data_types.rename"}, tr("choose a type or category first"), [this] {
    const QModelIndex at = view_->currentIndex();
    return at.isValid() && (model_->flags(at) & Qt::ItemIsEditable);
  });
  commands.set_needs({"data_types.delete"}, tr("choose a type or category first"),
                     chosen([this](const QModelIndex& at, const DataTypesModel::Item& it) { return it.kind != Kind::Root && model_->modifiable(at); }));
  commands.set_needs({"data_types.favorite"}, tr("choose a data type first"), chosen([](const QModelIndex&, const DataTypesModel::Item& it) { return it.kind == Kind::Type; }));
  commands.set_needs({"data_types.cut", "data_types.copy"}, tr("choose a type or category first"),
                     chosen([](const QModelIndex&, const DataTypesModel::Item& it) { return it.kind != Kind::Root && it.source != DataTypesModel::SourceKind::Missing; }));
  commands.set_needs({"data_types.paste"}, tr("cut or copy a type first"), [this] { return !clip_.isEmpty(); });
  commands.set_needs({"data_types.paste"}, tr("choose where they go first"), [here] {
    const DataTypesModel::Item it = here();
    return it.types != nullptr && (it.program != nullptr || it.archive != nullptr);
  });
  commands.set_needs({"data_types.clear_cut"}, tr("nothing is cut"), [this] { return clip_cut_; });
  commands.set_needs({"data_types.commit_to_archive", "data_types.update_from_archive", "data_types.revert_changes", "data_types.disassociate", "data_types.compare_with_source"},
                     tr("choose a type from an archive"), [here] { return source_of(here()).has_value(); });
  commands.set_needs({"data_types.associate"}, tr("choose one of the program's types"),
                     chosen([](const QModelIndex&, const DataTypesModel::Item& it) { return it.kind == Kind::Type && it.program != nullptr; }));
  commands.set_needs({"data_types.expand"}, tr("choose what to expand first"), [this] { return view_->currentIndex().isValid(); });
  commands.set_needs({"data_types.collapse"}, tr("nothing is expanded"), [this] {
    for (int r = 0; r < model_->rowCount(); ++r) {
      if (view_->isExpanded(model_->index(r, 0))) return true;
    }
    return false;
  });
}

}  // namespace geryon::ui
