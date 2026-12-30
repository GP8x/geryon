#include "geryon/ui/script_manager_panel.hh"
#include "geryon/ui/item_menu.hh"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QFileSystemWatcher>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QShowEvent>
#include <QPushButton>
#include <QSaveFile>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <system_error>

#include "geryon/base/paths.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/script_dialogs.hh"
#include "geryon/ui/script_editor.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace {

constexpr int kPathRole = Qt::UserRole + 1;     ///< a script item's file
constexpr int kKindRole = Qt::UserRole + 2;     ///< "folder", "category", "script", "history"
constexpr int kValuesRole = Qt::UserRole + 3;   ///< a history item's values, as JSON
constexpr int kMostDepth = 4;                   ///< how deep in a folder scripts are looked for

[[nodiscard]] QString qpath(const std::filesystem::path& p) { return QString::fromStdString(p.string()); }

/// The .py files of a folder and its folders, but those named for helpers (_x.py, __pycache__)
/// and hidden ones, in name order.
void scripts_in(const std::filesystem::path& dir, int depth, std::vector<std::filesystem::path>& out) {
  std::error_code ec;
  std::vector<std::filesystem::directory_entry> entries;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) entries.push_back(entry);
  std::ranges::sort(entries, {}, [](const auto& e) { return e.path().filename().string(); });
  for (const auto& entry : entries) {
    const std::string name = entry.path().filename().string();
    if (name.starts_with('.') || name.starts_with('_')) continue;
    if (entry.is_directory(ec)) {
      if (depth < kMostDepth) scripts_in(entry.path(), depth + 1, out);
    } else if (entry.path().extension() == ".py") {
      out.push_back(entry.path());
    }
  }
}

[[nodiscard]] QString first_line(const QString& text) { return text.section(QLatin1Char('\n'), 0, 0).trimmed(); }

}  // namespace

std::filesystem::path example_scripts_dir() {
  // Installed: <prefix>/bin/geryon and <prefix>/share/geryon/examples/scripts.
  const std::filesystem::path installed = std::filesystem::path(QCoreApplication::applicationDirPath().toStdString()) / ".." / "share" / "geryon" / "examples" / "scripts";
  std::error_code ec;
  if (std::filesystem::is_directory(installed, ec)) return std::filesystem::weakly_canonical(installed, ec);
#ifdef GERYON_SOURCE_EXAMPLE_SCRIPTS
  if (std::filesystem::is_directory(GERYON_SOURCE_EXAMPLE_SCRIPTS, ec)) return GERYON_SOURCE_EXAMPLE_SCRIPTS;
#endif
  return {};
}

ScriptManagerPanel::ScriptManagerPanel(settings::Store& store, ScriptHost& host, MainWindow& window, QWidget* parent)
    : QWidget(parent), store_(store), host_(host), window_(window) {
  filter_ = panel_filter(this);
  tree_ = new QTreeWidget(this);
  tree_->setFrameShape(QFrame::NoFrame);
  tree_->setObjectName(QStringLiteral("ScriptTree"));
  tree_->setHeaderLabels({tr("Script"), tr("Key"), tr("What It Does")});
  tree_->setUniformRowHeights(true);
  tree_->header()->setStretchLastSection(true);
  tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  tree_->viewport()->installEventFilter(this);
  banner_ = new QLabel(this);
  banner_->setWordWrap(true);
  banner_->setObjectName(QStringLiteral("ScriptTrustBanner"));
  trust_ = new QPushButton(tr("Trust this project's scripts"), this);
  trust_->setObjectName(QStringLiteral("ScriptTrust"));
  run_ = new QPushButton(tr("Run"), this);
  QToolButton* create = bar_icon("file-plus", tr("New Script"), tr("a new script in your own folder, opened in your editor"), this);
  QToolButton* edit_button = bar_icon("pencil", tr("Edit"), tr("opens the script in your editor (scripting.editor.command)"), this);
  QToolButton* again = bar_icon("refresh-cw", tr("Refresh"), tr("reads the script folders again"), this);
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("ScriptStatus"));
  status_->setWordWrap(true);
  connect(status_, &QLabel::linkActivated, this, &ScriptManagerPanel::output_wanted);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  for (QWidget* part : std::initializer_list<QWidget*>{filter_, create, edit_button, again, run_}) bar->addWidget(part);
  layout->addLayout(bar);
  layout->addWidget(tree_, 1);
  QHBoxLayout* trust_row = bar_layout();
  trust_row->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, 0);
  trust_row->addWidget(banner_, 1);
  trust_row->addWidget(trust_);
  layout->addLayout(trust_row);
  // What's being done, on a row of its own at the foot, there only while there's something.
  status_->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, 0);
  status_->setVisible(false);
  layout->addWidget(status_);
  footer_ = new TableFooter(this);
  layout->addWidget(footer_);

  watcher_ = new QFileSystemWatcher(this);
  connect(watcher_, &QFileSystemWatcher::directoryChanged, this, [this] {
    if (read_) refresh();
  });
  // A script saved is read again at once: its dialog and its place follow it. An editor
  // that saves by replacing the file leaves the watch on a file that's gone: it is watched anew.
  connect(watcher_, &QFileSystemWatcher::fileChanged, this, [this](const QString& path) {
    if (!read_ || !QFile::exists(path)) return;
    watcher_->addPath(path);
    const std::function<QTreeWidgetItem*(QTreeWidgetItem*)> find = [&](QTreeWidgetItem* item) -> QTreeWidgetItem* {
      if (item->data(0, kKindRole).toString() == QLatin1String("script") && item->data(0, kPathRole).toString() == path) return item;
      for (int i = 0; i < item->childCount(); ++i) {
        if (QTreeWidgetItem* found = find(item->child(i))) return found;
      }
      return nullptr;
    };
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
      if (QTreeWidgetItem* item = find(tree_->topLevelItem(i))) {
        pending_[host_.describe(path)] = item;
        return;
      }
    }
  });
  filtering_ = new RowsFilter(store_, filter_, tree_, [this](const TextFilter& f) { return show_matching(f); });
  connect(again, &QPushButton::clicked, this, &ScriptManagerPanel::refresh);
  connect(trust_, &QPushButton::clicked, this, &ScriptManagerPanel::trust_project);
  const auto run_item = [this](QTreeWidgetItem* item, bool debug = false) {
    if (item == nullptr) return;
    const QString kind = item->data(0, kKindRole).toString();
    if (kind == QLatin1String("script")) {
      run(item->data(0, kPathRole).toString(), std::nullopt, debug);
    } else if (kind == QLatin1String("ghidra")) {
      run_with_ghidra(item->data(0, kPathRole).toString());
    } else if (kind == QLatin1String("history")) {
      run(item->data(0, kPathRole).toString(), QJsonDocument::fromJson(item->data(0, kValuesRole).toString().toUtf8()).object(), debug);
    }
  };
  connect(tree_, &QTreeWidget::itemActivated, this, [run_item](QTreeWidgetItem* item, int) { run_item(item); });
  connect(run_, &QPushButton::clicked, this, [this, run_item] { run_item(tree_->currentItem()); });
  const auto edit_item = [this](QTreeWidgetItem* item) {
    const QString kind = item != nullptr ? item->data(0, kKindRole).toString() : QString();
    if (kind == QLatin1String("script") || kind == QLatin1String("history") || kind == QLatin1String("ghidra")) edit(item->data(0, kPathRole).toString());
  };
  connect(edit_button, &QPushButton::clicked, this, [this, edit_item] { edit_item(tree_->currentItem()); });
  connect(create, &QPushButton::clicked, this, [this] {
    FormDialog ask(this, QStringLiteral("new_script"), QSize(520, 0));
    ask.set_title(tr("New script"));
    ask.set_state(tr("In your scripts folder, open in the editor once it's made"));
    ask.set_icon("file-code");
    auto* name = new QLineEdit(&ask);
    name->setPlaceholderText(QStringLiteral("annotate_syscalls"));
    form_rows(ask.body())->addRow(tr("Name"), name);
    (void)field_suffix(name, QStringLiteral(".py"));
    auto* declared = new Switch(&ask);
    declared->setAccessibleName(tr("Declares its parameters"));
    ask.body()->addWidget(option_row(tr("Declares its parameters"), tr("With @gy.script: Run asks for them in a form"), declared, &ask));
    QPushButton* make = ask.set_accept(tr("Create"));
    const auto wake = [name, make] { make->setEnabled(!name->text().trimmed().isEmpty()); };
    connect(name, &QLineEdit::textChanged, &ask, wake);
    wake();
    QString path;
    ask.set_accept_check([name, declared, &path] {
      const auto made = ui::new_script(name->text().trimmed().toStdString(), declared->isChecked());
      if (made) path = qpath(*made);
      else set_field_problem(name, QString::fromStdString(made.error().message));
      return made.has_value();
    });
    if (ask.exec() == QDialog::Accepted) show_new(path);
  });
  tree_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(tree_, &QTreeWidget::customContextMenuRequested, this, [this, run_item, edit_item](const QPoint& at) {
    QTreeWidgetItem* item = tree_->itemAt(at);
    if (item == nullptr) return;
    const QString kind = item->data(0, kKindRole).toString();
    if (kind != QLatin1String("script") && kind != QLatin1String("history") && kind != QLatin1String("ghidra")) return;
    ItemMenu menu(this);
    menu.addAction(kind == QLatin1String("ghidra") ? tr("Run with Ghidra…") : tr("Run"), this, [item, run_item] { run_item(item); })->setEnabled(!item->isDisabled());
    if (kind != QLatin1String("ghidra")) {
      menu.addAction(tr("Debug"), this, [item, run_item] { run_item(item, true); })->setEnabled(!item->isDisabled());
    }
    menu.addAction(tr("Edit"), this, [item, edit_item] { edit_item(item); });
    menu.exec(tree_->viewport()->mapToGlobal(at));
  });
  connect(&host_, &ScriptHost::described, this, &ScriptManagerPanel::described_);
  // The line at the foot ends with the run it's about.
  connect(&host_, &ScriptHost::run_changed, this, &ScriptManagerPanel::run_changed);
  connect(&host_, &ScriptHost::run_output, this, [this](int id) { printed_ = printed_ || id == said_run_; });
  connect(&host_, &ScriptHost::run_shown, this, [this](int id) { printed_ = printed_ || id == said_run_; });
  connect(&window_.session(), &ProjectSession::opened, this, [this] {
    if (read_ || may_place()) refresh();  // a trusted project's scripts may ask for a menu
  });
  connect(&window_.session(), &ProjectSession::closed, this, [this] {
    if (read_) refresh();
  });
  load_history();
}

void ScriptManagerPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (!read_) refresh();
}

std::vector<ScriptManagerPanel::Folder> ScriptManagerPanel::folders() const {
  std::vector<Folder> out;
  out.push_back({tr("My scripts"), paths::user_config_dir() / "scripts", true, false});
  for (const std::string& dir : store_.get(keys::script_directories)) {
    const std::filesystem::path p = paths::expand_user(dir);
    out.push_back({qpath(p.filename().empty() ? p.parent_path().filename() : p.filename()), p, true, false});
  }
  out.push_back({tr("System"), paths::system_config_dir() / "scripts", true, false});
  if (const std::filesystem::path examples = example_scripts_dir(); !examples.empty()) out.push_back({tr("Examples"), examples, true, false});
  if (const project::Project* project = window_.session().project()) {
    const QString marker = qpath(window_.session().path());
    const settings::StringList trusted = store_.get(keys::trusted_projects);
    const bool is_trusted = std::ranges::find(trusted, marker.toStdString()) != trusted.end();
    out.push_back({tr("This project's"), project->locator().sidecar() / "scripts", is_trusted, true});
  }
  return out;
}

const ScriptManagerPanel::Folder* ScriptManagerPanel::folder_of(const QString& path) const {
  const std::string file = path.toStdString();
  const Folder* found = nullptr;
  for (const Folder& folder : folders_) {
    const std::string dir = folder.path.string() + "/";
    if (file.starts_with(dir) && (found == nullptr || dir.size() > found->path.string().size() + 1)) found = &folder;
  }
  return found;
}

QTreeWidgetItem* ScriptManagerPanel::folder_item(const Folder& folder) {
  auto* item = new QTreeWidgetItem(tree_, {folder.name});
  item->setData(0, kKindRole, QStringLiteral("folder"));
  item->setToolTip(0, qpath(folder.path));
  item->setFont(0, role_font(TextRole::Strong, item->font(0)));
  if (!folder.trusted) item->setText(2, tr("Not trusted: none of them runs"));
  item->setExpanded(true);
  return item;
}

void ScriptManagerPanel::refresh() {
  read_ = true;
  tree_->clear();
  pending_.clear();
  folders_ = folders();
  if (!watcher_->directories().isEmpty()) watcher_->removePaths(watcher_->directories());
  if (!watcher_->files().isEmpty()) watcher_->removePaths(watcher_->files());
  show_history();
  bool untrusted = false;
  for (const Folder& folder : folders_) {
    std::vector<std::filesystem::path> files;
    scripts_in(folder.path, 0, files);
    std::error_code ec;
    if (std::filesystem::is_directory(folder.path, ec)) watcher_->addPath(qpath(folder.path));
    if (files.empty() && folder.project) continue;  // a project with none of its own says nothing of it
    untrusted = untrusted || (folder.project && !folder.trusted);
    QTreeWidgetItem* root = folder_item(folder);
    if (files.empty()) {
      auto* none = new QTreeWidgetItem(root, {tr("(none yet)")});
      none->setData(0, kKindRole, QStringLiteral("none"));
      none->setDisabled(true);
    }
    for (const std::filesystem::path& file : files) {
      watcher_->addPath(qpath(file));
      auto* item = new QTreeWidgetItem(root, {qpath(file.filename())});
      item->setData(0, kKindRole, QStringLiteral("script"));
      item->setData(0, kPathRole, qpath(file));
      item->setToolTip(0, qpath(file));
      if (!folder.trusted) item->setDisabled(true);
      pending_[host_.describe(qpath(file))] = item;
    }
  }
  list_ghidra_scripts();
  banner_->setText(untrusted ? tr("This project's own scripts are listed, and none runs until you trust the project. Read them first: a script can do "
                                  "anything you can.")
                             : QString());
  banner_->setVisible(untrusted);
  trust_->setVisible(untrusted);
  tree_->setColumnHidden(1, true);  // until a script says it has a key
  filtering_->run();
  if (pending_.empty()) Q_EMIT refreshed();
}

void ScriptManagerPanel::list_ghidra_scripts() {
  // Ghidra's own scripts, run with Ghidra through the fallback: the user's Ghidra script
  // folders, then the install's, read-only, each under its @category.
  ghidra_.clear();
  std::vector<std::filesystem::path> dirs;
  for (const std::string& d : store_.get(keys::ghidra_script_directories)) dirs.push_back(paths::expand_user(d));
  std::optional<std::filesystem::path> install;
  if (store_.get(keys::ghidra_install_scripts)) {
    if (const auto discovery = ghidra_env::discover(store_); discovery.selected) install = discovery.selected->root;
  }
  QTreeWidgetItem* mine = nullptr;
  QTreeWidgetItem* theirs = nullptr;
  for (fallback::GhidraScript& s : fallback::find_ghidra_scripts(dirs, install)) {
    QTreeWidgetItem*& root = s.read_only ? theirs : mine;
    if (root == nullptr) {
      root = folder_item({s.read_only ? tr("Ghidra's own (run with Ghidra)") : tr("My Ghidra scripts (run with Ghidra)"), s.read_only ? *install / "Ghidra" : s.file.parent_path(), true,
                          false});
      root->setExpanded(!s.read_only);
    }
    QTreeWidgetItem* parent = root;
    for (const QString& part : QString::fromStdString(s.category).split(QLatin1Char('.'), Qt::SkipEmptyParts)) {
      QTreeWidgetItem* next = nullptr;
      for (int i = 0; i < parent->childCount() && next == nullptr; ++i) {
        if (parent->child(i)->data(0, kKindRole).toString() == QLatin1String("category") && parent->child(i)->text(0) == part) next = parent->child(i);
      }
      if (next == nullptr) {
        next = new QTreeWidgetItem(parent, {part});
        next->setData(0, kKindRole, QStringLiteral("category"));
      }
      parent = next;
    }
    const QString path = qpath(s.file);
    auto* item = new QTreeWidgetItem(parent, {QString::fromStdString(s.name), QString::fromStdString(s.keybinding), first_line(QString::fromStdString(s.description))});
    item->setData(0, kKindRole, QStringLiteral("ghidra"));
    item->setData(0, kPathRole, path);
    item->setToolTip(0, path + (s.kind == fallback::GhidraScript::Kind::Java ? tr(" (Java)") : tr(" (Python)")));
    ghidra_[path] = std::move(s);
  }
}

bool ScriptManagerPanel::run_with_ghidra(const QString& path) {
  const auto it = ghidra_.find(path);
  if (it == ghidra_.end()) {
    say_status(tr("%1 isn't one of the Ghidra scripts listed.").arg(path));
    return false;
  }
  return window_.run_ghidra_script(it->second);
}

const fallback::GhidraScript* ScriptManagerPanel::ghidra_script(const QString& path) const {
  const auto it = ghidra_.find(path);
  return it != ghidra_.end() ? &it->second : nullptr;
}

void ScriptManagerPanel::described_(int ticket, const QString& json) {
  const auto it = pending_.find(ticket);
  if (it == pending_.end()) return;
  QTreeWidgetItem* item = it->second;
  pending_.erase(it);
  const QJsonObject script = QJsonDocument::fromJson(json.toUtf8()).object();
  scripts_[item->data(0, kPathRole).toString()] = script;
  place(item, script);
  filtering_->run();
  if (pending_.empty()) Q_EMIT refreshed();
}

void ScriptManagerPanel::place(QTreeWidgetItem* item, const QJsonObject& script) {
  item->setText(0, script.value(QStringLiteral("title")).toString());
  item->setText(1, script.value(QStringLiteral("key")).toString());
  if (!item->text(1).isEmpty()) tree_->setColumnHidden(1, false);
  const QString error = script.value(QStringLiteral("error")).toString();
  // What it does, where that's more than its title said again.
  QString does = script.value(QStringLiteral("description")).toString();
  const auto plain = [](QString s) {
    while (s.endsWith(QLatin1Char('.')) || s.endsWith(QChar(0x2026))) s.chop(1);
    return s.simplified();
  };
  if (plain(first_line(does)).compare(plain(item->text(0)), Qt::CaseInsensitive) == 0) does = does.section(QLatin1Char('\n'), 1).trimmed();
  item->setText(2, error.isEmpty() ? first_line(does) : error);
  item->setToolTip(0, item->text(2).isEmpty() ? item->data(0, kPathRole).toString() : item->text(2) + QLatin1Char('\n') + item->data(0, kPathRole).toString());
  if (!error.isEmpty()) {
    if (const ThemeManager* tm = ThemeManager::instance()) item->setForeground(2, tm->color("ui.error"));
  }
  // Under its category's folders, made as they are needed; one read again moves to its new one,
  // and a category left empty goes.
  const QString category = script.value(QStringLiteral("category")).toString();
  QTreeWidgetItem* current = item->parent();
  if (current == nullptr) return;
  QTreeWidgetItem* folder = current;
  while (folder->parent() != nullptr && folder->data(0, kKindRole).toString() == QLatin1String("category")) folder = folder->parent();
  QTreeWidgetItem* target = folder;
  QStringList parts = category.split(QLatin1Char('/'), Qt::SkipEmptyParts);
  if (!parts.isEmpty() && parts.front().compare(folder->text(0), Qt::CaseInsensitive) == 0) parts.removeFirst();  // the folder says it
  for (const QString& part : std::as_const(parts)) {
    QTreeWidgetItem* next = nullptr;
    for (int i = 0; i < target->childCount(); ++i) {
      QTreeWidgetItem* child = target->child(i);
      if (child->data(0, kKindRole).toString() == QLatin1String("category") && child->text(0) == part) next = child;
    }
    if (next == nullptr) {
      next = new QTreeWidgetItem({part});
      next->setData(0, kKindRole, QStringLiteral("category"));
      // Categories before the scripts beside them.
      int at = 0;
      while (at < target->childCount() && target->child(at)->data(0, kKindRole).toString() == QLatin1String("category")) ++at;
      target->insertChild(at, next);
      next->setExpanded(true);
    }
    target = next;
  }
  if (target == current) return;  // where it is already
  current->removeChild(item);
  target->addChild(item);
  while (current != folder && current->childCount() == 0) {
    QTreeWidgetItem* above = current->parent();
    delete current;
    current = above;
  }
}

int ScriptManagerPanel::show_matching(const TextFilter& f) {
  // A script shows if its title, file or description matches; a folder if any of its do.
  int matching = 0;
  int shown_scripts = 0, scripts = 0;  // each once, wherever else it's among those run
  const std::function<bool(QTreeWidgetItem*)> visit = [&](QTreeWidgetItem* item) {
    const QString kind = item->data(0, kKindRole).toString();
    if (kind == QLatin1String("script") || kind == QLatin1String("history") || kind == QLatin1String("ghidra")) {
      const bool shown = f.matches(item->text(0)) || f.matches(item->text(2)) || f.matches(item->data(0, kPathRole).toString());
      item->setHidden(!shown);
      for (const int c : {0, 2}) item->setData(c, MatchRole, f.empty() ? QVariant() : QVariant::fromValue(f.spans(item->text(c))));
      if (shown) ++matching;
      if (kind != QLatin1String("history")) {
        ++scripts;
        if (shown) ++shown_scripts;
      }
      return shown;
    }
    bool any = false;
    for (int i = 0; i < item->childCount(); ++i) any = visit(item->child(i)) || any;
    item->setHidden(!f.empty() && !any);
    return any;
  };
  for (int i = 0; i < tree_->topLevelItemCount(); ++i) visit(tree_->topLevelItem(i));
  scripts == 0 ? footer_->clear() : footer_->set_count(shown_scripts, scripts, tr("scripts"), tr("script"));
  fit_columns();
  return matching;
}

void ScriptManagerPanel::fit_columns() {
  // The names whole, then what the scripts do in the rest; where that would be a word or two, the
  // names have it all, and what they do is in their tooltips.
  const int room = tree_->viewport()->width();
  const int names = static_cast<const QAbstractItemView*>(tree_)->sizeHintForColumn(0);
  const int key = tree_->isColumnHidden(1) ? 0 : tree_->columnWidth(1);
  const bool both = room - names - key >= 20 * tree_->fontMetrics().averageCharWidth();
  tree_->setColumnHidden(2, !both);
  tree_->setColumnWidth(0, both ? names : std::max(0, room - key));
}

bool ScriptManagerPanel::eventFilter(QObject* watched, QEvent* event) {
  if (watched == tree_->viewport() && event->type() == QEvent::Resize) fit_columns();
  return QWidget::eventFilter(watched, event);
}

void ScriptManagerPanel::run_changed(int id) {
  const ScriptRun* run = id == said_run_ ? host_.script_run(id) : nullptr;
  if (run == nullptr || run->active()) return;
  said_run_ = -1;
  const QString time = tr("%1 s").arg(static_cast<double>(run->elapsed_ms) / 1000.0, 0, 'f', 1);
  const QString said = run->state == ScriptRun::State::Succeeded  ? tr("%1: done in %2").arg(run->title, time)
                       : run->state == ScriptRun::State::Canceled ? tr("%1: stopped after %2").arg(run->title, time)
                                                                  : tr("%1: failed after %2").arg(run->title, time);
  const bool more = printed_ || !run->error.isEmpty();
  say_status(more ? QStringLiteral("%1 · <a href=\"output\">%2</a>").arg(said.toHtmlEscaped(), tr("Show output")) : said);
}

QStringList ScriptManagerPanel::listed() const {
  QStringList out;
  const std::function<void(const QTreeWidgetItem*, const QString&, const QString&)> walk = [&](const QTreeWidgetItem* item, const QString& folder,
                                                                                               const QString& category) {
    const QString kind = item->data(0, kKindRole).toString();
    if (kind == QLatin1String("script") || kind == QLatin1String("history")) {
      out << folder + QLatin1Char('|') + category + QLatin1Char('|') + item->text(0) + QLatin1Char('|') +
                 QString::fromStdString(std::filesystem::path(item->data(0, kPathRole).toString().toStdString()).filename().string());
      return;
    }
    const QString below = kind == QLatin1String("category") ? (category.isEmpty() ? item->text(0) : category + QLatin1Char('/') + item->text(0)) : category;
    for (int i = 0; i < item->childCount(); ++i) walk(item->child(i), kind == QLatin1String("folder") ? item->text(0) : folder, below);
  };
  for (int i = 0; i < tree_->topLevelItemCount(); ++i) walk(tree_->topLevelItem(i), {}, {});
  return out;
}

std::vector<ScriptManagerPanel::Entry> ScriptManagerPanel::entries() {
  if (!read_) refresh();
  std::vector<Entry> out;
  const std::function<void(const QTreeWidgetItem*, const QString&, const QString&)> walk = [&](const QTreeWidgetItem* item, const QString& folder,
                                                                                               const QString& category) {
    const QString kind = item->data(0, kKindRole).toString();
    if (kind == QLatin1String("script") || kind == QLatin1String("ghidra")) {
      Entry e;
      e.path = item->data(0, kPathRole).toString();
      e.title = item->text(0);
      e.key = item->text(1);
      e.description = item->text(2);
      e.folder = folder;
      e.category = category;
      e.ghidra = kind == QLatin1String("ghidra");
      if (e.ghidra) {
        if (const auto it = ghidra_.find(e.path); it != ghidra_.end()) e.read_only = it->second.read_only;
      } else if (const Folder* f = folder_of(e.path)) {
        e.trusted = f->trusted;
      }
      out.push_back(std::move(e));
      return;
    }
    if (kind == QLatin1String("history")) return;
    const QString below = kind == QLatin1String("category") ? (category.isEmpty() ? item->text(0) : category + QLatin1Char('/') + item->text(0)) : category;
    for (int i = 0; i < item->childCount(); ++i) walk(item->child(i), kind == QLatin1String("folder") ? item->text(0) : folder, below);
  };
  for (int i = 0; i < tree_->topLevelItemCount(); ++i) walk(tree_->topLevelItem(i), {}, {});
  // Those run most recently first.
  std::vector<QString> recent;
  for (const QJsonObject& h : history_) {
    const QString path = h.value(QStringLiteral("path")).toString();
    if (std::ranges::find(recent, path) == recent.end()) recent.push_back(path);
  }
  std::ranges::stable_sort(out, {}, [&](const Entry& e) {
    const auto it = std::ranges::find(recent, e.path);
    return it == recent.end() ? recent.size() : static_cast<std::size_t>(it - recent.begin());
  });
  return out;
}

bool ScriptManagerPanel::launch(const QString& path) {
  if (ghidra_.contains(path)) return run_with_ghidra(path);
  return run(path);
}

std::vector<ScriptManagerPanel::Placement> ScriptManagerPanel::placements() const {
  std::vector<Placement> out;
  const std::filesystem::path examples = example_scripts_dir();
  for (const auto& [path, script] : scripts_) {
    const Folder* folder = folder_of(path);
    if (folder == nullptr || !folder->trusted || (!examples.empty() && folder->path == examples)) continue;
    if (script.value(QStringLiteral("kind")).toString() != QLatin1String("script") || !script.value(QStringLiteral("error")).toString().isEmpty()) continue;
    Placement place{path, script.value(QStringLiteral("title")).toString(), script.value(QStringLiteral("menu")).toString(),
                    script.value(QStringLiteral("key")).toString(), script.value(QStringLiteral("toolbar")).toBool()};
    if (!place.menu.isEmpty() || !place.key.isEmpty() || place.toolbar) out.push_back(std::move(place));
  }
  return out;
}

bool ScriptManagerPanel::may_place() const {
  const std::filesystem::path examples = example_scripts_dir();
  for (const Folder& folder : folders()) {
    if (!folder.trusted || (!examples.empty() && folder.path == examples)) continue;
    std::vector<std::filesystem::path> files;
    scripts_in(folder.path, 0, files);
    for (const std::filesystem::path& file : files) {
      QFile f(qpath(file));
      if (!f.open(QIODevice::ReadOnly)) continue;
      const QByteArray text = f.read(1 << 20);
      if (text.contains("script") && (text.contains("menu=") || text.contains("key=") || text.contains("toolbar="))) return true;
    }
  }
  return false;
}

std::optional<QJsonObject> ScriptManagerPanel::described(const QString& path) const {
  const auto it = scripts_.find(path);
  return it != scripts_.end() ? std::optional(it->second) : std::nullopt;
}

void ScriptManagerPanel::say_status(const QString& text) {
  status_->setText(text);
  status_->setVisible(!text.isEmpty());
}

QString ScriptManagerPanel::status() const { return status_->text(); }

bool ScriptManagerPanel::run(const QString& path, std::optional<QJsonObject> values, bool debug) {
  const Folder* folder = folder_of(path);
  if (folder != nullptr && !folder->trusted) {
    say_status(tr("This project's scripts don't run until the project is trusted."));
    return false;
  }
  const auto script = described(path);
  if (!script) {
    say_status(tr("%1 hasn't been read yet.").arg(path));
    return false;
  }
  const QString title = script->value(QStringLiteral("title")).toString();
  const QString error = script->value(QStringLiteral("error")).toString();
  if (!error.isEmpty()) {
    say_status(tr("%1 can't run as it says: %2").arg(title, error));
    return false;
  }
  // Under debugpy: its launch.json first, where it's wanted.
  const auto debugged = [&]() -> std::optional<QString> {
    if (!debug) return std::nullopt;
    return debug_request(store_, path.toStdString());
  };
  const auto says_running = [this, debug, &title](int id) {
    said_run_ = id;
    printed_ = false;
    say_status((debug ? tr("Running %1 under the debugger…") : tr("Running %1…")).arg(title));
    run_changed(id);  // over already, it may be
  };
  if (script->value(QStringLiteral("kind")).toString() != QLatin1String("script")) {
    const int id = host_.run_script(path, title, std::nullopt, debugged());
    remember(path, title, {});
    says_running(id);
    return true;
  }
  const QJsonArray params = script->value(QStringLiteral("params")).toArray();
  const bool works_on_program = std::ranges::any_of(params, [](const QJsonValue& p) {
    const QString kind = p.toObject().value(QStringLiteral("kind")).toString();
    return kind == QLatin1String("program") || kind == QLatin1String("function") || kind == QLatin1String("address");
  });
  if (works_on_program && window_.current_document() == nullptr) {
    say_status(tr("%1 works on a program: open one first.").arg(title));
    return false;
  }
  if (!values) {
    const bool asks = std::ranges::any_of(params, [](const QJsonValue& p) { return p.toObject().value(QStringLiteral("kind")).toString() != QLatin1String("program"); });
    QJsonObject last;
    for (const QJsonObject& entry : history_) {
      if (entry.value(QStringLiteral("path")).toString() == path) {
        last = entry.value(QStringLiteral("values")).toObject();
        break;
      }
    }
    if (asks) {
      // Its dialog: once it is answered, the run is queued.
      auto* dialog = new ScriptParametersDialog(*script, last, &window_);
      dialog->setAttribute(Qt::WA_DeleteOnClose);
      connect(dialog, &QDialog::accepted, this, [this, path, dialog, debug] { run(path, dialog->values(), debug); });
      dialog->open();
      say_status(tr("%1: its parameters.").arg(title));
      return true;
    }
    values = QJsonObject{};
  }
  const int id = host_.run_script(path, title, QString::fromUtf8(QJsonDocument(*values).toJson(QJsonDocument::Compact)), debugged());
  remember(path, title, *values);
  says_running(id);
  return true;
}

bool ScriptManagerPanel::edit(const QString& path, int line) {
  if (auto opened = open_in_editor(store_, path.toStdString(), line); !opened) {
    say_status(QString::fromStdString(opened.error().message));
    return false;
  }
  say_status(tr("%1 is open in your editor.").arg(QString::fromStdString(std::filesystem::path(path.toStdString()).filename().string())));
  return true;
}

std::optional<QString> ScriptManagerPanel::new_script(const QString& name, bool declared) {
  auto made = ui::new_script(name.toStdString(), declared);
  if (!made) {
    say_status(QString::fromStdString(made.error().message));
    return std::nullopt;
  }
  const QString path = qpath(*made);
  show_new(path);
  return path;
}

void ScriptManagerPanel::show_new(const QString& path) {
  if (read_) refresh();
  edit(path);
}

void ScriptManagerPanel::trust_project() {
  const QString marker = qpath(window_.session().path());
  if (marker.isEmpty()) return;
  settings::StringList trusted = store_.get(keys::trusted_projects);
  if (std::ranges::find(trusted, marker.toStdString()) == trusted.end()) trusted.push_back(marker.toStdString());
  if (auto set = store_.set(keys::trusted_projects.name, trusted, settings::Scope::User); !set) {
    say_status(QString::fromStdString(set.error().message));
    return;
  }
  refresh();
}

std::filesystem::path ScriptManagerPanel::history_file() const { return paths::user_state_dir() / "script_history.json"; }

void ScriptManagerPanel::load_history() {
  history_.clear();
  QFile file(qpath(history_file()));
  if (!file.open(QIODevice::ReadOnly)) return;
  for (const QJsonValue& entry : QJsonDocument::fromJson(file.readAll()).array()) history_.push_back(entry.toObject());
}

void ScriptManagerPanel::save_history() const {
  std::error_code ec;
  std::filesystem::create_directories(history_file().parent_path(), ec);
  QSaveFile file(qpath(history_file()));
  if (!file.open(QIODevice::WriteOnly)) return;
  QJsonArray entries;
  for (const QJsonObject& entry : history_) entries.append(entry);
  file.write(QJsonDocument(entries).toJson());
  (void)file.commit();
}

bool ScriptManagerPanel::rerun_last() {
  if (history_.empty()) {
    say_status(tr("No script has run yet."));
    return false;
  }
  const QJsonObject last = history_.front();
  const QJsonObject values = last.value(QStringLiteral("values")).toObject();
  return run(last.value(QStringLiteral("path")).toString(), values.isEmpty() ? std::nullopt : std::optional(values));
}

void ScriptManagerPanel::remember(const QString& path, const QString& title, const QJsonObject& values) {
  std::erase_if(history_, [&](const QJsonObject& e) { return e.value(QStringLiteral("path")).toString() == path; });
  history_.insert(history_.begin(), QJsonObject{{QStringLiteral("path"), path},
                                                {QStringLiteral("title"), title},
                                                {QStringLiteral("values"), values},
                                                {QStringLiteral("time"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)}});
  const auto most = static_cast<std::size_t>(std::max<std::int64_t>(0, store_.get(keys::script_history_size)));
  if (history_.size() > most) history_.resize(most);
  save_history();
  // The recent runs, first in the tree, as they now are.
  for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
    if (tree_->topLevelItem(i)->data(0, kKindRole).toString() == QLatin1String("recent")) delete tree_->takeTopLevelItem(i);
  }
  show_history();
}

void ScriptManagerPanel::show_history() {
  if (history_.empty()) return;
  auto* recent = new QTreeWidgetItem({tr("Recently run")});
  recent->setData(0, kKindRole, QStringLiteral("recent"));
  recent->setFont(0, role_font(TextRole::Strong, recent->font(0)));
  tree_->insertTopLevelItem(0, recent);
  for (const QJsonObject& entry : history_) {
    const QJsonObject values = entry.value(QStringLiteral("values")).toObject();
    QStringList given;
    for (auto it = values.begin(); it != values.end(); ++it) given << it.key() + QLatin1Char('=') + it.value().toVariant().toString();
    auto* item = new QTreeWidgetItem(recent, {entry.value(QStringLiteral("title")).toString(), QString(), given.join(QStringLiteral(", "))});
    item->setData(0, kKindRole, QStringLiteral("history"));
    item->setData(0, kPathRole, entry.value(QStringLiteral("path")).toString());
    item->setData(0, kValuesRole, QString::fromUtf8(QJsonDocument(values).toJson(QJsonDocument::Compact)));
    item->setToolTip(0, entry.value(QStringLiteral("path")).toString());
  }
  recent->setExpanded(false);
}

}  // namespace geryon::ui
