#include "geryon/ui/extensions.hh"

#include <QJsonDocument>
#include <QMetaObject>
#include <QTimer>

#include <algorithm>
#include <string>
#include <system_error>

#include "geryon/base/paths.hh"
#include "geryon/project/project.hh"
#include "geryon/script/extension_paths.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/script_dialogs.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace fs = std::filesystem;

namespace {

/// A parameter the window gives, not a dialog: the program in front, and where its cursor is.
[[nodiscard]] bool from_window(const QJsonObject& param) {
  const QString kind = param.value(QStringLiteral("kind")).toString();
  return kind == QLatin1String("program") || kind == QLatin1String("function") || kind == QLatin1String("address");
}

/// The settings that say which extensions there are.
/// What a column's cells are kept by, for a row.
[[nodiscard]] QString row_key(const QString& address, const QString& name) { return address + QLatin1Char('\n') + name; }

[[nodiscard]] QString address_text(program::Address at) {
  return at.valid() ? QString::fromStdString(at.space->name) + QLatin1Char(':') + QString::number(at.offset, 16) : QString();
}

[[nodiscard]] bool says_which(const std::string& key) {
  return key == keys::extension_directories.name || key == keys::extensions_enabled.name || key == keys::extensions_disabled.name ||
         key == keys::trusted_projects.name;
}

}  // namespace

Extensions::Extensions(Workspace& workspace) : QObject(&workspace), workspace_(workspace) {
  // What they would be changes with the project and its trust, and with the settings.
  connect(&workspace_.session(), &ProjectSession::opened, this, &Extensions::load_if_changed);
  connect(&workspace_.session(), &ProjectSession::closed, this, &Extensions::load_if_changed);
  settings_ = workspace_.store().subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::any_of(changed, says_which)) QMetaObject::invokeMethod(this, &Extensions::load_if_changed, Qt::QueuedConnection);
    // Annotations shown or hidden: what was computed with the others goes.
    const auto annotations = [](const std::string& key) { return key == keys::annotations_enabled.name || key == keys::annotations_hidden.name; };
    if (std::ranges::any_of(changed, annotations)) {
      QMetaObject::invokeMethod(this, [this] {
        std::vector<QString> programs;
        for (const auto& [path, cells] : programs_) programs.push_back(path);
        for (const QString& path : programs) drop_cells(path);
      }, Qt::QueuedConnection);
    }
  });
  // At the start, once the windows are up.
  QTimer::singleShot(0, this, &Extensions::load_if_changed);
  delay_ = new QTimer(this);
  delay_->setSingleShot(true);
  connect(delay_, &QTimer::timeout, this, &Extensions::flush);
  cells_timer_ = new QTimer(this);
  cells_timer_->setSingleShot(true);
  cells_timer_->setInterval(0);  // what a paint asks for, together
  connect(cells_timer_, &QTimer::timeout, this, &Extensions::send_cells);
}

Extensions::~Extensions() = default;

std::vector<fs::path> Extensions::folders() const {
  const project::Project* project = workspace_.session().project();
  return script::extension_folders(workspace_.store(), project != nullptr ? workspace_.session().path() : fs::path(), project != nullptr ? project->locator().sidecar() : fs::path());
}

std::vector<fs::path> Extensions::found() const {
  const project::Project* project = workspace_.session().project();
  return script::extension_paths(workspace_.store(), project != nullptr ? workspace_.session().path() : fs::path(), project != nullptr ? project->locator().sidecar() : fs::path());
}

void Extensions::stop() {
  stopped_ = true;
  delay_->stop();
  cells_timer_->stop();
  waiting_.clear();
  hooked_.clear();
  pending_.reset();
  programs_.clear();
  batch_ = {};
}

void Extensions::reload() { import(found()); }

void Extensions::load_if_changed() {
  if (stopped_) return;
  std::vector<fs::path> paths = found();
  const std::vector<fs::path> before = pending_ ? *pending_ : imported_.value_or(std::vector<fs::path>{});
  if (paths == before && (imported_ || pending_ || paths.empty())) return;
  import(std::move(paths));
}

void Extensions::import(std::vector<fs::path> paths) {
  if (stopped_) return;
  if (loading_) {
    pending_ = std::move(paths);  // after the one under way
    return;
  }
  loading_ = true;
  imported_ = paths;
  ScriptHost& host = workspace_.scripts();
  connect(&host, &ScriptHost::extensions_loaded, this, &Extensions::take, Qt::SingleShotConnection);
  host.load_extensions(paths);
}

void Extensions::take(const QString& json, const QString& failure) {
  loading_ = false;
  if (stopped_) return;
  failure_ = failure;
  loaded_.clear();
  actions_.clear();
  hooked_.clear();
  columns_.clear();
  annotations_.clear();
  analyzers_.clear();
  const QJsonObject report = QJsonDocument::fromJson(json.toUtf8()).object();
  for (const QJsonValue& value : report.value(QStringLiteral("extensions")).toArray()) {
    const QJsonObject entry = value.toObject();
    ExtensionLoaded loaded;
    loaded.path = entry.value(QStringLiteral("path")).toString();
    loaded.module = entry.value(QStringLiteral("module")).toString();
    loaded.error = entry.value(QStringLiteral("error")).toString();
    const QJsonObject declared = entry.value(QStringLiteral("declared")).toObject();
    for (auto kind = declared.begin(); kind != declared.end(); ++kind) loaded.declared += static_cast<int>(kind->toArray().size());
    loaded_.push_back(std::move(loaded));
  }
  const QJsonObject points = report.value(QStringLiteral("points")).toObject();
  for (const QJsonValue& value : points.value(QStringLiteral("actions")).toArray()) {
    const QJsonObject entry = value.toObject();
    ExtensionAction action;
    action.id = entry.value(QStringLiteral("id")).toString();
    action.title = entry.value(QStringLiteral("title")).toString();
    action.description = entry.value(QStringLiteral("description")).toString();
    action.context = entry.value(QStringLiteral("context")).toString();
    action.menu = entry.value(QStringLiteral("menu")).toString();
    action.key = entry.value(QStringLiteral("key")).toString();
    action.path = entry.value(QStringLiteral("path")).toString();
    action.params = entry.value(QStringLiteral("params")).toArray();
    actions_.push_back(std::move(action));
  }
  for (const QJsonValue& value : points.value(QStringLiteral("hooks")).toArray()) hooked_.insert(value.toObject().value(QStringLiteral("event")).toString());
  for (const QJsonValue& value : points.value(QStringLiteral("columns")).toArray()) {
    const QJsonObject entry = value.toObject();
    columns_.push_back({entry.value(QStringLiteral("id")).toString(), entry.value(QStringLiteral("title")).toString(),
                        entry.value(QStringLiteral("table")).toString().toStdString(), entry.value(QStringLiteral("numeric")).toBool()});
  }
  for (const QJsonValue& value : points.value(QStringLiteral("annotations")).toArray()) {
    const QJsonObject entry = value.toObject();
    annotations_.push_back({entry.value(QStringLiteral("id")).toString(), entry.value(QStringLiteral("title")).toString(),
                            entry.value(QStringLiteral("where")).toString()});
  }
  for (const QJsonValue& value : points.value(QStringLiteral("analyzers")).toArray()) {
    const QJsonObject entry = value.toObject();
    analyzers_.push_back({entry.value(QStringLiteral("id")).toString(), entry.value(QStringLiteral("title")).toString(),
                          entry.value(QStringLiteral("description")).toString(), entry.value(QStringLiteral("kind")).toString(),
                          entry.value(QStringLiteral("priority")).toInt(10000), entry.value(QStringLiteral("default")).toBool(true)});
  }
  // Cells of the columns before are no one's now; a batch with Python is forgotten as it comes.
  programs_.clear();
  // What waited for hooks that are gone goes with them.
  std::erase_if(waiting_, [this](const QJsonObject& e) { return !hooked_.contains(e.value(QStringLiteral("event")).toString()); });
  Q_EMIT changed();
  if (pending_) {
    std::vector<fs::path> next = std::move(*pending_);
    pending_.reset();
    if (next != imported_) import(std::move(next));
  }
}

const ExtensionAction* Extensions::action(const QString& id) const {
  const auto it = std::ranges::find(actions_, id, &ExtensionAction::id);
  return it != actions_.end() ? &*it : nullptr;
}

std::optional<QString> Extensions::run(const QString& id, QWidget* parent) {
  if (stopped_) return tr("The application is closing.");
  const ExtensionAction* found = action(id);
  if (found == nullptr) return tr("No extension has an action %1: it was reloaded without it.").arg(id);
  const ExtensionAction action = *found;
  const MainWindow* window = workspace_.active_window();
  const std::shared_ptr<ProgramDocument> document = window != nullptr ? window->current_document() : nullptr;
  const bool works_on_program = std::ranges::any_of(action.params, [](const QJsonValue& p) { return from_window(p.toObject()); });
  if (works_on_program && (document == nullptr || !document->loaded())) return tr("%1 works on a program: open one first.").arg(action.title);

  // Where the cursor is now, not when the run gets its turn: a Function or an Address it takes.
  QJsonObject values;
  const ListingView* view = window != nullptr ? window->current_view() : nullptr;
  const program::Address cursor = view != nullptr ? view->cursor_address() : program::Address{};
  QJsonArray asked;
  for (const QJsonValue& value : action.params) {
    const QJsonObject param = value.toObject();
    const QString kind = param.value(QStringLiteral("kind")).toString();
    if ((kind == QLatin1String("function") || kind == QLatin1String("address")) && cursor.valid()) {
      values[param.value(QStringLiteral("name")).toString()] =
          QString::fromStdString(cursor.space->name) + QLatin1Char(':') + QString::number(cursor.offset, 16);
    }
    if (!from_window(param)) asked.append(param);
  }
  if (asked.isEmpty()) {
    queue(action, values);
    return std::nullopt;
  }
  // Its dialog asks the rest; once it is answered, the run is queued.
  const QJsonObject described{{QStringLiteral("title"), action.title}, {QStringLiteral("description"), action.description}, {QStringLiteral("params"), asked}};
  auto* dialog = new ScriptParametersDialog(described, last_values_[action.id], parent);
  dialog->setAttribute(Qt::WA_DeleteOnClose);
  connect(dialog, &QDialog::accepted, this, [this, action, values, dialog]() mutable {
    const QJsonObject given = dialog->values();
    last_values_[action.id] = given;
    for (auto it = given.begin(); it != given.end(); ++it) values[it.key()] = it.value();
    queue(action, values);
  });
  dialog->open();
  return std::nullopt;
}

void Extensions::watch(const std::shared_ptr<ProgramDocument>& document) {
  ProgramDocument* doc = document.get();
  const QString path = doc->path();
  const QJsonObject program{{QStringLiteral("program"), path}};
  connect(doc, &ProgramDocument::ready, this, [this, program] { fire(QStringLiteral("program.opened"), program); });
  connect(doc, &ProgramDocument::edited, this, [this, program, path] {
    fire(QStringLiteral("program.changed"), program, true);
    drop_cells(path);  // its columns are computed again, as they are shown
  });
  connect(doc, &ProgramDocument::cursor_told, this, [this, program](const void*, program::Address at) {
    if (!at.valid()) return;
    QJsonObject what = program;
    what[QStringLiteral("address")] = QString::fromStdString(at.space->name) + QLatin1Char(':') + QString::number(at.offset, 16);
    fire(QStringLiteral("location.changed"), what, true);
  });
  connect(doc, &ProgramDocument::analysis_finished, this, [this, program](const QString& error, bool canceled) {
    QJsonObject what = program;
    what[QStringLiteral("error")] = error.isEmpty() ? QJsonValue() : QJsonValue(error);
    what[QStringLiteral("canceled")] = canceled;
    what[QStringLiteral("cancelled")] = canceled;  // its first spelling, for hooks written then
    fire(QStringLiteral("analysis.done"), what);
  });
  connect(doc, &QObject::destroyed, this, [this, program, path] {
    fire(QStringLiteral("program.closed"), program);
    programs_.erase(path);
  });
}

const ExtensionCell* Extensions::cell(const std::shared_ptr<ProgramDocument>& document, const QString& column, program::Address at, const QString& name) {
  if (stopped_ || document == nullptr) return nullptr;
  ProgramCells& cells = programs_[document->path()];
  if (cells.generation == 0) cells.generation = ++generations_;
  cells.document = document;
  const QString address = address_text(at);
  const QString key = row_key(address, name);
  const std::map<QString, ExtensionCell>& computed = cells.cells[column];
  if (auto it = computed.find(key); it != computed.end()) return &it->second;
  if (cells.asked[column].insert(key).second) {
    cells.wanted[column].push_back(QJsonObject{{QStringLiteral("address"), address}, {QStringLiteral("name"), name}});
    if (!cells_timer_->isActive()) cells_timer_->start();
  }
  return nullptr;
}

bool Extensions::annotates(const QString& where) const {
  // Asked for each code unit laid out: none declared is known before the settings are asked.
  if (stopped_ || annotations_.empty() || !workspace_.store().get(keys::annotations_enabled)) return false;
  const settings::StringList hidden = workspace_.store().get(keys::annotations_hidden);
  return std::ranges::any_of(annotations_, [&](const ExtensionAnnotation& a) {
    return a.where == where && std::ranges::find(hidden, a.id.toStdString()) == hidden.end();
  });
}

const ExtensionCell* Extensions::listing_annotation(const std::shared_ptr<ProgramDocument>& document, program::Address at) {
  if (!annotates(QStringLiteral("listing"))) return nullptr;
  return cell(document, QStringLiteral("@listing"), at);
}

std::optional<std::vector<std::pair<QString, QString>>> Extensions::decompiler_annotations(const std::shared_ptr<ProgramDocument>& document,
                                                                                          program::Address entry, bool* failed) {
  if (!annotates(QStringLiteral("decompiler"))) return std::nullopt;
  const ExtensionCell* got = cell(document, QStringLiteral("@decompiler"), entry);
  if (got == nullptr) return std::nullopt;
  if (failed != nullptr) *failed = got->error;
  std::vector<std::pair<QString, QString>> out;
  for (const QJsonValue& pair : QJsonDocument::fromJson(got->text.toUtf8()).array()) {
    const QJsonArray two = pair.toArray();
    if (two.size() == 2) out.emplace_back(two[0].toString(), two[1].toString());
  }
  return out;
}

void Extensions::drop_cells(const QString& program) {
  const auto it = programs_.find(program);
  if (it == programs_.end()) return;
  it->second.generation = ++generations_;
  it->second.cells.clear();
  it->second.wanted.clear();
  it->second.asked.clear();
  Q_EMIT cells_ready(program, {});
}

void Extensions::send_cells() {
  if (stopped_ || batch_.ticket != 0) return;
  const auto most = static_cast<std::size_t>(std::max<std::int64_t>(1, workspace_.store().get(keys::column_batch_size)));
  for (auto& [path, cells] : programs_) {
    const std::shared_ptr<ProgramDocument> document = cells.document.lock();
    for (auto& [column, rows] : cells.wanted) {
      if (rows.empty()) continue;
      if (document == nullptr || document->script_program() == nullptr) {
        rows.clear();
        continue;
      }
      const std::size_t n = std::min(rows.size(), most);
      QJsonArray sent;
      batch_ = {0, path, column, cells.generation, {}};
      for (std::size_t i = 0; i < n; ++i) {
        batch_.rows.push_back(row_key(rows[i].value(QStringLiteral("address")).toString(), rows[i].value(QStringLiteral("name")).toString()));
        sent.append(rows[i]);
      }
      rows.erase(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(n));
      ScriptHost& host = workspace_.scripts();
      static_cast<void>(connect(&host, &ScriptHost::cells_computed, this, &Extensions::take_cells, Qt::UniqueConnection));
      QJsonObject request{{QStringLiteral("column"), column}, {QStringLiteral("rows"), sent}};
      if (column.startsWith(QLatin1Char('@'))) {
        QJsonArray hidden;
        for (const std::string& id : workspace_.store().get(keys::annotations_hidden)) hidden.append(QString::fromStdString(id));
        request[QStringLiteral("hidden")] = hidden;
      }
      batch_.ticket = host.compute_cells(document->script_program(), QString::fromUtf8(QJsonDocument(request).toJson(QJsonDocument::Compact)));
      return;
    }
  }
}

void Extensions::take_cells(int ticket, const QString& json, const QString& failure) {
  if (ticket != batch_.ticket || ticket == 0) return;
  const Batch done = std::exchange(batch_, Batch{});
  const auto it = programs_.find(done.program);
  if (!stopped_ && it != programs_.end() && it->second.generation == done.generation) {
    std::map<QString, ExtensionCell>& cells = it->second.cells[done.column];
    const QJsonArray computed = QJsonDocument::fromJson(json.toUtf8()).array();
    for (std::size_t i = 0; i < done.rows.size(); ++i) {
      ExtensionCell cell;
      const QJsonObject one = i < static_cast<std::size_t>(computed.size()) ? computed[static_cast<qsizetype>(i)].toObject() : QJsonObject{};
      if (!failure.isEmpty() || one.isEmpty()) {
        cell.text = failure.isEmpty() ? tr("no cell") : failure;
        cell.error = true;
      } else {
        cell.text = one.value(QStringLiteral("text")).toString();
        if (one.contains(QStringLiteral("number"))) cell.number = one.value(QStringLiteral("number")).toDouble();
        cell.error = one.value(QStringLiteral("error")).toBool();
      }
      cells[done.rows[i]] = std::move(cell);
    }
    Q_EMIT cells_ready(done.program, done.column);
  }
  if (!stopped_) cells_timer_->start();  // the next batch
}

void Extensions::fire(const QString& event, QJsonObject what, bool coalesce) {
  if (stopped_ || !hooked_.contains(event)) return;  // nothing to call: Python isn't asked
  what[QStringLiteral("event")] = event;
  if (coalesce) {
    const QJsonValue program = what.value(QStringLiteral("program"));
    std::erase_if(waiting_, [&](const QJsonObject& e) { return e.value(QStringLiteral("event")).toString() == event && e.value(QStringLiteral("program")) == program; });
  }
  waiting_.push_back(std::move(what));
  // A run waits for its next; anything else goes at once, after what waited before it.
  if (coalesce) {
    delay_->start(static_cast<int>(workspace_.store().get(keys::hooks_delay).count()));
  } else if (!delay_->isActive()) {
    flush();
  }
}

void Extensions::flush() {
  if (stopped_ || firing_ || waiting_.empty() || delay_->isActive()) return;
  QJsonArray batch;
  for (QJsonObject& e : waiting_) batch.append(std::move(e));
  waiting_.clear();
  firing_ = true;
  ScriptHost& host = workspace_.scripts();
  connect(&host, &ScriptHost::hooks_fired, this, [this] {
    firing_ = false;
    flush();
  }, Qt::SingleShotConnection);
  host.fire_hooks(QString::fromUtf8(QJsonDocument(batch).toJson(QJsonDocument::Compact)));
}

void Extensions::queue(const ExtensionAction& action, QJsonObject values) {
  workspace_.scripts().run_action(action.id, action.title, action.path, QString::fromUtf8(QJsonDocument(values).toJson(QJsonDocument::Compact)));
}

}  // namespace geryon::ui
