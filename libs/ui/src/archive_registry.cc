#include "geryon/ui/archive_registry.hh"

#include <QVBoxLayout>
#include <QPushButton>
#include <QCheckBox>
#include <QApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QSaveFile>
#include <algorithm>
#include <memory>
#include <thread>

#include "geryon/base/paths.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/packed.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace fs = std::filesystem;

namespace {

QJsonObject to_json(const ArchiveRegistry::Place& place) {
  return {{place.project ? QStringLiteral("project") : QStringLiteral("file"), QString::fromStdString(place.path)}};
}

std::optional<ArchiveRegistry::Place> from_json(const QJsonValue& value) {
  const QJsonObject o = value.toObject();
  if (o.contains(QStringLiteral("project"))) return ArchiveRegistry::Place{true, o.value(QStringLiteral("project")).toString().toStdString()};
  if (o.contains(QStringLiteral("file"))) return ArchiveRegistry::Place{false, o.value(QStringLiteral("file")).toString().toStdString()};
  return std::nullopt;
}

}  // namespace

QString ArchiveRegistry::Place::name() const {
  if (project) return QString::fromStdString(path.substr(path.rfind('/') + 1));
  return QString::fromStdString(fs::path(path).stem().string());
}

ArchiveRegistry::ArchiveRegistry(settings::Store& store, ProjectSession& session, QObject* parent)
    : QObject(parent), store_(store), session_(session) {}

ArchiveRegistry::~ArchiveRegistry() = default;

ArchiveDocument* ArchiveRegistry::find(const Place& place) const {
  for (ArchiveDocument* a : archives_) {
    if (place_of(*a) == place) return a;
  }
  return nullptr;
}

ArchiveRegistry::Place ArchiveRegistry::place_of(const ArchiveDocument& archive) {
  if (archive.kind() == ArchiveDocument::Kind::Project) return {true, archive.project_path()};
  return {false, archive.file().string()};
}

void ArchiveRegistry::forget_missing(const Place& place) {
  std::erase_if(missing_, [&](const Missing& m) { return m.place == place; });
  save_state();
  Q_EMIT changed();
}

void ArchiveRegistry::clear_recent() {
  recent_.clear();
  save_state();
  Q_EMIT changed();
}

void ArchiveRegistry::forget_recent(const Place& place) {
  std::erase(recent_, place);
  save_state();
  Q_EMIT changed();
}

Result<std::string> ArchiveRegistry::copy_to_project(const std::filesystem::path& file, const std::string& folder, const std::string& name) {
  project::Project* project = session_.writable_project();
  if (project == nullptr) return fail(Errc::PermissionDenied, "no project is open for writing");
  if (!session_.files_held().isEmpty()) return fail(Errc::Locked, session_.files_held().toStdString());  // being archived
  const compat::Profile* p = profile();
  if (p == nullptr) return fail(Errc::NotFound, "no Ghidra install with a compatibility profile is selected");
  auto saved = importer::import_archive(*project, file, folder, *p, db::store_options(store_), name);
  if (!saved) return std::unexpected(saved.error());
  session_.touched();
  return saved->path;
}

const compat::Profile* ArchiveRegistry::profile() const {
  // The selected install's release; archives need no install, so without one the newest Geryon
  // knows.
  const auto discovery = ghidra_env::discover(store_);
  if (discovery.selected && discovery.selected->profile != nullptr) return discovery.selected->profile;
  return &compat::newest_profile();
}

fs::path ArchiveRegistry::install_root() const {
  const auto discovery = ghidra_env::discover(store_);
  return discovery.selected ? discovery.selected->root : fs::path();
}

std::vector<fs::path> ArchiveRegistry::standard_archives() const {
  // The release's typeinfo folders (Ghidra/<area>/<module>/data/typeinfo), as Open Ghidra Data
  // Types lists them.
  std::vector<fs::path> out;
  const fs::path root = install_root();
  if (root.empty()) return out;
  std::error_code ec;
  for (fs::recursive_directory_iterator it(root / "Ghidra", fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) {
    if (it.depth() > 8) it.disable_recursion_pending();
    const fs::path& p = it->path();
    if (it->is_regular_file(ec) && p.extension() == ".gdt" && p.string().find("/data/typeinfo/") != std::string::npos) out.push_back(p);
  }
  std::ranges::sort(out);
  return out;
}

std::vector<fs::path> ArchiveRegistry::search_paths() const {
  std::vector<fs::path> out;
  for (const std::string& p : store_.get(keys::data_types_archive_paths, session_.context())) {
    if (!p.empty()) out.emplace_back(p);
  }
  if (const fs::path root = install_root(); !root.empty()) {
    std::error_code ec;
    for (const fs::path& area : {root / "Ghidra/Features", root / "Ghidra/Processors", root / "Ghidra/Configurations"}) {
      for (fs::directory_iterator it(area, ec), end; !ec && it != end; it.increment(ec)) {
        if (fs::is_directory(it->path() / "data/typeinfo", ec)) out.push_back(it->path() / "data/typeinfo");
      }
    }
  }
  return out;
}

std::optional<fs::path> ArchiveRegistry::find_by_name(const std::string& name) const {
  const std::string wanted = name + ".gdt";
  for (const fs::path& dir : search_paths()) {
    std::error_code ec;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) {
      if (it.depth() > 6) it.disable_recursion_pending();
      if (it->path().filename() == wanted && it->is_regular_file(ec)) return it->path();
    }
  }
  return std::nullopt;
}

std::vector<std::string> ArchiveRegistry::project_archives() const {
  std::vector<std::string> out;
  const project::Project* project = session_.project();
  if (project == nullptr) return out;
  const std::function<void(const std::string&, int)> walk = [&](const std::string& folder, int depth) {
    if (depth > 64) return;
    if (auto files = project->files(folder)) {
      for (const project::FileEntry& f : *files) {
        if (f.item.content_type == "Archive" && !f.link) out.push_back(f.path);
      }
    }
    if (auto folders = project->folders(folder)) {
      for (const std::string& sub : *folders) walk(folder == "/" ? "/" + sub : folder + "/" + sub, depth + 1);
    }
  };
  walk("/", 0);
  return out;
}

void ArchiveRegistry::open_referenced(const QString& program, const program::DataTypeManager& types) {
  if (!store_.get(keys::data_types_open_referenced, session_.context())) return;
  if (std::ranges::find(referenced_done_, program) != referenced_done_.end()) return;
  referenced_done_.push_back(program);
  // DataTypeManagerHandler: each source archive but the program's own and the built-ins.
  for (const auto& [key, record] : types.source_archives()) {
    const bool file = record.type == 1, project = record.type == 2;  // ArchiveType FILE, PROJECT
    if (key == 0 || (!file && !project) || record.id == types.universal_id()) continue;
    if (std::ranges::any_of(archives_, [&](ArchiveDocument* a) { return a->types().universal_id() == record.id; })) continue;
    const std::optional<Place> place = place_for(record);
    const Place where = place.value_or(Place{project, project ? "/" + record.name : record.name + ".gdt"});
    if (!place) {
      if (std::ranges::none_of(missing_, [&](const Missing& m) { return m.place == where; })) {
        missing_.push_back({where, tr("%1 takes types from it, and it isn't on the archive paths").arg(program), true});
        Q_EMIT changed();
      }
      continue;
    }
    open(where, [this, where, program](Result<ArchiveDocument*> r) {
      if (r) return;
      std::erase_if(missing_, [&](const Missing& m) { return m.place == where; });
      missing_.push_back({where, QString::fromStdString(r.error().message), true});
      Q_EMIT changed();
    });
  }
}

std::optional<ArchiveRegistry::Place> ArchiveRegistry::place_for(const program::SourceArchiveRecord& record) const {
  // DataTypeManagerHandler.openArchive by the record: a file archive by name, a project's by name.
  if (record.type == 1) {
    if (auto found = find_by_name(record.name)) return Place{false, found->string()};
    return std::nullopt;
  }
  if (record.type == 2) {
    std::optional<Place> place;
    for (const std::string& path : project_archives()) {
      if (path.substr(path.rfind('/') + 1) == record.name) place = Place{true, path};
    }
    return place;
  }
  return std::nullopt;
}

void ArchiveRegistry::open(const Place& place, Done done) {
  if (ArchiveDocument* open = find(place)) {
    if (done) done(open);
    return;
  }
  for (auto& [p, dones] : waiting_) {
    if (p == place) {
      if (done) dones.push_back(std::move(done));
      return;
    }
  }
  const compat::Profile* p = profile();
  if (p == nullptr) {
    if (done) done(fail(Errc::NotFound, "no Ghidra install with a compatibility profile is selected; archives are read with its"));
    return;
  }
  const db::UnpackOptions unpack = db::unpack_options(store_);
  const db::StoreOptions options = db::store_options(store_);
  std::function<Result<std::shared_ptr<ArchiveDocument::Loaded>>()> work;
  if (place.project) {
    if (!session_.is_open()) {
      if (done) done(fail(Errc::NotFound, "no project is open"));
      return;
    }
    auto item = ArchiveDocument::locate(*session_.project(), place.path);
    if (!item) {
      if (done) done(std::unexpected(item.error()));
      return;
    }
    work = [item = *item, p, unpack, options] { return ArchiveDocument::load_project(item, *p, unpack, options); };
  } else {
    work = [file = fs::path(place.path), p, unpack] { return ArchiveDocument::load_file(file, false, *p, unpack); };
  }
  waiting_.push_back({place, {}});
  if (done) waiting_.back().second.push_back(std::move(done));
  QPointer<ArchiveRegistry> self(this);
  std::thread([self, work = std::move(work), place] {
    auto loaded = std::make_shared<Result<std::shared_ptr<ArchiveDocument::Loaded>>>(work());
    QMetaObject::invokeMethod(
        qApp, [self, loaded, place] {
          if (!self) return;
          if (!*loaded) return self->finish_open(place, std::unexpected(loaded->error()));
          auto* archive = new ArchiveDocument(**loaded, self);
          self->finish_open(place, archive);
        },
        Qt::QueuedConnection);
  }).detach();
}

void ArchiveRegistry::finish_open(const Place& place, Result<ArchiveDocument*> result) {
  std::vector<Done> dones;
  for (auto it = waiting_.begin(); it != waiting_.end(); ++it) {
    if (it->first == place) {
      dones = std::move(it->second);
      waiting_.erase(it);
      break;
    }
  }
  if (result) {
    adopt(*result);
    std::erase_if(missing_, [&](const Missing& m) { return m.place == place; });
    remember(place);
  } else if (restoring_ || std::ranges::any_of(missing_, [&](const Missing& m) { return m.place == place; })) {
    // One remembered as open that can't be opened again stays, as missing.
    std::erase_if(missing_, [&](const Missing& m) { return m.place == place; });
    missing_.push_back({place, QString::fromStdString(result.error().message)});
  }
  if (waiting_.empty()) restoring_ = false;
  save_state();
  Q_EMIT changed();
  for (Done& d : dones) d(result);
}

void ArchiveRegistry::adopt(ArchiveDocument* archive) {
  archive->setParent(this);
  // A project archive isn't saved while its project's files are being archived.
  archive->set_write_gate([session = &session_] { return session->files_held(); });
  archives_.push_back(archive);
  Q_EMIT added(archive);
}

void ArchiveRegistry::remember(const Place& place) {
  std::erase(recent_, place);
  recent_.insert(recent_.begin(), place);
  const auto keep = static_cast<std::size_t>(std::max<std::int64_t>(store_.get(keys::data_types_recent_count), 0));
  if (recent_.size() > keep) recent_.resize(keep);
}

Result<ArchiveDocument*> ArchiveRegistry::create(const Place& place, const std::optional<edit::ArchiveArchitecture>& architecture) {
  const compat::Profile* p = profile();
  if (p == nullptr) return fail(Errc::NotFound, "no Ghidra install with a compatibility profile is selected");
  const db::UnpackOptions unpack = db::unpack_options(store_);
  Result<std::shared_ptr<ArchiveDocument::Loaded>> loaded = fail(Errc::Internal, "");
  if (place.project) {
    project::Project* project = session_.writable_project();
    if (project == nullptr) return fail(Errc::PermissionDenied, "the project can't be changed");
    if (!session_.files_held().isEmpty()) return fail(Errc::Locked, session_.files_held().toStdString());  // being archived
    loaded = ArchiveDocument::create_project(*project, place.path, architecture, *p, unpack, db::store_options(store_));
    session_.touched();
  } else {
    loaded = ArchiveDocument::create_file(place.path, architecture, *p, unpack);
  }
  if (!loaded) return std::unexpected(loaded.error());
  auto* archive = new ArchiveDocument(*loaded, this);
  adopt(archive);
  remember(place_of(*archive));
  save_state();
  Q_EMIT changed();
  return archive;
}

void ArchiveRegistry::close(ArchiveDocument* archive) {
  const auto it = std::ranges::find(archives_, archive);
  if (it == archives_.end()) return;
  Q_EMIT removing(archive);
  archives_.erase(it);
  archive->deleteLater();
  save_state();
  Q_EMIT changed();
}

void ArchiveRegistry::close_all() {
  while (!archives_.empty()) {
    ArchiveDocument* archive = archives_.back();
    Q_EMIT removing(archive);
    archives_.pop_back();
    archive->deleteLater();
  }
  missing_.clear();
  recent_.clear();
  referenced_done_.clear();
  Q_EMIT changed();
}

bool ArchiveRegistry::confirm_close(QWidget* parent, std::vector<ArchiveDocument*> closing) {
  if (closing.empty()) closing = archives_;
  std::vector<ArchiveDocument*> unsaved;
  for (ArchiveDocument* archive : closing) {
    if (archive->unsaved()) unsaved.push_back(archive);
  }
  if (unsaved.empty()) return true;
  // One question for them all, however many: a tick each, to be saved or let go.
  std::vector<bool> saving(unsaved.size(), true);
  std::vector<QCheckBox*> ticks;
  Ask a;
  if (unsaved.size() == 1) {
    a.title = tr("Save changes to %1?").arg(unsaved.front()->name());
    a.body = tr("Closing it without saving loses the changes made since it was last saved.");
    a.accept = tr("Save");
  } else {
    auto* list = new QWidget;
    auto* column = new QVBoxLayout(list);
    column->setContentsMargins(0, 0, 0, 0);
    for (const ArchiveDocument* archive : unsaved) {
      auto* tick = new QCheckBox(archive->name(), list);
      tick->setChecked(true);
      tick->setToolTip(archive->location());
      column->addWidget(tick);
      ticks.push_back(tick);
    }
    a.title = tr("Save changes to %1 archives?").arg(unsaved.size());
    a.body = tr("The ticked ones are saved; the rest close without their changes.");
    a.content = list;
    a.accept = tr("Save %1 and close").arg(unsaved.size());
    a.width = AskWidth::Medium;
    // The button says how many are saved, and waits while none is ticked.
    a.wire = [&saving, &ticks](QPushButton* accept) {
      for (std::size_t i = 0; i < ticks.size(); ++i) {
        QObject::connect(ticks[i], &QCheckBox::toggled, ticks[i], [&saving, i, accept](bool on) {
          saving[i] = on;
          if (accept == nullptr) return;
          const auto n = std::ranges::count(saving, true);
          accept->setText(n > 0 ? tr("Save %1 and close").arg(n) : tr("Save and close"));
          accept->setEnabled(n > 0);
        });
      }
    };
  }
  a.lose = tr("Don't save");
  const Answered answered = ask(parent, a);
  if (answered.answer == Answer::Cancel) return false;
  if (answered.answer == Answer::Lose) return true;
  for (std::size_t i = 0; i < unsaved.size(); ++i) {
    if (!saving[i]) continue;
    ArchiveDocument* archive = unsaved[i];
    // A save that fails: tried again, left unsaved, or the close stopped.
    while (true) {
      auto saved = archive->save();
      if (saved) break;
      Ask failed;
      failed.kind = AskKind::Error;
      failed.title = tr("Couldn't save %1").arg(archive->name());
      failed.body = tr("Closing it without saving loses the changes made since it was last saved.");
      failed.details = QString::fromStdString(saved.error().message);
      failed.accept = tr("Retry");
      failed.lose = tr("Don't save");
      failed.width = AskWidth::Medium;
      const Answered retry = ask(parent, failed);
      if (retry.answer == Answer::Cancel) return false;
      if (retry.answer == Answer::Lose) break;
    }
  }
  return true;
}

fs::path ArchiveRegistry::state_file() const {
  if (session_.is_open() && !session_.is_archive()) return session_.project()->locator().sidecar() / "ui" / "data_types.json";
  return paths::user_state_dir() / "data_types.json";
}

void ArchiveRegistry::save_state() const {
  if (restoring_) return;  // what's being opened again isn't the state yet
  QJsonArray open, recent, missing;
  for (const ArchiveDocument* a : archives_) open.append(to_json(place_of(*a)));
  for (const Missing& m : missing_) {
    if (!m.referenced) missing.append(to_json(m.place));
  }
  for (const Place& p : recent_) recent.append(to_json(p));
  const QJsonObject root{{QStringLiteral("version"), 1}, {QStringLiteral("open"), open}, {QStringLiteral("missing"), missing}, {QStringLiteral("recent"), recent}};
  const fs::path file = state_file();
  std::error_code ec;
  fs::create_directories(file.parent_path(), ec);
  QSaveFile out(QString::fromStdString(file.string()));
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(root).toJson());
  (void)out.commit();
}

void ArchiveRegistry::restore_state() {
  QFile in(QString::fromStdString(state_file().string()));
  if (!in.open(QIODevice::ReadOnly)) return;
  const QJsonObject root = QJsonDocument::fromJson(in.readAll()).object();
  recent_.clear();
  for (const QJsonValue& v : root.value(QStringLiteral("recent")).toArray()) {
    if (auto p = from_json(v)) recent_.push_back(*p);
  }
  std::vector<Place> places;
  for (const char* key : {"open", "missing"}) {
    for (const QJsonValue& v : root.value(QLatin1String(key)).toArray()) {
      if (auto p = from_json(v); p && std::ranges::find(places, *p) == places.end()) places.push_back(*p);
    }
  }
  Q_EMIT changed();
  if (places.empty()) return;
  restoring_ = true;
  for (const Place& p : places) open(p);
  if (waiting_.empty()) restoring_ = false;
}

}  // namespace geryon::ui
