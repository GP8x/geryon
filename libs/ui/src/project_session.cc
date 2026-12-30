#include "geryon/ui/project_session.hh"

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/files.hh"

namespace geryon::ui {

ProjectSession::ProjectSession(settings::Store& store, QObject* parent) : QObject(parent), store_(store) {}

ProjectSession::~ProjectSession() = default;

QString ProjectSession::name() const {
  if (archive_ != nullptr) return QString::fromStdString(path_.filename().string());
  return project_ != nullptr ? QString::fromStdString(project_->locator().name) : QString();
}

Result<void> ProjectSession::open(const std::filesystem::path& path, const ConfirmLocked& confirm_locked,
                                  const ConfirmRebuild& confirm_rebuild) {
  const std::uint64_t max_archive = static_cast<std::uint64_t>(store_.get(project::keys::max_archive_size)) << 20;
  std::error_code ec;
  if (std::filesystem::is_regular_file(path, ec) && project::is_archive(path)) {
    // Browsed read-only in place, unpacked under the cache directory.
    auto view = project::ArchiveView::open(path, paths::user_cache_dir() / "archives", max_archive);
    if (!view) return std::unexpected(view.error());
    close();
    archive_ = std::move(*view);
    project_ = &archive_->project();
    path_ = path;
    read_only_reason_ = tr("A project archive, browsed in place. Restore it to work on it.");
    Q_EMIT opened();
    return {};
  }
  auto locator = project::Locator::from_path(path);
  if (!locator) return std::unexpected(locator.error());
  // Writable when Geryon can take the lock and write the layout; read-only otherwise.
  auto w = project::Project::open_for_write(*locator);
  if (!w && w.error().code == Errc::Parse && confirm_rebuild) {
    // A damaged index: Ghidra rebuilds it when it opens the project for writing; ask first.
    if (!confirm_rebuild(w.error().message)) return fail(Errc::PermissionDenied, "canceled");
    auto problems = project::Project::rebuild_damaged_indexes(*locator);
    if (!problems) return std::unexpected(problems.error());
    w = project::Project::open_for_write(*locator);
  }
  if (w) {
    const project::LocalFileSystem* idata = (*w)->file_system("idata");
    if (idata != nullptr && idata->kind() == project::FsKind::IndexedV1) {
      adopt(std::move(*w), locator->marker(), {});
      return {};
    }
    w->reset();  // let go of the lock: an older layout Geryon only reads
    auto p = project::Project::open(*locator);
    if (!p) return std::unexpected(p.error());
    adopt(std::move(*p), locator->marker(),
          tr("This project uses an older Ghidra storage layout, which Geryon only reads. Opening it once in "
             "Ghidra upgrades it."));
    return {};
  }
  if (w.error().code == Errc::PermissionDenied) {
    auto p = project::Project::open(*locator);
    if (!p) return std::unexpected(p.error());
    adopt(std::move(*p), locator->marker(), QString::fromStdString(w.error().message + "; it opens read-only."));
    return {};
  }
  if (w.error().code != Errc::Locked) return std::unexpected(w.error());
  // Ghidra has it open.
  auto p = project::Project::open(*locator);
  if (!p) return std::unexpected(p.error());
  const std::string policy = store_.get(project::keys::locked_open);
  const std::string lock = w.error().message;
  if (policy == "refuse") return fail(Errc::Locked, lock + " (project.locked_open = refuse)");
  if (policy == "offer" && confirm_locked && !confirm_locked(lock)) return fail(Errc::PermissionDenied, "canceled");
  adopt(std::move(*p), locator->marker(),
        tr("Ghidra has this project open; this is a read-only snapshot (%1).").arg(QString::fromStdString(lock)));
  return {};
}

Result<void> ProjectSession::create(const std::filesystem::path& dir, const std::string& name) {
  auto p = project::Project::create({dir, name});
  if (!p) return std::unexpected(p.error());
  const std::filesystem::path marker = (*p)->locator().marker();
  adopt(std::move(*p), marker, {});
  return {};
}

Result<void> ProjectSession::relocate(const std::filesystem::path& dir, const std::string& name) {
  if (project_ == nullptr || archive_ != nullptr) return fail(Errc::InvalidArgument, "no project open to move");
  if (!held_.isEmpty()) return fail(Errc::Locked, held_.toStdString());
  const project::Locator from = project_->locator();
  close();
  auto moved = project::Project::relocate(from, {dir, name});
  const project::Locator now = moved ? project::Locator{dir, name} : from;
  if (auto r = open(now.marker(), {}); !r) return r;
  return moved;
}

Result<void> ProjectSession::hand_over(const QString& why) {
  if (project_ == nullptr || archive_ != nullptr) return fail(Errc::InvalidArgument, "no project open");
  const project::Locator locator = project_->locator();
  const std::filesystem::path marker = path_;
  owned_.reset();  // releases the lock
  project_ = nullptr;
  writable_ = nullptr;
  auto p = project::Project::open(locator);
  if (!p) {
    Q_EMIT closed();
    return std::unexpected(p.error());
  }
  adopt(std::move(*p), marker, why);
  return {};
}

bool ProjectSession::holds(const project::Locator& project) const {
  if (project_ == nullptr || archive_ != nullptr) return false;
  std::error_code ec;
  return std::filesystem::equivalent(project_->locator().rep(), project.rep(), ec);
}

Result<void> ProjectSession::take_back() {
  if (project_ == nullptr || archive_ != nullptr) return fail(Errc::InvalidArgument, "no project open");
  const std::filesystem::path marker = path_;
  return open(marker, {});  // without a prompt, a lock someone took means a read-only snapshot
}

settings::Context ProjectSession::context() const {
  settings::Context c;
  c.project = settings_id_;
  return c;
}

Result<void> ProjectSession::save_project_settings() {
  if (settings_id_.empty() || project_ == nullptr) return fail(Errc::InvalidArgument, "no project open");
  Result<void> saved = settings::save_scope(store_, settings::Scope::Project, project_->locator().sidecar(), settings_id_);
  // The first save can make the project's folder: watched from then on.
  if (saved && !settings_watched_) watch_settings();
  return saved;
}

void ProjectSession::watch_settings() {
  settings_watcher_.reset();
  settings_watched_ = false;
  if (project_ == nullptr || settings_id_.empty()) return;
  const std::filesystem::path dir = project_->locator().sidecar();
  std::error_code ec;
  if (!std::filesystem::is_directory(dir, ec)) return;
  settings_watched_ = true;
  // Called on the watcher's thread; the reload is this one's.
  auto watcher = settings::ConfigWatcher::start({dir}, store_.get(settings::keys::reload_debounce), [this, id = settings_id_] {
    QMetaObject::invokeMethod(this, [this, id] { reload_settings(id); }, Qt::QueuedConnection);
  });
  if (!watcher) {
    log_warn("settings", "the project's settings won't reload live: {}", watcher.error().message);
    return;
  }
  settings_watcher_ = std::move(*watcher);
}

void ProjectSession::reload_settings(const std::string& id) {
  if (project_ == nullptr || id != settings_id_) return;  // closed, or another project since
  settings::LoadedScope loaded = settings::load_scope_dir(project_->locator().sidecar(), settings::Scope::Project, store_.registry(), false);
  for (const auto& d : loaded.diagnostics) log_warn("settings", "{}: {}", d.source, d.message);
  store_.replace_layers(settings::Scope::Project, settings_id_, std::move(loaded.layers));
}

void ProjectSession::adopt(std::unique_ptr<project::Project> p, const std::filesystem::path& marker, QString reason) {
  close();
  // The project's settings layer, before anyone hears about the project.
  settings::LoadedScope loaded = settings::load_scope_dir(p->locator().sidecar(), settings::Scope::Project, store_.registry(), false);
  for (const auto& d : loaded.diagnostics) log_warn("settings", "{}: {}", d.source, d.message);
  settings_id_ = marker.string();
  store_.replace_layers(settings::Scope::Project, settings_id_, std::move(loaded.layers));
  owned_ = std::move(p);
  project_ = owned_.get();
  writable_ = owned_->writable() ? owned_.get() : nullptr;
  path_ = marker;
  read_only_reason_ = std::move(reason);
  watch_settings();
  Q_EMIT opened();
}

Result<void> ProjectSession::edited(Result<void> r) {
  if (r) Q_EMIT changed();
  return r;
}

Result<void> ProjectSession::create_folder(const std::string& parent_path, const std::string& name) {
  if (writable_ == nullptr) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (!held_.isEmpty()) return fail(Errc::Locked, held_.toStdString());
  return edited(writable_->create_folder(parent_path, name));
}

Result<void> ProjectSession::rename(const std::string& path, const std::string& new_name) {
  if (writable_ == nullptr) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (!held_.isEmpty()) return fail(Errc::Locked, held_.toStdString());
  return edited(writable_->rename(path, new_name));
}

Result<void> ProjectSession::move(const std::string& path, const std::string& new_parent_path) {
  if (writable_ == nullptr) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (!held_.isEmpty()) return fail(Errc::Locked, held_.toStdString());
  return edited(writable_->move(path, new_parent_path));
}

Result<void> ProjectSession::remove(const std::string& path) {
  if (writable_ == nullptr) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (!held_.isEmpty()) return fail(Errc::Locked, held_.toStdString());
  const project::LocalFileSystem* idata = writable_->file_system("idata");
  return edited(idata != nullptr && idata->folder_exists(path) ? writable_->delete_folder(path) : writable_->delete_file(path));
}

void ProjectSession::close() {
  if (project_ == nullptr) return;
  Q_EMIT about_to_close();
  settings_watcher_.reset();
  settings_watched_ = false;
  if (!settings_id_.empty()) store_.replace_layers(settings::Scope::Project, settings_id_, {});
  settings_id_.clear();
  project_ = nullptr;
  writable_ = nullptr;
  owned_.reset();
  archive_.reset();
  path_.clear();
  read_only_reason_.clear();
  Q_EMIT closed();
}

}  // namespace geryon::ui
