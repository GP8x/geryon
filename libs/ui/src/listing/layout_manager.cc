#include "geryon/ui/layout_manager.hh"

#include <QFileSystemWatcher>
#include <QSaveFile>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

#include "geryon/base/log.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using listing::Formats;

constexpr std::string_view kDefaultLayout = "tight";

/// The built-in layouts' ids and names, which don't depend on any program's formats.
const std::vector<listing::BuiltinLayout>& builtins() {
  static const std::vector<listing::BuiltinLayout> all = listing::builtin_layouts({});
  return all;
}

bool is_builtin(std::string_view id) {
  return std::ranges::any_of(builtins(), [&](const listing::BuiltinLayout& b) { return b.id == id; });
}

/// A file name for a layout's name: letters, digits and dashes.
std::string slug(std::string_view name) {
  std::string out;
  for (const char c : name) {
    if (std::isalnum(static_cast<unsigned char>(c)) != 0) {
      out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    } else if (!out.empty() && out.back() != '-') {
      out += '-';
    }
  }
  while (!out.empty() && out.back() == '-') out.pop_back();
  return out.empty() ? std::string("layout") : out;
}

}  // namespace

LayoutManager::LayoutManager(settings::Store& store, std::filesystem::path config_dir, QObject* parent)
    : QObject(parent), store_(store), config_dir_(std::move(config_dir)), dir_(config_dir_ / "layouts") {
  watcher_ = new QFileSystemWatcher(this);
  connect(watcher_, &QFileSystemWatcher::fileChanged, this, &LayoutManager::reload);
  connect(watcher_, &QFileSystemWatcher::directoryChanged, this, &LayoutManager::reload);
  // Store callbacks come from whichever thread changed a setting; queue to ours.
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::find(changed, keys::layout_preset.name) != changed.end()) {
      QMetaObject::invokeMethod(this, [this] { reload(); }, Qt::QueuedConnection);
    }
  });
  reload();
}

LayoutManager::~LayoutManager() = default;

std::vector<LayoutManager::Entry> LayoutManager::layouts() const {
  std::vector<Entry> out;
  for (const listing::BuiltinLayout& b : builtins()) {
    out.push_back({QString::fromStdString(b.id), QString::fromStdString(b.name), true});
  }
  std::vector<Entry> own;
  for (const auto& [id, user] : user_) own.push_back({QString::fromStdString(id), QString::fromStdString(user.name), false});
  std::ranges::sort(own, [](const Entry& a, const Entry& b) { return a.name.localeAwareCompare(b.name) < 0; });
  out.insert(out.end(), own.begin(), own.end());
  return out;
}

QString LayoutManager::current_id() const {
  const std::string want = store_.get(keys::layout_preset);
  return QString::fromStdString(user_.contains(want) || is_builtin(want) ? want : std::string(kDefaultLayout));
}

QString LayoutManager::current_name() const {
  const QString id = current_id();
  for (const Entry& e : layouts()) {
    if (e.id == id) return e.name;
  }
  return id;
}

Formats LayoutManager::current(const Formats& defaults) const {
  const std::string id = current_id().toStdString();
  if (auto it = user_.find(id); it != user_.end()) {
    auto parsed = Formats::parse_toml(it->second.text, defaults, it->second.source);
    if (parsed) return std::move(parsed->second);
    log_warn("ui", "{}", parsed.error().message);
    return defaults;
  }
  for (listing::BuiltinLayout& b : listing::builtin_layouts(defaults)) {
    if (b.id == id) return std::move(b.formats);
  }
  return defaults;
}

void LayoutManager::use(const std::string& id) {
  if (store_.set(keys::layout_preset.name, id, settings::Scope::User)) {
    (void)settings::save_scope(store_, settings::Scope::User, config_dir_);
  }
}

void LayoutManager::choose(const QString& id) {
  use(id.toStdString());
  reload();
}

Result<void> LayoutManager::write(const std::string& id, const std::string& text) {
  std::error_code ec;
  std::filesystem::create_directories(dir_, ec);
  const std::filesystem::path file = dir_ / (id + ".toml");
  QSaveFile out(QString::fromStdString(file.string()));
  const QByteArray bytes = QByteArray::fromStdString(text);
  if (!out.open(QIODevice::WriteOnly) || out.write(bytes) != bytes.size() || !out.commit()) {
    return fail(Errc::Io, "can't save the layout to " + file.string());
  }
  return {};
}

Result<void> LayoutManager::edited(const Formats& formats) {
  const std::string id = current_id().toStdString();
  if (auto it = user_.find(id); it != user_.end()) {
    if (auto r = write(id, formats.to_toml(it->second.name)); !r) return r;
    reload();
    return {};
  }
  return save_as(tr("Custom"), formats);
}

QString LayoutManager::free_name(const QString& name) const {
  // A number makes the name and id free, so saving never overwrites another layout.
  const auto taken = [&](const std::string& n, const std::string& id) {
    if (user_.contains(id) || is_builtin(id)) return true;
    return std::ranges::any_of(user_, [&](const auto& u) { return u.second.name == n; });
  };
  const std::string base = name.trimmed().toStdString();
  std::string shown = base;
  for (int n = 2; taken(shown, slug(shown)); ++n) shown = base + " " + std::to_string(n);
  return QString::fromStdString(shown);
}

Result<void> LayoutManager::save_as(const QString& name, const Formats& formats) {
  const std::string shown = free_name(name).toStdString();
  const std::string id = slug(shown);
  if (auto r = write(id, formats.to_toml(shown)); !r) return r;
  use(id);
  reload();
  return {};
}

Result<void> LayoutManager::import_file(const std::filesystem::path& file) {
  std::ifstream in(file);
  if (!in) return fail(Errc::Io, "can't read " + file.string());
  std::stringstream text;
  text << in.rdbuf();
  auto parsed = Formats::parse_toml(text.str(), {}, file.string());
  if (!parsed) return std::unexpected(parsed.error());
  // Through save_as's naming; the file's own models are kept as they are.
  std::string id = slug(file.stem().string());
  for (int n = 2; user_.contains(id) || is_builtin(id); ++n) id = slug(file.stem().string() + "-" + std::to_string(n));
  if (auto r = write(id, text.str()); !r) return r;
  use(id);
  reload();
  return {};
}

Result<void> LayoutManager::remove(const QString& id) {
  const std::string want = id.toStdString();
  if (!user_.contains(want)) return fail(Errc::NotFound, "no layout " + want + " of yours");
  std::error_code ec;
  std::filesystem::remove(dir_ / (want + ".toml"), ec);
  if (ec) return fail(Errc::Io, "can't delete the layout: " + ec.message());
  if (store_.get(keys::layout_preset) == want) use(std::string(kDefaultLayout));
  reload();
  return {};
}

void LayoutManager::reload() {
  user_.clear();
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir_, ec)) {
    if (entry.path().extension() != ".toml") continue;
    const std::string id = entry.path().stem().string();
    if (is_builtin(id)) {
      log_warn("ui", "layout {} has a built-in layout's id, so it's ignored", entry.path().string());
      continue;
    }
    std::ifstream in(entry.path());
    std::stringstream text;
    text << in.rdbuf();
    auto parsed = Formats::parse_toml(text.str(), {}, entry.path().string());
    if (!parsed) {
      log_warn("ui", "{}", parsed.error().message);
      continue;
    }
    user_.emplace(id, User{std::move(parsed->first), text.str(), entry.path().string()});
  }
  watch();
  const std::string id = current_id().toStdString();
  auto it = user_.find(id);
  std::string in_use = id + "\n" + (it != user_.end() ? it->second.text : std::string());
  std::string on_offer;
  for (const auto& [own, user] : user_) on_offer += own + "\n" + user.name + "\n";
  const bool listed_changed = on_offer != on_offer_, changed_now = in_use != in_use_;
  on_offer_ = std::move(on_offer);
  in_use_ = std::move(in_use);
  if (listed_changed) Q_EMIT listed();
  if (changed_now) Q_EMIT changed();
}

void LayoutManager::watch() {
  // Editors often replace files, which drops the watch; re-add what exists every time.
  if (!watcher_->files().isEmpty()) watcher_->removePaths(watcher_->files());
  if (!watcher_->directories().isEmpty()) watcher_->removePaths(watcher_->directories());
  QStringList paths;
  for (const std::filesystem::path& p : {config_dir_, dir_}) {
    std::error_code ec;
    if (std::filesystem::exists(p, ec)) paths << QString::fromStdString(p.string());
  }
  for (const auto& [id, user] : user_) paths << QString::fromStdString(user.source);
  if (!paths.isEmpty()) watcher_->addPaths(paths);
}

}  // namespace geryon::ui
