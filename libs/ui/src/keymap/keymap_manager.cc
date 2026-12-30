#include "geryon/ui/keymap_manager.hh"

#include <QFileSystemWatcher>

#include <algorithm>
#include <array>
#include <fstream>
#include <functional>
#include <set>
#include <sstream>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "resource_files.hh"

namespace geryon::ui {

KeymapManager::KeymapManager(settings::Store& store, CommandRegistry& commands, std::filesystem::path config_dir,
                             QObject* parent)
    : QObject(parent), store_(store), commands_(commands), config_dir_(std::move(config_dir)) {
  watcher_ = new QFileSystemWatcher(this);
  connect(watcher_, &QFileSystemWatcher::fileChanged, this, &KeymapManager::reload);
  connect(watcher_, &QFileSystemWatcher::directoryChanged, this, &KeymapManager::reload);
  // Store callbacks come from whichever thread changed a setting; queue to ours.
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::any_of(changed, [](const std::string& k) {
          return k == keys::keymap.name || k == keys::keymap_dirs.name || k == keys::mouse_listing.name || k == keys::highlight_pin_click.name;
        })) {
      QMetaObject::invokeMethod(this, [this] { reload(); }, Qt::QueuedConnection);
    }
  });
  reload();
}

KeymapManager::~KeymapManager() = default;

const MouseBindings& KeymapManager::mouse(std::string_view view) const {
  static const MouseBindings none;
  auto it = mouse_.find(view);
  return it != mouse_.end() ? it->second : none;
}

const MouseBindings& KeymapManager::default_mouse(std::string_view view) const {
  static const MouseBindings none;
  auto it = default_mouse_.find(view);
  return it != default_mouse_.end() ? it->second : none;
}

std::vector<const Keymap*> KeymapManager::presets() const {
  std::vector<const Keymap*> out;
  for (const auto& [id, k] : keymaps_) {
    if (!id.starts_with("_")) out.push_back(&k);
  }
  // Geryon's own first, as most people choose: Ghidra, IDA, Binary Ninja; then the user's by name.
  const auto rank = [](const Keymap* k) {
    constexpr std::array<std::string_view, 3> own = {"ghidra", "ida", "binary-ninja"};
    return static_cast<int>(std::ranges::find(own, k->id()) - own.begin());
  };
  std::ranges::sort(out, [&rank](const Keymap* a, const Keymap* b) { return std::pair(rank(a), a->name()) < std::pair(rank(b), b->name()); });
  return out;
}

void KeymapManager::reload() {
  keymaps_.clear();
  diagnostics_.clear();
  std::vector<std::filesystem::path> dirs = {config_dir_ / "keymaps"};
  for (const std::string& d : store_.get(keys::keymap_dirs)) dirs.push_back(paths::expand_user(d));
  const auto sources = detail::collect_sources(":/geryon/keymaps", dirs, "keymap", diagnostics_);
  std::set<std::string, std::less<>> parsing, failed;
  std::function<const Keymap*(std::string_view)> find = [&](std::string_view id) -> const Keymap* {
    if (auto k = keymaps_.find(id); k != keymaps_.end()) return &k->second;
    auto s = sources.find(id);
    if (s == sources.end() || failed.contains(id) || !parsing.insert(std::string(id)).second) return nullptr;
    auto keymap = Keymap::parse(s->second.text, std::string(id), find);
    parsing.erase(parsing.find(id));
    if (!keymap) {
      diagnostics_.push_back(s->second.origin + ": " + keymap.error().message);
      failed.insert(std::string(id));
      return nullptr;
    }
    return &keymaps_.emplace(std::string(id), std::move(*keymap)).first->second;
  };
  for (const auto& [id, source] : sources) find(id);

  const std::string want = store_.get(keys::keymap);
  auto chosen = keymaps_.find(want);
  if (chosen == keymaps_.end() || want.starts_with("_")) {
    diagnostics_.push_back("keymap " + want + " not found; using ghidra");
    chosen = keymaps_.find("ghidra");
  }
  Bindings user;
  if (std::ifstream in(user_bindings_file()); in) {
    std::stringstream ss;
    ss << in.rdbuf();
    if (auto b = parse_bindings(ss.str(), user_bindings_file().string())) {
      user = std::move(*b);
    } else {
      diagnostics_.push_back(b.error().message);
    }
  }
  effective_ = chosen != keymaps_.end() ? chosen->second.with(user).bindings() : user;
  preset_ = chosen != keymaps_.end() ? chosen->first : std::string();
  user_ = std::move(user);
  for (std::string& p : commands_.apply(effective_)) diagnostics_.push_back(std::move(p));
  default_mouse_ = chosen != keymaps_.end() ? chosen->second.mouse() : MouseTables{};
  // listing.highlight.pin_click is a gesture like the others.
  const std::string pin = store_.get(keys::highlight_pin_click);
  const std::string_view gesture = pin == "alt_click"        ? "Alt+LeftClick"
                                   : pin == "middle_click"   ? "MiddleClick"
                                   : pin == "ctrl_alt_click" ? "Ctrl+Alt+LeftClick"
                                                             : "";
  if (!gesture.empty()) default_mouse_["listing"][std::string(gesture)] = "code.pin_highlight";
  mouse_ = default_mouse_;
  mouse_["listing"] = with_mouse_entries(default_mouse_["listing"], store_.get(keys::mouse_listing));
  for (const std::string& d : diagnostics_) log_warn("ui", "{}", d);
  watch();
  Q_EMIT reloaded();
}

const Keymap* KeymapManager::preset() const {
  auto k = keymaps_.find(preset_);
  return k != keymaps_.end() ? &k->second : nullptr;
}

Result<void> KeymapManager::set_user_bindings(const Bindings& bindings) {
  const std::filesystem::path file = user_bindings_file();
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  {
    std::ofstream out(file, std::ios::trunc);
    out << render_bindings(bindings);
    if (!out) return fail(Errc::Io, "can't write " + file.string());
  }
  reload();  // the file watcher would too; this is at once
  return {};
}

void KeymapManager::watch() {
  // Editors often replace files, which drops the watch; re-add what exists every time.
  if (!watcher_->files().isEmpty()) watcher_->removePaths(watcher_->files());
  if (!watcher_->directories().isEmpty()) watcher_->removePaths(watcher_->directories());
  QStringList paths;
  for (const std::filesystem::path& p : {user_bindings_file(), config_dir_, config_dir_ / "keymaps"}) {
    std::error_code ec;
    if (std::filesystem::exists(p, ec)) paths << QString::fromStdString(p.string());
  }
  if (!paths.isEmpty()) watcher_->addPaths(paths);
}

}  // namespace geryon::ui
