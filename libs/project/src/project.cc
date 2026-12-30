#include "geryon/project/project.hh"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <set>

#include "geryon/project/archive.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {
constexpr std::string_view kMarkerExt = ".gpr";
constexpr std::string_view kRepExt = ".rep";
constexpr std::string_view kLockTypeKey = "<META> Supports File Channel Locking";
constexpr std::string_view kChannelLock = "Channel Lock";
constexpr std::string_view kFolderLinkType = "FolderLink";
constexpr std::string_view kProgramLinkType = "ProgramLink";

bool ends_with(std::string_view s, std::string_view suffix) { return s.ends_with(suffix); }
}  // namespace

Result<Locator> Locator::from_path(const fs::path& path) {
  std::error_code ec;
  fs::path p = fs::absolute(path, ec).lexically_normal();
  if (ec) return fail(Errc::InvalidArgument, path.string() + ": " + ec.message());
  if (p.has_filename() == false) p = p.parent_path();
  std::string name = p.filename().string();
  if (ends_with(name, kMarkerExt) || ends_with(name, kRepExt)) name.resize(name.size() - 4);
  if (name.empty()) return fail(Errc::InvalidArgument, "no project name in " + path.string());
  Locator l{p.parent_path(), name};
  if (!l.exists()) return fail(Errc::NotFound, "no Ghidra project at " + (l.dir / l.name).string());
  return l;
}

bool Locator::exists() const {
  std::error_code ec;
  return fs::is_regular_file(marker(), ec) && fs::is_directory(rep(), ec);
}

LockInfo inspect_lock(const Locator& locator) {
  LockInfo info;
  std::error_code ec;
  const fs::path lock = locator.lock_file();
  if (!fs::exists(lock, ec)) return info;
  auto props = read_java_properties(lock);
  if (props) info.properties = std::move(*props);
  if (auto it = info.properties.find(std::string(kLockTypeKey)); it != info.properties.end()) info.type = it->second;
  if (info.type != kChannelLock) {
    // A plain file lock (or an unreadable one) holds until someone removes the file.
    info.state = LockInfo::State::Held;
    return info;
  }
  // Ghidra's FileChannel.tryLock() is an fcntl lock on <name>.lock~; F_GETLK reports a
  // conflicting holder without taking anything.
  const fs::path channel = lock.string() + "~";
  const int fd = ::open(channel.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    info.state = LockInfo::State::Stale;
    return info;
  }
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 0;
  if (::fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type != F_UNLCK) {
    info.state = LockInfo::State::Held;
    if (fl.l_pid > 0) info.pid = fl.l_pid;
  } else {
    info.state = LockInfo::State::Stale;
  }
  ::close(fd);
  return info;
}

std::string describe_lock(const LockInfo& lock) {
  if (lock.state == LockInfo::State::None) return "not locked";
  auto prop = [&](const char* k) {
    auto it = lock.properties.find(k);
    return it == lock.properties.end() ? std::string("?") : it->second;
  };
  std::string s = lock.state == LockInfo::State::Held ? "locked by " : "stale lock from ";
  s += prop("Username") + "@" + prop("Hostname") + " since " + prop("Timestamp");
  if (lock.pid) s += " (pid " + std::to_string(*lock.pid) + ")";
  return s;
}

Project::~Project() = default;

Result<std::unique_ptr<Project>> Project::open(const Locator& locator, const OpenOptions&) {
  if (!locator.exists()) return fail(Errc::NotFound, "no Ghidra project at " + (locator.dir / locator.name).string());
  std::unique_ptr<Project> p(new Project);
  p->locator_ = locator;
  p->lock_ = inspect_lock(locator);
  std::error_code ec;
  if (auto props = PropertyFile::read(locator.rep() / "project.prp")) p->owner_ = props->get_string("OWNER", "");
  auto open_fs = [&](std::string_view name, std::unique_ptr<LocalFileSystem>& out) -> Result<void> {
    const fs::path root = locator.rep() / name;
    if (!fs::is_directory(root, ec)) return {};
    auto lfs = LocalFileSystem::open(root);
    if (!lfs) return std::unexpected(lfs.error());
    out = std::move(*lfs);
    return {};
  };
  // idata is required; DefaultProjectData creates the others on demand.
  if (!fs::is_directory(locator.rep() / "idata", ec)) {
    return fail(Errc::Parse, locator.rep().string() + " has no idata directory");
  }
  if (auto r = open_fs("idata", p->private_fs_); !r) return std::unexpected(r.error());
  if (auto r = open_fs("versioned", p->versioned_fs_); !r) return std::unexpected(r.error());
  if (auto r = open_fs("user", p->user_fs_); !r) return std::unexpected(r.error());
  return p;
}

const LocalFileSystem* Project::file_system(std::string_view name) const {
  if (name == "idata") return private_fs_.get();
  if (name == "versioned") return versioned_fs_.get();
  if (name == "user") return user_fs_.get();
  return nullptr;
}

std::optional<ItemInfo> Project::user_data(const FileEntry& file) const {
  if (user_fs_ == nullptr || !file.item.file_id) return std::nullopt;
  auto item = user_fs_->item("/", "udf_" + *file.item.file_id);
  if (!item) return std::nullopt;
  return std::move(*item);
}

Result<std::vector<std::string>> Project::folders(std::string_view folder_path) const {
  std::set<std::string> names;
  for (const LocalFileSystem* lfs : {private_fs_.get(), versioned_fs_.get()}) {
    if (lfs == nullptr || !lfs->folder_exists(folder_path)) continue;
    auto n = lfs->folder_names(folder_path);
    if (!n) return std::unexpected(n.error());
    names.insert(n->begin(), n->end());
  }
  return std::vector<std::string>(names.begin(), names.end());
}

Result<std::vector<FileEntry>> Project::files(std::string_view folder_path) const {
  std::map<std::string, FileEntry> entries;
  // Private items first; a versioned item fills in what only version control has.
  for (const LocalFileSystem* lfs : {private_fs_.get(), versioned_fs_.get()}) {
    if (lfs == nullptr || !lfs->folder_exists(folder_path)) continue;
    const bool is_versioned_fs = lfs == versioned_fs_.get();
    auto names = lfs->item_names(folder_path);
    if (!names) return std::unexpected(names.error());
    for (const auto& name : *names) {
      auto item = lfs->item(folder_path, name);
      if (!item) {
        if (item.error().code == Errc::NotFound) continue;  // Java drops items without storage
        return std::unexpected(item.error());
      }
      // GhidraFolderData.itemMapOf drops unknown items of unknown type (bad property files);
      // unknown items of a known type stay, as unsupported files.
      if (item->kind == ItemKind::Unknown && item->file_type == -1) continue;
      auto [it, added] = entries.try_emplace(name);
      FileEntry& e = it->second;
      if (is_versioned_fs) {
        e.versioned = true;
        e.latest_version = item->version;
        if (!added) continue;
      }
      e.path = join_path(folder_path, name);
      e.name = name;
      e.item = std::move(*item);
      if (e.item.kind == ItemKind::Link) {
        FileEntry::Link link;
        link.path = e.item.text.value_or("");
        link.folder = e.item.content_type == kFolderLinkType;
        link.external = link.path.starts_with("ghidra:");
        e.link = std::move(link);
      }
    }
  }
  std::vector<FileEntry> out;
  out.reserve(entries.size());
  for (auto& [_, e] : entries) out.push_back(std::move(e));
  return out;
}

Result<void> Project::walk(
    const std::function<void(std::string_view folder, const std::vector<FileEntry>& files)>& visit) const {
  std::function<Result<void>(const std::string&, int)> recurse = [&](const std::string& path, int depth) -> Result<void> {
    if (depth > 256) return fail(Errc::Parse, "folders nested deeper than 256 levels");
    auto f = files(path);
    if (!f) return std::unexpected(f.error());
    visit(path, *f);
    auto subs = folders(path);
    if (!subs) return std::unexpected(subs.error());
    for (const auto& s : *subs) {
      if (auto r = recurse(join_path(path, s), depth + 1); !r) return r;
    }
    return {};
  };
  return recurse("/", 0);
}

// --- Writing ----------------------------------------------------------------------

Result<std::unique_ptr<Project>> Project::create(const Locator& locator, Place place) {
  if (auto r = check_name(locator.name, "Project name"); !r) return std::unexpected(r.error());
  if (place == Place::AsGhidra) {
    if (auto r = check_project_location(locator.dir); !r) return std::unexpected(r.error());
  }
  std::error_code ec;
  if (!fs::is_directory(locator.dir, ec)) return fail(Errc::NotFound, "Project location not found: " + locator.dir.string());
  if (fs::exists(locator.rep(), ec)) return fail(Errc::InvalidArgument, "Project directory already exists: " + locator.rep().string());
  if (fs::exists(locator.marker(), ec)) return fail(Errc::InvalidArgument, "Project marker file already exists: " + locator.marker().string());
  fs::create_directory(locator.rep(), ec);
  if (ec) return fail(Errc::Io, "can't create " + locator.rep().string() + ": " + ec.message());
  { std::ofstream marker(locator.marker()); }
  auto lock = ProjectLock::acquire(locator);
  if (!lock) return std::unexpected(lock.error());
  PropertyFile props;
  props.put_string("OWNER", current_user_name());
  if (auto r = props.write(locator.rep() / "project.prp"); !r) return std::unexpected(r.error());
  for (const char* name : {"idata", "user", "versioned"}) {
    if (auto r = LocalFileSystem::create(locator.rep() / name); !r) return std::unexpected(r.error());
  }
  lock->reset();  // open_for_write takes it again
  return open_for_write(locator);
}

Result<std::unique_ptr<Project>> Project::open_for_write(const Locator& locator) {
  auto lock = ProjectLock::acquire(locator);
  if (!lock) return std::unexpected(lock.error());
  const fs::path prp = locator.rep() / "project.prp";
  std::error_code ec;
  if (!fs::exists(prp, ec)) {
    // DefaultProjectData.initLock: a project without properties becomes the opener's.
    PropertyFile props;
    props.put_string("OWNER", current_user_name());
    if (auto r = props.write(prp); !r) return std::unexpected(r.error());
  } else if (auto props = PropertyFile::read(prp)) {
    const std::string owner = props->get_string("OWNER", current_user_name());
    if (owner != current_user_name()) return fail(Errc::PermissionDenied, "Project is owned by " + owner);
  }
  // getUserFileSystem / getVersionedFileSystem create what a writable project lacks.
  for (const char* name : {"user", "versioned"}) {
    if (!fs::exists(locator.rep() / name, ec)) {
      if (auto r = LocalFileSystem::create(locator.rep() / name); !r) return std::unexpected(r.error());
    }
  }
  auto p = open(locator);
  if (!p) return std::unexpected(p.error());
  (*p)->lock_ = LockInfo{};  // ours; inspecting from this process can't see it
  (*p)->held_lock_ = std::move(*lock);
  return p;
}

Result<std::vector<std::string>> Project::rebuild_damaged_indexes(const Locator& locator) {
  auto lock = ProjectLock::acquire(locator);
  if (!lock) return std::unexpected(lock.error());
  std::vector<std::string> problems;
  std::error_code ec;
  for (const char* name : {"idata", "user", "versioned"}) {
    const fs::path root = locator.rep() / name;
    if (!fs::is_directory(root, ec) || LocalFileSystem::open(root)) continue;
    auto p = LocalFileSystem::rebuild_index(root);
    if (!p) return std::unexpected(p.error());
    for (std::string& s : *p) problems.push_back(std::string(name) + ": " + s);
  }
  return problems;
}

Result<void> Project::relocate(const Locator& from, const Locator& to) {
  if (auto r = check_name(to.name, "Project name"); !r) return r;
  if (auto r = check_project_location(to.dir); !r) return r;
  std::error_code ec;
  if (!from.exists()) return fail(Errc::NotFound, "no Ghidra project at " + (from.dir / from.name).string());
  if (!fs::is_directory(to.dir, ec)) return fail(Errc::NotFound, "Project location not found: " + to.dir.string());
  if (to.exists() || fs::exists(to.rep(), ec) || fs::exists(to.marker(), ec)) {
    return fail(Errc::InvalidArgument, "There is already a project at " + to.marker().string());
  }
  auto lock = ProjectLock::acquire(from);
  if (!lock) return std::unexpected(lock.error());
  const auto move_one = [&](const fs::path& a, const fs::path& b) -> Result<void> {
    fs::rename(a, b, ec);
    if (!ec) return {};
    if (ec != std::errc::cross_device_link) return fail(Errc::Io, "can't move " + a.string() + ": " + ec.message());
    ec.clear();
    fs::copy(a, b, fs::copy_options::recursive, ec);
    if (ec) {
      std::error_code ignore;
      fs::remove_all(b, ignore);
      return fail(Errc::Io, "can't copy " + a.string() + ": " + ec.message());
    }
    fs::remove_all(a, ec);
    return {};
  };
  if (auto r = move_one(from.rep(), to.rep()); !r) return r;
  if (auto r = move_one(from.marker(), to.marker()); !r) {
    std::error_code ignore;
    fs::rename(to.rep(), from.rep(), ignore);  // put it back rather than split the project
    return r;
  }
  // Geryon's sidecar travels with the project; losing it loses nothing Ghidra needs.
  if (fs::exists(from.sidecar(), ec) && !fs::exists(to.sidecar(), ec)) (void)move_one(from.sidecar(), to.sidecar());
  return {};
}

std::optional<std::string> Project::why_read_only(const FileEntry& file) const {
  if (!writable()) return "the project is open read-only";
  if (file.link) return "it's a link";
  if (file.versioned) return "it's under version control, which Geryon can't change yet";
  if (file.item.checkout_id >= 0) return "it's a check-out, which Geryon can't change yet";
  if (file.item.read_only) return "it's marked read-only";
  if (file.item.kind != ItemKind::Database) return "it isn't a database";
  return std::nullopt;
}

fs::path Project::provenance_file(const FileEntry& file) const {
  const std::string id = file.item.file_id.value_or(file.item.data_dir.filename().string());
  return locator_.sidecar() / "provenance" / (id + ".json");
}

fs::path Project::ui_state_file(const FileEntry& file) const {
  const std::string id = file.item.file_id.value_or(file.item.data_dir.filename().string());
  return locator_.sidecar() / "ui" / "programs" / (id + ".json");
}

fs::path Project::overwritten_file(const FileEntry& file) const {
  const std::string id = file.item.file_id.value_or(file.item.data_dir.filename().string());
  return locator_.sidecar() / "overwritten" / (id + ".jsonl");
}

fs::path Project::backup_dir(const FileEntry& file) const {
  const std::string id = file.item.file_id.value_or(file.item.data_dir.filename().string());
  return locator_.sidecar() / "backups" / id;
}

namespace {

// db.N.gbf -> N, or -1.
int buffer_file_version(const fs::path& path) {
  const std::string name = path.filename().string();
  if (!name.starts_with("db.") || !name.ends_with(".gbf")) return -1;
  int version = -1;
  const auto [end, error] = std::from_chars(name.data() + 3, name.data() + name.size() - 4, version);
  return error == std::errc{} && end == name.data() + name.size() - 4 ? version : -1;
}

}  // namespace

std::vector<int> Project::backups(const FileEntry& file) const {
  std::vector<int> out;
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(backup_dir(file), ec)) {
    if (const int v = buffer_file_version(entry.path()); v >= 0) out.push_back(v);
  }
  std::ranges::sort(out);
  return out;
}

Result<void> Project::restore_backup(const FileEntry& file, int version) {
  if (auto r = check_writable(); !r) return r;
  if (auto why = why_read_only(file)) return fail(Errc::PermissionDenied, file.path + " can't be changed: " + *why);
  const fs::path dir = backup_dir(file);
  const fs::path kept = dir / ("db." + std::to_string(version) + ".gbf");
  std::error_code ec;
  if (!fs::exists(kept, ec)) return fail(Errc::NotFound, "no version " + std::to_string(version) + " of " + file.path + " is kept");
  int current = -1;
  fs::path current_file;
  for (const auto& entry : fs::directory_iterator(file.item.data_dir, ec)) {
    if (const int v = buffer_file_version(entry.path()); v > current) {
      current = v;
      current_file = entry.path();
    }
  }
  const fs::path target = file.item.data_dir / ("db." + std::to_string(current + 1) + ".gbf");
  const fs::path temporary = target.string() + ".tmp";
  fs::copy_file(kept, temporary, fs::copy_options::overwrite_existing, ec);
  if (ec) return fail(Errc::Io, "can't copy " + kept.string() + ": " + ec.message());
  fs::rename(temporary, target, ec);
  if (ec) return fail(Errc::Io, "can't move " + target.string() + " into place: " + ec.message());
  if (current >= 0) {
    fs::rename(current_file, dir / current_file.filename(), ec);
    if (ec) {
      fs::copy_file(current_file, dir / current_file.filename(), fs::copy_options::overwrite_existing, ec);
      if (ec) return fail(Errc::Io, "can't keep " + current_file.string() + ": " + ec.message());
      fs::remove(current_file, ec);
    }
  }
  // Recovery files belong to the version that's gone.
  for (const char* name : {"snapshotA.grf", "snapshotB.grf", "changeA.grf", "changeB.grf"}) fs::remove(file.item.data_dir / name, ec);
  return {};
}

Result<void> Project::check_writable() const {
  if (held_lock_ == nullptr) return fail(Errc::PermissionDenied, "the project is open read-only");
  return {};
}

Result<void> Project::create_folder(std::string_view parent_path, std::string_view name) {
  if (auto r = check_writable(); !r) return r;
  return private_fs_->create_folder(parent_path, name);
}

Result<FileEntry> Project::create_database_file(std::string_view parent_path, std::string_view name,
                                                std::string_view content_type) {
  if (auto r = check_writable(); !r) return std::unexpected(r.error());
  auto item = private_fs_->create_database_item(parent_path, name, content_type);
  if (!item) return std::unexpected(item.error());
  FileEntry e;
  e.path = join_path(parent_path, name);
  e.name = std::string(name);
  e.item = std::move(*item);
  return e;
}

namespace {

/// String.split("/"), its trailing empty strings dropped.
std::vector<std::string> split_separators(std::string_view path) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t at = path.find('/', start);
    out.emplace_back(path.substr(start, at == std::string_view::npos ? std::string_view::npos : at - start));
    if (at == std::string_view::npos) break;
    start = at + 1;
  }
  while (!out.empty() && out.back().empty()) out.pop_back();
  return out;
}

/// FileSystem.normalizePath: "." left out, ".." taking the element before it.
Result<std::string> normalize_path(const std::string& path) {
  if (!path.starts_with('/')) return fail(Errc::InvalidArgument, "Absolute path required: " + path);
  const std::vector<std::string> split = split_separators(path);
  std::vector<std::string> elements{"/"};
  for (std::size_t i = 1; i < split.size(); ++i) {
    std::string e = split[i];
    if (e.empty()) return fail(Errc::InvalidArgument, "Invalid path with empty element: " + path);
    if (e == "..") {
      elements.pop_back();
      if (elements.empty()) return fail(Errc::InvalidArgument, "Invalid path: " + path);
    } else if (e != ".") {
      if (i < split.size() - 1) e += '/';
      elements.push_back(std::move(e));
    }
  }
  std::string out;
  for (const std::string& e : elements) out += e;
  if (path.ends_with('/')) out += '/';
  return out;
}

/// GhidraFolderData.getRelativePath: Path.relativize from the link's folder, a file's own name
/// kept as it is.
std::string relative_link_path(std::string referenced, std::string_view parent, bool folder) {
  std::optional<std::string> last;
  if (!folder && !referenced.ends_with('/')) {
    const std::size_t sep = referenced.rfind('/');
    if (sep != 0) {
      last = referenced.substr(sep + 1);
      referenced.resize(sep);
    }
  }
  const auto names = [](std::string_view p) {
    std::vector<std::string> out;
    for (std::string& n : split_separators(p)) {
      if (!n.empty()) out.push_back(std::move(n));
    }
    return out;
  };
  const std::vector<std::string> to = names(referenced), from = names(parent);
  std::size_t common = 0;
  while (common < to.size() && common < from.size() && to[common] == from[common]) ++common;
  std::string path;
  for (std::size_t i = common; i < from.size(); ++i) path += (path.empty() ? "" : "/") + std::string("..");
  for (std::size_t i = common; i < to.size(); ++i) path += (path.empty() ? "" : "/") + to[i];
  const auto blank = [](const std::string& t) { return t.find_first_not_of(" \t\n\v\f\r") == std::string::npos; };
  if (last) {
    if (!blank(path)) path += '/';
    path += *last;
  }
  if (blank(path)) return ".";
  if (referenced.ends_with('/') && !path.ends_with('/')) path += '/';
  return path;
}

}  // namespace

std::optional<std::string> Project::real_folder(std::string_view path) const {
  std::string current = "/";
  int hops = 0;
  for (const std::string& e : split_separators(path)) {
    if (e.empty()) continue;
    const std::string next = join_path(current, e);
    if (private_fs_->folder_exists(next)) {
      current = next;
      continue;
    }
    // A folder link here: its path, relative to its own folder unless it starts at the root.
    auto item = private_fs_->item(current, e);
    if (!item || item->kind != ItemKind::Link || item->content_type != kFolderLinkType || !item->text) return std::nullopt;
    const std::string& text = *item->text;
    if (text.starts_with("ghidra:") || ++hops > 64) return std::nullopt;
    auto target = normalize_path(text.starts_with('/') ? text : join_path(current, text));
    if (!target) return std::nullopt;
    auto resolved = real_folder(*target);
    if (!resolved) return std::nullopt;
    current = *resolved;
  }
  return current;
}

std::optional<FileEntry> Project::real_file(std::string_view path) const {
  std::string wanted(path);
  for (int hops = 0; hops <= 64; ++hops) {
    const auto [parent, name] = split_path(wanted);
    const auto folder = real_folder(parent);
    if (!folder) return std::nullopt;
    auto entries = files(*folder);
    if (!entries) return std::nullopt;
    const auto it = std::ranges::find_if(*entries, [&, n = name](const FileEntry& f) { return f.name == n; });
    if (it == entries->end()) return std::nullopt;
    if (!it->link) return *it;
    // A link to a file in this project: relative to the folder it's in.
    if (it->link->folder || it->link->external) return std::nullopt;
    auto target = normalize_path(it->link->path.starts_with('/') ? it->link->path : join_path(*folder, it->link->path));
    if (!target) return std::nullopt;
    wanted = *target;
  }
  return std::nullopt;
}

Result<FileEntry> Project::create_link_file(std::string_view parent_path, std::string_view name, std::string_view target, bool relative,
                                            bool folder) {
  if (auto r = check_writable(); !r) return std::unexpected(r.error());
  std::string path(target);
  if (!path.starts_with('/')) return fail(Errc::InvalidArgument, "invalid absolute pathname specified: " + path);
  if (!folder && (path.ends_with('/') || path.ends_with("/.") || path.ends_with("/.."))) {
    return fail(Errc::InvalidArgument, "invalid file pathname specified: " + path);
  }
  auto normalized = normalize_path(path);
  if (!normalized) return std::unexpected(normalized.error());
  const std::string text = relative ? relative_link_path(*normalized, parent_path, folder) : *normalized;
  // getUniqueName, among the folder's files and folders.
  std::string unique(name);
  for (int i = 1; private_fs_->item(parent_path, unique) || private_fs_->folder_exists(join_path(parent_path, unique)); ++i) {
    unique = std::string(name) + "." + std::to_string(i);
  }
  auto item = private_fs_->create_text_item(parent_path, unique, folder ? kFolderLinkType : kProgramLinkType, text);
  if (!item) return std::unexpected(item.error());
  FileEntry e;
  e.path = join_path(parent_path, unique);
  e.name = unique;
  e.item = std::move(*item);
  e.link = FileEntry::Link{text, folder, false};
  return e;
}

Result<void> Project::rename(std::string_view path, std::string_view new_name) {
  if (auto r = check_writable(); !r) return r;
  const auto [parent, name] = split_path(path);
  if (private_fs_->folder_exists(path)) return private_fs_->move_folder(path, parent, new_name);
  return private_fs_->move_item(parent, name, parent, new_name);
}

Result<void> Project::move(std::string_view path, std::string_view new_parent_path) {
  if (auto r = check_writable(); !r) return r;
  if (!private_fs_->folder_exists(new_parent_path)) return fail(Errc::NotFound, "folder not found: " + std::string(new_parent_path));
  const auto [parent, name] = split_path(path);
  if (private_fs_->folder_exists(path)) return private_fs_->move_folder(path, new_parent_path, name);
  return private_fs_->move_item(parent, name, new_parent_path, name);
}

Result<void> Project::delete_file(std::string_view path) {
  if (auto r = check_writable(); !r) return r;
  const auto [parent, name] = split_path(path);
  const std::optional<std::string> file_id = private_fs_->indexed_file_id(parent, name);
  if (auto r = private_fs_->delete_item(parent, name); !r) return r;
  // GhidraFileData.delete: the file's per-user data goes with it.
  if (file_id && user_fs_ != nullptr && user_fs_->item("/", "udf_" + *file_id)) {
    if (auto r = user_fs_->delete_item("/", "udf_" + *file_id); !r) return r;
  }
  return {};
}

Result<void> Project::delete_folder(std::string_view path) {
  if (auto r = check_writable(); !r) return r;
  if (path == "/") return fail(Errc::InvalidArgument, "Root folder may not be deleted");
  auto subfolders = private_fs_->folder_names(path);
  if (!subfolders) return std::unexpected(subfolders.error());
  for (const std::string& sub : *subfolders) {
    if (auto r = delete_folder(join_path(path, sub)); !r) return r;
  }
  auto items = private_fs_->item_names(path, true);
  if (!items) return std::unexpected(items.error());
  for (const std::string& item : *items) {
    if (auto r = delete_file(join_path(path, item)); !r) return r;
  }
  return private_fs_->delete_folder(path);
}

}  // namespace geryon::project
