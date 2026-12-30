#include "geryon/project/filesystem.hh"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <random>
#include <cstdio>
#include <functional>
#include <limits>
#include <fstream>
#include <system_error>

#include "geryon/project/naming.hh"
#include "geryon/project/properties.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kIndexFile = "~index.dat";
constexpr std::string_view kJournalFile = "~journal.dat";
constexpr std::string_view kVersionPrefix = "VERSION=";
constexpr std::string_view kMd5Prefix = "MD5:";
constexpr std::string_view kNextIdPrefix = "NEXT-ID:";
constexpr std::string_view kItemIndent = "  ";
constexpr std::string_view kPropertyExt = ".prp";
constexpr std::string_view kHiddenItemPrefix = ".ghidra.";
constexpr std::string_view kDataDirExt = ".db";
constexpr std::size_t kMaxIndexFile = std::size_t{256} << 20;
// Ghidra's index "MD5" ends up as the digest of nothing: its digest() helper resets the
// MessageDigest on every line, so a valid index always carries this value.
constexpr std::string_view kIndexMd5 = "d41d8cd98f00b204e9800998ecf8427e";

// UnknownFolderItem.UNKNOWN_CONTENT_TYPE: no CONTENT_TYPE, or an unreadable property file.
constexpr std::string_view kUnknownContentType = "Unknown-File";

constexpr int kDatabaseFileType = 0;
constexpr int kDataFileType = 1;
constexpr int kLinkFileType = 2;

std::unexpected<Error> corrupt(const fs::path& where, const std::string& why) {
  return fail(Errc::Parse, where.string() + ": " + why);
}

/// BufferedReader.readLine: lines end at \n, \r or \r\n.
std::vector<std::string_view> read_lines(std::string_view text) {
  std::vector<std::string_view> lines;
  std::size_t pos = 0;
  while (pos < text.size()) {
    std::size_t end = text.find_first_of("\r\n", pos);
    if (end == std::string_view::npos) {
      lines.push_back(text.substr(pos));
      break;
    }
    lines.push_back(text.substr(pos, end - pos));
    pos = end + 1;
    if (text[end] == '\r' && pos < text.size() && text[pos] == '\n') ++pos;
  }
  return lines;
}

/// Java's String.split(regex) for a one-character separator: trailing empty strings go.
std::vector<std::string> java_split(std::string_view s, char sep) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    std::size_t end = s.find(sep, start);
    out.emplace_back(s.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
    if (end == std::string_view::npos) break;
    start = end + 1;
  }
  while (!out.empty() && out.back().empty()) out.pop_back();
  return out;
}

Result<std::string> slurp(const fs::path& path, std::size_t max_size) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return fail(Errc::NotFound, "cannot read " + path.string());
  std::string data;
  char buf[1 << 16];
  while (in.read(buf, sizeof buf) || in.gcount() > 0) {
    data.append(buf, static_cast<std::size_t>(in.gcount()));
    if (data.size() > max_size) return fail(Errc::Parse, path.string() + " is too large");
  }
  return data;
}

int count_hidden_prefix(std::string_view name) {
  int n = 0;
  while (static_cast<std::size_t>(n) < name.size() && name[static_cast<std::size_t>(n)] == '~') ++n;
  return n;
}

/// LocalFileSystem.escapeHiddenDirPrefixChars: double any leading '~'s.
std::string escape_hidden(std::string_view name) {
  return std::string(static_cast<std::size_t>(count_hidden_prefix(name)), '~') + std::string(name);
}

/// unescapeHiddenDirPrefixChars: nullopt for a hidden (odd '~' count) name.
std::optional<std::string> unescape_hidden(std::string_view name) {
  const int n = count_hidden_prefix(name);
  if (n % 2 == 1) return std::nullopt;
  return std::string(name.substr(static_cast<std::size_t>(n / 2)));
}

void sort_code_points(std::vector<std::string>& v) { std::ranges::sort(v); }  // UTF-8 bytes = code points

/// The versions of db.N.gbf files in a database directory, as Database.getFileVersions.
std::vector<int> buffer_file_versions(const fs::path& dir) {
  std::vector<int> versions;
  std::error_code ec;
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    const std::string n = e.path().filename().string();
    if (!n.starts_with("db.") || !n.ends_with(".gbf")) continue;
    const std::string_view digits(n.data() + 3, n.size() - 7);
    int v = 0;
    auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), v);
    if (err == std::errc{} && end == digits.data() + digits.size()) versions.push_back(v);
  }
  std::ranges::sort(versions);
  return versions;
}

}  // namespace

struct LocalFileSystem::Folder {
  struct Item {
    std::string storage;
    std::optional<std::string> file_id;
  };
  std::string name;
  Folder* parent = nullptr;
  std::map<std::string, std::unique_ptr<Folder>> folders;
  std::map<std::string, Item> items;
};

LocalFileSystem::~LocalFileSystem() = default;

std::string_view fs_kind_name(FsKind kind) {
  switch (kind) {
    case FsKind::IndexedV1: return "IndexedV1LocalFileSystem";
    case FsKind::IndexedV0: return "IndexedLocalFileSystem";
    case FsKind::Mangled: return "MangledLocalFileSystem";
  }
  return "?";
}

std::string_view item_kind_name(ItemKind kind) {
  switch (kind) {
    case ItemKind::Database: return "database";
    case ItemKind::DataFile: return "datafile";
    case ItemKind::Link: return "link";
    case ItemKind::Unknown: return "unknown";
  }
  return "?";
}

std::pair<std::string, std::string> split_path(std::string_view path) {
  const std::size_t i = path.rfind('/');
  if (i == std::string_view::npos) return {"/", std::string(path)};
  return {i == 0 ? "/" : std::string(path.substr(0, i)), std::string(path.substr(i + 1))};
}

std::string join_path(std::string_view folder, std::string_view name) {
  return folder == "/" ? "/" + std::string(name) : std::string(folder) + "/" + std::string(name);
}

Result<std::unique_ptr<LocalFileSystem>> LocalFileSystem::open(const fs::path& root) {
  std::error_code ec;
  if (!fs::is_directory(root, ec)) return fail(Errc::NotFound, "file system directory not found: " + root.string());
  std::unique_ptr<LocalFileSystem> lfs(new LocalFileSystem);
  lfs->root_ = root;

  int version = -1;
  const fs::path index = root / kIndexFile;
  if (fs::exists(index, ec)) {
    // readIndexVersion: an empty index counts as version 0 (and then fails to read).
    if (fs::file_size(index, ec) == 0) {
      version = 0;
    } else {
      auto data = slurp(index, kMaxIndexFile);
      if (!data) return std::unexpected(data.error());
      const auto lines = read_lines(*data);
      const std::string_view first = lines.empty() ? std::string_view{} : lines.front();
      if (first.starts_with(kVersionPrefix)) {
        int v = 0;
        const auto digits = first.substr(kVersionPrefix.size());
        auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), v);
        version = err == std::errc{} && end == digits.data() + digits.size() ? v : -2;
      } else {
        version = first.empty() ? -1 : 0;
      }
    }
  } else {
    // An index-less directory of storage folders (two hex digits) has lost its index;
    // Ghidra rebuilds that, but only when it may write.
    bool storage_dirs = false;
    bool hidden_files = false;
    std::error_code entry_ec;  // a failed stat only means "not that kind of entry"
    for (const auto& e : fs::directory_iterator(root, ec)) {
      const std::string n = e.path().filename().string();
      if (e.is_directory(entry_ec) && n.size() == 2 && std::isxdigit(static_cast<unsigned char>(n[0])) &&
          std::isxdigit(static_cast<unsigned char>(n[1]))) {
        for (const auto& f : fs::directory_iterator(e.path(), ec)) {
          if (f.path().extension() == kPropertyExt) storage_dirs = true;
        }
      }
      if (e.is_regular_file(entry_ec) && n.starts_with('~')) hidden_files = true;
    }
    if (storage_dirs) return corrupt(root, "the file system index is missing; Ghidra can rebuild it when it opens the project");
    if (hidden_files) return corrupt(root, "unsupported file system schema");
    lfs->kind_ = FsKind::Mangled;
    return lfs;
  }
  if (version == 1) {
    lfs->kind_ = FsKind::IndexedV1;
  } else if (version == 0) {
    lfs->kind_ = FsKind::IndexedV0;
  } else {
    return corrupt(index, "unsupported file system index version (a newer Ghidra wrote it)");
  }
  if (auto r = lfs->load_index(version); !r) return std::unexpected(r.error());
  if (auto r = lfs->replay_journal(); !r) return std::unexpected(r.error());
  return lfs;
}

Result<LocalFileSystem::Folder*> LocalFileSystem::folder(std::string_view path, bool create, bool create_all) const {
  if (!path.starts_with('/')) return fail(Errc::NotFound, "invalid folder path: " + std::string(path));
  Folder* f = index_root_.get();
  if (path.size() == 1) return f;
  const auto names = java_split(path.substr(1), '/');
  for (std::size_t i = 0; i < names.size(); ++i) {
    auto it = f->folders.find(names[i]);
    if (it == f->folders.end()) {
      if (!(create_all || (create && i + 1 == names.size()))) {
        return fail(Errc::NotFound, "folder not found: " + std::string(path));
      }
      auto sub = std::make_unique<Folder>();
      sub->name = names[i];
      sub->parent = f;
      it = f->folders.emplace(names[i], std::move(sub)).first;
    }
    f = it->second.get();
  }
  return f;
}

Result<void> LocalFileSystem::load_index(int expected_version) {
  const fs::path index = root_ / kIndexFile;
  auto data = slurp(index, kMaxIndexFile);
  if (!data) return std::unexpected(data.error());
  if (data->empty()) return corrupt(index, "empty file system index");
  index_root_ = std::make_unique<Folder>();
  index_root_->name = "";
  const auto lines = read_lines(*data);
  std::size_t i = 0;
  if (!lines.empty() && lines[0].starts_with(kVersionPrefix)) ++i;
  else if (expected_version != 0) return corrupt(index, "file system index has no version");
  std::optional<std::string> md5, next_id;
  Folder* current = nullptr;
  for (; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    if (line.starts_with(kMd5Prefix)) {
      md5 = std::string(line.substr(kMd5Prefix.size()));
    } else if (line.starts_with(kNextIdPrefix)) {
      md5.reset();
      next_id = std::string(line.substr(kNextIdPrefix.size()));
    } else {
      md5.reset();
      next_id.reset();
      if (line.starts_with('/')) {
        auto f = folder(line, true, false);
        if (!f) return corrupt(index, "folder before its parent: " + std::string(line));
        current = *f;
        continue;
      }
      // Java strips the two-character indent without checking it.
      if (line.size() < kItemIndent.size() || current == nullptr) return corrupt(index, "invalid file system index");
      const std::string_view entry = line.substr(kItemIndent.size());
      const std::size_t colon = entry.find(':');
      if (colon == std::string_view::npos) return corrupt(index, "invalid file system index");
      Folder::Item item{std::string(entry.substr(0, colon)), std::nullopt};
      std::string name(entry.substr(colon + 1));
      if (kind_ == FsKind::IndexedV1) {
        if (const std::size_t c = name.find(':'); c != std::string::npos && c > 0) {
          item.file_id = name.substr(c + 1);
          name.resize(c);
        }
      }
      current->items[name] = std::move(item);
    }
  }
  unsigned long long id = 0;
  if (!next_id || next_id->empty() ||
      std::from_chars(next_id->data(), next_id->data() + next_id->size(), id, 16).ec != std::errc{}) {
    return corrupt(index, "invalid file system index (NEXT-ID)");
  }
  next_id_ = id;
  if (!md5 || *md5 != kIndexMd5) return corrupt(index, "invalid file system index (MD5)");
  return {};
}

Result<void> LocalFileSystem::replay_journal() {
  const fs::path journal = root_ / kJournalFile;
  std::error_code ec;
  if (!fs::exists(journal, ec)) return {};
  auto data = slurp(journal, kMaxIndexFile);
  if (!data) return std::unexpected(data.error());
  int n = 0;
  auto bad = [&](const std::string& why) {
    return corrupt(journal, "index journal (" + std::to_string(n) + ") - unable to replay: " + why);
  };
  for (std::string_view line : read_lines(*data)) {
    ++n;
    const auto args = java_split(line, ':');
    if (args.empty()) return bad("empty entry");
    auto arg = [&](std::size_t i) -> Result<std::string> {
      if (i >= args.size()) return fail(Errc::Parse, "missing argument");
      return args[i];
    };
    const std::string& cmd = args[0];
    if (cmd == "FADD") {
      auto p = arg(1);
      if (!p) return bad(p.error().message);
      auto [parent_path, name] = split_path(*p);
      auto parent = folder(parent_path, false, true);
      if (!parent) return bad(parent.error().message);
      if ((*parent)->folders.contains(name)) return bad("folder already exists: " + *p);
      auto sub = std::make_unique<Folder>();
      sub->name = name;
      sub->parent = *parent;
      (*parent)->folders.emplace(name, std::move(sub));
    } else if (cmd == "FDEL") {
      auto p = arg(1);
      if (!p) return bad(p.error().message);
      auto f = folder(*p, false, false);
      if (!f) return bad(f.error().message);
      if ((*f)->parent == nullptr) return bad("cannot delete the root folder");
      (*f)->parent->folders.erase((*f)->name);
    } else if (cmd == "FMV") {
      auto from = arg(1), to = arg(2);
      if (!from || !to) return bad("missing argument");
      auto f = folder(*from, false, false);
      if (!f || (*f)->parent == nullptr) return bad("folder not found: " + *from);
      auto [parent_path, name] = split_path(*to);
      auto parent = folder(parent_path, false, true);
      if (!parent) return bad(parent.error().message);
      if ((*parent)->folders.contains(name)) return bad("folder already exists: " + *to);
      for (Folder* a = *parent; a != nullptr; a = a->parent) {
        if (a == *f) return bad("folder moved into itself: " + *to);
      }
      auto node = std::move((*f)->parent->folders.at((*f)->name));
      (*f)->parent->folders.erase((*f)->name);
      node->name = name;
      node->parent = *parent;
      (*parent)->folders.emplace(name, std::move(node));
    } else if (cmd == "IADD") {
      auto storage_name = arg(1), p = arg(2);
      if (!storage_name || !p) return bad("missing argument");
      auto [parent_path, name] = split_path(*p);
      auto parent = folder(parent_path, false, true);
      if (!parent) return bad(parent.error().message);
      if ((*parent)->items.contains(name)) return bad("item already exists: " + *p);
      (*parent)->items[name] = Folder::Item{*storage_name, std::nullopt};
      // bumpNextFileIndexID: replayed adds advance NEXT-ID past their storage.
      unsigned long long sid = 0;
      if (std::from_chars(storage_name->data(), storage_name->data() + storage_name->size(), sid, 16).ec == std::errc{}) {
        next_id_ = std::max<std::uint64_t>(next_id_, sid + 1);
      }
    } else if (cmd == "IDEL") {
      auto p = arg(1);
      if (!p) return bad(p.error().message);
      auto [parent_path, name] = split_path(*p);
      auto parent = folder(parent_path, false, false);
      if (!parent || (*parent)->items.erase(name) == 0) return bad("item not found: " + *p);
    } else if (cmd == "IMV") {
      auto from = arg(1), to = arg(2);
      if (!from || !to) return bad("missing argument");
      auto [old_parent_path, old_name] = split_path(*from);
      auto old_parent = folder(old_parent_path, false, false);
      if (!old_parent) return bad(old_parent.error().message);
      auto it = (*old_parent)->items.find(old_name);
      if (it == (*old_parent)->items.end()) return bad("item not found: " + *from);
      auto [new_parent_path, new_name] = split_path(*to);
      auto new_parent = folder(new_parent_path, false, true);
      if (!new_parent) return bad(new_parent.error().message);
      if ((*new_parent)->items.contains(new_name)) return bad("item already exists: " + *to);
      Folder::Item item = it->second;
      (*old_parent)->items.erase(it);
      (*new_parent)->items[new_name] = std::move(item);
    } else if (cmd == "IDSET") {
      auto p = arg(1), id = arg(2);
      if (!p || !id) return bad("missing argument");
      auto [parent_path, name] = split_path(*p);
      auto parent = folder(parent_path, false, false);
      if (!parent) return bad(parent.error().message);
      auto it = (*parent)->items.find(name);
      if (it == (*parent)->items.end()) return bad("item not found: " + *p);
      it->second.file_id = *id;
    } else {
      return bad("unknown command");
    }
  }
  return {};
}

bool LocalFileSystem::folder_exists(std::string_view folder_path) const {
  if (kind_ == FsKind::Mangled) {
    auto d = mangled_dir(folder_path);
    std::error_code ec;
    return d && fs::is_directory(*d, ec);
  }
  return folder(folder_path, false, false).has_value();
}

Result<fs::path> LocalFileSystem::mangled_dir(std::string_view folder_path) const {
  if (!folder_path.starts_with('/')) return fail(Errc::NotFound, "invalid folder path: " + std::string(folder_path));
  if (folder_path == "/") return root_;
  std::string rel;
  for (const auto& e : java_split(folder_path.substr(1), '/')) rel += "/" + escape_hidden(e);
  return root_ / mangle(rel).substr(1);
}

Result<std::vector<std::string>> LocalFileSystem::folder_names(std::string_view folder_path) const {
  std::vector<std::string> out;
  if (kind_ == FsKind::Mangled) {
    auto dir = mangled_dir(folder_path);
    if (!dir) return std::unexpected(dir.error());
    std::error_code ec, entry_ec;
    for (const auto& e : fs::directory_iterator(*dir, ec)) {
      if (!e.is_directory(entry_ec)) continue;
      if (auto n = unescape_hidden(demangle(e.path().filename().string()))) out.push_back(*n);
    }
    if (ec) return fail(Errc::NotFound, "folder " + std::string(folder_path) + " not found");
  } else {
    auto f = folder(folder_path, false, false);
    if (!f) return std::unexpected(f.error());
    for (const auto& [name, _] : (*f)->folders) out.push_back(name);
  }
  sort_code_points(out);
  return out;
}

Result<std::vector<std::string>> LocalFileSystem::item_names(std::string_view folder_path, bool include_hidden) const {
  std::vector<std::string> out;
  if (kind_ == FsKind::Mangled) {
    auto dir = mangled_dir(folder_path);
    if (!dir) return std::unexpected(dir.error());
    std::error_code ec, entry_ec;
    for (const auto& e : fs::directory_iterator(*dir, ec)) {
      const std::string fname = e.path().filename().string();
      if (!fname.ends_with(kPropertyExt) || !e.is_regular_file(entry_ec)) continue;
      // isValidMangledName: no upper case in a mangled name.
      if (mangle(demangle(fname)) != fname) continue;
      auto n = unescape_hidden(demangle(fname.substr(0, fname.size() - kPropertyExt.size())));
      if (n && (include_hidden || !n->starts_with(kHiddenItemPrefix))) out.push_back(*n);
    }
    if (ec) return fail(Errc::NotFound, "folder " + std::string(folder_path) + " not found");
  } else {
    auto f = folder(folder_path, false, false);
    if (!f) return std::unexpected(f.error());
    for (const auto& [name, _] : (*f)->items) {
      if (include_hidden || !name.starts_with(kHiddenItemPrefix)) out.push_back(name);
    }
  }
  sort_code_points(out);
  return out;
}

std::optional<std::string> LocalFileSystem::indexed_file_id(std::string_view folder_path, std::string_view name) const {
  if (kind_ == FsKind::Mangled) return std::nullopt;
  auto f = folder(folder_path, false, false);
  if (!f) return std::nullopt;
  auto it = (*f)->items.find(std::string(name));
  return it == (*f)->items.end() ? std::nullopt : it->second.file_id;
}

Result<std::pair<fs::path, std::string>> LocalFileSystem::storage(std::string_view folder_path,
                                                                  std::string_view name) const {
  if (kind_ == FsKind::Mangled) {
    auto dir = mangled_dir(folder_path);
    if (!dir) return std::unexpected(dir.error());
    return std::pair{*dir, mangle(escape_hidden(name))};
  }
  auto f = folder(folder_path, false, false);
  if (!f) return std::unexpected(f.error());
  auto it = (*f)->items.find(std::string(name));
  if (it == (*f)->items.end()) return fail(Errc::NotFound, "no item " + join_path(folder_path, name));
  const std::string& s = it->second.storage;
  // The storage directory is the storage name's 3rd- and 2nd-last characters ("00000027" -> "02").
  if (s.size() < 3) return corrupt(root_, "bad storage name '" + s + "'");
  return std::pair{root_ / s.substr(s.size() - 3, 2), s};
}

Result<ItemInfo> LocalFileSystem::item(std::string_view folder_path, std::string_view name) const {
  auto st = storage(folder_path, name);
  if (!st) return std::unexpected(st.error());
  const auto& [dir, storage_name] = *st;
  ItemInfo info;
  info.property_file = dir / (storage_name + std::string(kPropertyExt));
  info.data_dir = dir / ("~" + escape_hidden(storage_name) + std::string(kDataDirExt));
  std::error_code ec;
  if (!fs::is_regular_file(info.property_file, ec)) {
    return fail(Errc::NotFound, join_path(folder_path, name) + ": property file missing");
  }
  auto props = PropertyFile::read(info.property_file);
  if (!props) {
    // Java substitutes an unknown item for an unreadable property file.
    info.content_type = kUnknownContentType;
    return info;
  }
  info.file_id = props->get_string("FILE_ID");
  info.content_type = props->get_string("CONTENT_TYPE", kUnknownContentType);
  info.content_type_version = props->get_int("CONTENT_TYPE_VERSION", 1);
  info.read_only = props->get_bool("READ_ONLY", false);
  info.checkout_id = props->get_long("CHECKOUT_ID", -1);
  info.checkout_version = props->get_int("CHECKOUT_VERSION", -1);
  info.local_checkout_version = props->get_int("LOCAL_CHECKOUT_VERSION", -1);
  const int file_type = props->get_int("FILE_TYPE", std::numeric_limits<int>::min());
  // No FILE_TYPE: an item left half-created. Ghidra removes it (or, read-only, gives up).
  if (file_type == std::numeric_limits<int>::min()) {
    return fail(Errc::NotFound, join_path(folder_path, name) + ": item has no file type");
  }
  info.file_type = file_type;
  if (file_type == kDatabaseFileType) {
    const auto versions = buffer_file_versions(info.data_dir);
    if (versions.empty()) {
      info.kind = ItemKind::Unknown;  // Java: "Database files not found" -> unknown item
      return info;
    }
    info.kind = ItemKind::Database;
    info.version = versions.back();
    info.length = static_cast<std::int64_t>(
        fs::file_size(info.data_dir / ("db." + std::to_string(versions.back()) + ".gbf"), ec));
  } else if (file_type == kDataFileType) {
    const fs::path data = info.data_dir / "data.1.gdf";
    if (!fs::is_regular_file(data, ec)) return info;  // unknown
    info.kind = ItemKind::DataFile;
    info.version = 1;
    info.length = static_cast<std::int64_t>(fs::file_size(data, ec));
  } else if (file_type == kLinkFileType) {
    info.kind = ItemKind::Link;
    info.version = 1;
    info.text = props->get_string("TEXT");
  }
  return info;
}

// --- Writing ----------------------------------------------------------------------

Result<void> LocalFileSystem::create(const fs::path& root) {
  std::error_code ec;
  fs::create_directories(root, ec);
  if (ec) return fail(Errc::Io, "can't create " + root.string() + ": " + ec.message());
  if (!fs::is_empty(root, ec)) return fail(Errc::InvalidArgument, root.string() + " is not empty");
  LocalFileSystem lfs;
  lfs.root_ = root;
  lfs.kind_ = FsKind::IndexedV1;
  lfs.index_root_ = std::make_unique<Folder>();
  return lfs.write_index();
}

Result<std::vector<std::string>> LocalFileSystem::rebuild_index(const fs::path& root) {
  LocalFileSystem lfs;
  lfs.root_ = root;
  lfs.kind_ = FsKind::IndexedV1;
  lfs.index_root_ = std::make_unique<Folder>();
  std::vector<std::string> problems;
  std::error_code ec;
  std::vector<fs::path> dirs;
  for (const auto& e : fs::directory_iterator(root, ec)) {
    if (e.is_directory(ec)) dirs.push_back(e.path());
  }
  std::ranges::sort(dirs);
  for (const fs::path& dir : dirs) {
    std::vector<fs::path> files;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
      if (e.is_regular_file(ec) && e.path().extension() == kPropertyExt) files.push_back(e.path());
    }
    std::ranges::sort(files);
    for (const fs::path& f : files) {
      auto pf = PropertyFile::read(f);
      const auto name = pf ? pf->get_string("NAME") : std::nullopt;
      const auto parent_path = pf ? pf->get_string("PARENT") : std::nullopt;
      if (!name || !parent_path) {
        problems.push_back("Invalid item property file: " + f.string());
        continue;
      }
      auto parent = lfs.folder(*parent_path, false, true);
      if (!parent) {
        problems.push_back("Item property file contains invalid parent path:" + f.string());
        continue;
      }
      const std::string storage_name = f.stem().string();
      if (auto clash = (*parent)->items.find(*name); clash != (*parent)->items.end()) {
        if (storage_name.compare(clash->second.storage) <= 0) continue;  // the older one is the orphan
      }
      (*parent)->items[*name] = Folder::Item{storage_name, pf->get_string("FILE_ID")};
      unsigned long long sid = 0;
      if (std::from_chars(storage_name.data(), storage_name.data() + storage_name.size(), sid, 16).ec == std::errc{}) {
        lfs.next_id_ = std::max<std::uint64_t>(lfs.next_id_, sid + 1);
      }
    }
  }
  const fs::path err = root / "~rebuild.err";
  fs::remove(err, ec);
  if (!problems.empty()) {
    std::ofstream out(err);
    for (const std::string& p : problems) out << p << "\n";
  }
  if (auto r = lfs.write_index(); !r) return std::unexpected(r.error());
  return problems;
}

Result<void> LocalFileSystem::check_writable() const {
  if (kind_ != FsKind::IndexedV1) {
    return fail(Errc::Unsupported, std::string(fs_kind_name(kind_)) + " file systems are read-only in Geryon (" + root_.string() + ")");
  }
  return {};
}

std::string LocalFileSystem::folder_path_of(const Folder& folder) {
  if (folder.parent == nullptr) return "/";
  std::string parent = folder_path_of(*folder.parent);
  return parent == "/" ? "/" + folder.name : parent + "/" + folder.name;
}

Result<void> LocalFileSystem::write_index() {
  // IndexedLocalFileSystem.writeIndex: version, folders depth first with their items, NEXT-ID,
  // and an MD5 line that is always that of no input (Java's digest() resets per line).
  std::string text = std::string(kVersionPrefix) + "1\n";
  std::function<void(const Folder&)> folder_lines = [&](const Folder& f) {
    text += folder_path_of(f) + "\n";
    for (const auto& [name, item] : f.items) {
      text += std::string(kItemIndent) + item.storage + ":" + name;
      if (item.file_id) text += ":" + *item.file_id;
      text += "\n";
    }
    for (const auto& [name, sub] : f.folders) folder_lines(*sub);
  };
  folder_lines(*index_root_);
  char id[32];
  std::snprintf(id, sizeof id, "%llx", static_cast<unsigned long long>(next_id_));
  text += std::string(kNextIdPrefix) + id + "\n" + std::string(kMd5Prefix) + std::string(kIndexMd5) + "\n";

  const fs::path tmp = root_ / "~index.tmp", index = root_ / kIndexFile, bak = root_ / "~index.bak";
  const fs::path journal = root_ / kJournalFile, journal_bak = root_ / "~journal.bak";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << text;
    if (!out) return fail(Errc::Io, "error occurred while writing filesystem index: " + tmp.string());
  }
  std::error_code ec;
  fs::remove(bak, ec);
  fs::remove(journal_bak, ec);
  if (fs::exists(index, ec)) {
    fs::rename(index, bak, ec);
    if (ec) return fail(Errc::Io, "failed to backup filesystem index: " + index.string());
    if (fs::exists(journal, ec)) {
      fs::rename(journal, journal_bak, ec);
      if (ec) {
        fs::rename(bak, index, ec);
        return fail(Errc::Io, "failed to backup filesystem journal: " + journal.string());
      }
    }
  }
  fs::rename(tmp, index, ec);
  if (ec) {
    std::error_code ignore;
    fs::rename(bak, index, ignore);
    fs::rename(journal_bak, journal, ignore);
    return fail(Errc::Io, "failed to update filesystem index: " + index.string());
  }
  return {};
}

Result<void> LocalFileSystem::set_item_path(const fs::path& property_file, std::string_view parent_path, std::string_view name) {
  auto pf = PropertyFile::read(property_file);
  if (!pf) return std::unexpected(pf.error());
  pf->put_string("NAME", name);
  pf->put_string("PARENT", parent_path);
  return pf->write(property_file);
}

Result<void> LocalFileSystem::update_item_paths(const Folder& folder) {
  const std::string path = folder_path_of(folder);
  for (const auto& [name, item] : folder.items) {
    auto st = storage(path, name);
    if (!st) return std::unexpected(st.error());
    if (auto r = set_item_path(st->first / (st->second + std::string(kPropertyExt)), path, name); !r) return r;
  }
  for (const auto& [name, sub] : folder.folders) {
    if (auto r = update_item_paths(*sub); !r) return r;
  }
  return {};
}

Result<void> LocalFileSystem::create_folder(std::string_view parent_path, std::string_view name) {
  if (auto r = check_writable(); !r) return r;
  if (auto r = check_folder_path(parent_path); !r) return r;
  if (auto r = check_item_name(name); !r) return r;
  auto parent = folder(parent_path, false, true);
  if (!parent) return std::unexpected(parent.error());
  if ((*parent)->folders.contains(std::string(name))) return write_index();  // parents may be new
  auto sub = std::make_unique<Folder>();
  sub->name = std::string(name);
  sub->parent = *parent;
  (*parent)->folders.emplace(std::string(name), std::move(sub));
  return write_index();
}

namespace {

/// FileIDFactory.createFileID's shape: four address bytes and a port in hex, then nanoseconds.
/// Ghidra only needs it to be unique, so the address and port are random here.
std::string new_file_id() {
  std::random_device random;
  std::string id;
  char part[24];
  for (int i = 0; i < 4; ++i) {
    std::snprintf(part, sizeof part, "%x", random() & 0xff);
    id += part;
  }
  std::snprintf(part, sizeof part, "%x", 1024 + random() % 64512);
  id += part;
  const auto nanos = std::chrono::steady_clock::now().time_since_epoch();
  id += std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(nanos).count());
  return id;
}

}  // namespace

Result<ItemInfo> LocalFileSystem::create_item(std::string_view folder_path, std::string_view name, std::string_view content_type, int file_type,
                                              const std::function<void(PropertyFile&)>& fill) {
  if (auto r = check_writable(); !r) return std::unexpected(r.error());
  if (auto r = check_folder_path(folder_path); !r) return std::unexpected(r.error());
  if (auto r = check_item_name(name); !r) return std::unexpected(r.error());
  if (content_type.empty()) return fail(Errc::InvalidArgument, "Missing content-type");
  auto parent = folder(folder_path, false, true);
  if (!parent) return std::unexpected(parent.error());
  // IndexedLocalFileSystem.allocateItemStorage checks the items only: a file may share a folder's
  // name.
  if ((*parent)->items.contains(std::string(name))) return fail(Errc::InvalidArgument, join_path(folder_path, name) + " already exists.");
  // IndexedLocalFileSystem.getNextStorageName: the next id in hex, eight digits.
  char storage[32];
  std::snprintf(storage, sizeof storage, "%08llx", static_cast<unsigned long long>(next_id_));
  const std::string storage_name = storage;
  const std::string file_id = new_file_id();
  const fs::path dir = root_ / storage_name.substr(storage_name.size() - 3, 2);
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  PropertyFile props;
  props.put_string("NAME", name);
  props.put_string("PARENT", folder_path_of(**parent));
  props.put_string("FILE_ID", file_id);
  props.put_int("FILE_TYPE", file_type);
  props.put_bool("READ_ONLY", false);
  props.put_string("CONTENT_TYPE", content_type);
  fill(props);
  const fs::path property_file = dir / (storage_name + std::string(kPropertyExt));
  if (auto r = props.write(property_file); !r) return std::unexpected(r.error());
  ++next_id_;
  (*parent)->items[std::string(name)] = Folder::Item{storage_name, file_id};
  if (auto r = write_index(); !r) {
    (*parent)->items.erase(std::string(name));
    fs::remove(property_file, ec);
    return std::unexpected(r.error());
  }
  ItemInfo info;
  info.file_type = file_type;
  info.file_id = file_id;
  info.content_type = std::string(content_type);
  info.property_file = property_file;
  info.data_dir = dir / ("~" + escape_hidden(storage_name) + std::string(kDataDirExt));
  return info;
}

Result<ItemInfo> LocalFileSystem::create_database_item(std::string_view folder_path, std::string_view name,
                                                       std::string_view content_type) {
  auto info = create_item(folder_path, name, content_type, kDatabaseFileType, [](PropertyFile&) {});
  if (!info) return info;
  info->kind = ItemKind::Database;
  info->version = 0;
  return info;
}

Result<ItemInfo> LocalFileSystem::create_text_item(std::string_view folder_path, std::string_view name, std::string_view content_type,
                                                   std::string_view text) {
  // LocalTextDataItem: the text in the property file, and no data directory.
  if (text.find_first_not_of(" \t\n\v\f\r") == std::string_view::npos) return fail(Errc::InvalidArgument, "Missing text data");
  auto info = create_item(folder_path, name, content_type, kLinkFileType, [&](PropertyFile& props) { props.put_string("TEXT", text); });
  if (!info) return info;
  info->kind = ItemKind::Link;
  info->version = 1;
  info->text = std::string(text);
  return info;
}

Result<void> LocalFileSystem::delete_folder(std::string_view folder_path) {
  if (auto r = check_writable(); !r) return r;
  if (folder_path == "/") return fail(Errc::InvalidArgument, "Root folder may not be deleted");
  auto f = folder(folder_path, false, false);
  if (!f) return {};  // already gone
  if (!(*f)->folders.empty() || !(*f)->items.empty()) return fail(Errc::InvalidArgument, std::string(folder_path) + " is not empty");
  (*f)->parent->folders.erase((*f)->name);
  return write_index();
}

Result<void> LocalFileSystem::move_folder(std::string_view folder_path, std::string_view new_parent_path,
                                          std::string_view new_name) {
  if (auto r = check_writable(); !r) return r;
  if (auto r = check_folder_path(new_parent_path); !r) return r;
  if (auto r = check_item_name(new_name); !r) return r;
  auto f = folder(folder_path, false, false);
  if (!f) return std::unexpected(f.error());
  if ((*f)->parent == nullptr) return fail(Errc::InvalidArgument, "the root folder can't be moved");
  auto parent = folder(new_parent_path, false, true);
  if (!parent) return std::unexpected(parent.error());
  for (Folder* a = *parent; a != nullptr; a = a->parent) {
    if (a == *f) return fail(Errc::InvalidArgument, "a folder can't move into itself: " + std::string(new_parent_path));
  }
  if ((*parent)->folders.contains(std::string(new_name))) {
    return fail(Errc::InvalidArgument, join_path(new_parent_path, new_name) + " already exists.");
  }
  auto node = std::move((*f)->parent->folders.at((*f)->name));
  (*f)->parent->folders.erase((*f)->name);
  node->name = std::string(new_name);
  node->parent = *parent;
  Folder* moved = (*parent)->folders.emplace(std::string(new_name), std::move(node)).first->second.get();
  if (auto r = write_index(); !r) return r;
  return update_item_paths(*moved);
}

Result<void> LocalFileSystem::move_item(std::string_view folder_path, std::string_view name, std::string_view new_folder_path,
                                        std::string_view new_name) {
  if (auto r = check_writable(); !r) return r;
  if (folder_path == new_folder_path && name == new_name) return {};
  if (auto r = check_folder_path(new_folder_path); !r) return r;
  if (auto r = check_item_name(new_name); !r) return r;
  auto from = folder(folder_path, false, false);
  if (!from) return std::unexpected(from.error());
  auto it = (*from)->items.find(std::string(name));
  if (it == (*from)->items.end()) return fail(Errc::NotFound, "Item not found: " + join_path(folder_path, name));
  auto to = folder(new_folder_path, false, true);
  if (!to) return std::unexpected(to.error());
  if ((*to)->items.contains(std::string(new_name))) return fail(Errc::InvalidArgument, "Item already exists: " + std::string(new_name));
  auto st = storage(folder_path, name);
  if (!st) return std::unexpected(st.error());
  if (auto r = set_item_path(st->first / (st->second + std::string(kPropertyExt)), new_folder_path, new_name); !r) return r;
  Folder::Item item = it->second;
  (*from)->items.erase(it);
  (*to)->items[std::string(new_name)] = std::move(item);
  return write_index();
}

Result<void> LocalFileSystem::delete_item(std::string_view folder_path, std::string_view name) {
  if (auto r = check_writable(); !r) return r;
  auto info = item(folder_path, name);
  if (!info) return std::unexpected(info.error());
  std::error_code ec;
  fs::remove_all(info->data_dir, ec);
  if (ec) return fail(Errc::Io, "can't delete " + info->data_dir.string() + ": " + ec.message());
  fs::remove(info->property_file, ec);
  if (ec) return fail(Errc::Io, "can't delete " + info->property_file.string() + ": " + ec.message());
  auto f = folder(folder_path, false, false);
  if (f) (*f)->items.erase(std::string(name));
  return write_index();
}

}  // namespace geryon::project
