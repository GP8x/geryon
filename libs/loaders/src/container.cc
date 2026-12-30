#include "geryon/loaders/container.hh"

#include <algorithm>
#include <tuple>
#include <memory>
#include <cctype>
#include <filesystem>
#include <utility>

#include "geryon/base/hash.hh"
#include "geryon/formats/coff/archive.hh"
#include "macho/dyld_cache.hh"
#include "java_hash.hh"

namespace geryon::loaders {

namespace coff = formats::coff;

namespace {

/// FSUtilities.splitPath: the parts between slashes (backslashes too), trailing empty ones
/// dropped as String.split drops them; a path without one is a part of its own, even empty.
std::vector<std::string> split_path(std::string path) {
  std::ranges::replace(path, '\\', '/');
  if (path.find('/') == std::string::npos) return {path};
  std::vector<std::string> parts;
  for (std::size_t start = 0;;) {
    const std::size_t slash = path.find('/', start);
    parts.push_back(path.substr(start, slash == std::string::npos ? std::string::npos : slash - start));
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  while (!parts.empty() && parts.back().empty()) parts.pop_back();
  return parts;
}

/// FileSystemIndexHelper: entries stored by path, their parents made as needed, each directory's
/// listing a HashMap by name.
class Index {
 public:
  Index() {
    entries_.push_back({"", "/", true});
    listings_.emplace_back();
  }

  /// storeFile(path, getFileCount(), false, length, …).
  void store_file(const std::string& path, std::uint64_t offset, std::uint64_t length) {
    const std::size_t number = entries_.size();  // the file count, before any parent is made
    const std::vector<std::string> parts = split_path(path);
    if (parts.empty()) return;  // the root
    std::size_t parent = 0;
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
      if (parts[i].empty()) continue;
      const auto found = names_[parent].find(parts[i]);
      parent = found != names_[parent].end() ? found->second : add(parent, parts[i], true, 0, 0);
    }
    // doStoreFile's check, after the missing folders are made: the root, folders and files.
    if (entries_.size() > kMaxFileEntries) throw IoError("Too many file entries: " + std::to_string(entries_.size()));
    const std::string& last = parts.back();
    add(parent, names_[parent].contains(last) ? last + "[" + std::to_string(number) + "]" : last, false, offset, length);
  }

  [[nodiscard]] std::vector<Container::Entry> finish() && {
    for (std::size_t i = 0; i < entries_.size(); ++i) {
      for (const auto& [name, index] : listings_[i].ordered()) entries_[i].listing.push_back(index);
    }
    return std::move(entries_);
  }

 private:
  std::size_t add(std::size_t parent, const std::string& name, bool directory, std::uint64_t offset, std::uint64_t length) {
    const std::string& base = entries_[parent].path;
    entries_.push_back({name, (base == "/" ? base : base + "/") + name, directory, offset, length});
    listings_.emplace_back();
    names_.resize(entries_.size());
    const std::size_t index = entries_.size() - 1;
    listings_[parent].put(name, index, detail::java_string_hash(name));  // a name taken twice keeps its place, the later entry
    names_[parent][name] = index;
    return index;
  }

  std::vector<Container::Entry> entries_;
  std::vector<detail::JavaHashMap<std::string, std::size_t>> listings_;
  std::vector<std::map<std::string, std::size_t>> names_{1};
};

}  // namespace

ByteProvider Container::open(const Entry& file) const {
  if (make_) return make_(file);
  return provider_.member(file.offset, file.length, file.name, type_, file.path);
}

std::vector<std::byte> Container::peek(const Entry& file, std::size_t n) const {
  if (peek_) return peek_(file, n);
  const ByteProvider bytes = open(file);
  const auto all = bytes.bytes();
  return {all.begin(), all.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(n, all.size()))};
}

std::vector<std::vector<std::byte>> Container::peek_all(std::size_t n, const std::atomic<bool>* stop) const {
  if (peek_all_) return peek_all_(n, stop);
  std::vector<std::vector<std::byte>> out(entries_.size());
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    if (stop != nullptr && stop->load()) break;
    if (entries_[i].directory) continue;
    try {
      out[i] = peek(entries_[i], n);
    } catch (const IoError&) {
    } catch (const ContainerFailure&) {
    }
  }
  return out;
}

std::string Container::fsrl(const Entry& file) const {
  return provider_.fsrl().empty() ? std::string() : root_fsrl() + fsrl_escape(file.path);
}

std::string Container::root_fsrl() const {
  return provider_.fsrl().empty() ? std::string() : provider_.qualified_fsrl() + "|" + type_ + "://";
}

const Container::Entry* Container::lookup(std::string_view path, const std::function<int(std::string_view, std::string_view)>& compare) const {
  const Entry* at = &root();
  for (const std::string& part : split_path(std::string(path))) {
    if (part.empty()) continue;
    const Entry* next = nullptr;
    std::vector<const Entry*> candidates;
    for (const std::size_t i : at->listing) {
      const Entry& e = entries_[i];
      if (compare(part, e.name) != 0) continue;
      if (e.name == part) {
        next = &e;
        break;
      }
      candidates.push_back(&e);
    }
    if (next == nullptr && !candidates.empty()) {
      next = *std::ranges::min_element(candidates, {}, [](const Entry* e) { return e->name; });
    }
    if (next == nullptr) return nullptr;
    at = next;
  }
  return at;
}

namespace {

/// The split files a cache's mount reads: its siblings in its folder, as LocalFileSystem lists them
/// (nothing for a folder that's a link; files, folders and links only), each opened as
/// FileByteProvider opens one.
dyld::SplitCache::Files local_siblings(const ByteProvider& provider) {
  dyld::SplitCache::Files files;
  const std::filesystem::path folder = provider.path().parent_path();
  files.list = [folder]() {
    std::vector<std::string> names;
    std::error_code ec;
    if (folder.empty() || !std::filesystem::is_directory(folder, ec) || std::filesystem::is_symlink(folder, ec)) return names;
    for (const auto& e : std::filesystem::directory_iterator(folder, ec)) {
      if (std::filesystem::is_regular_file(e.path(), ec) || std::filesystem::is_directory(e.path(), ec) || std::filesystem::is_symlink(e.path(), ec)) {
        names.push_back(e.path().filename().string());
      }
    }
    return names;
  };
  files.open = [folder](const std::string& name) -> Result<ByteProvider> {
    const std::filesystem::path path = folder / name;
    std::error_code ec;
    // RandomAccessFile's FileNotFoundException, for what isn't a file to read.
    if (std::filesystem::is_directory(path, ec)) throw JavaIoError("java.io.FileNotFoundException", path.string() + " (Is a directory)");
    if (!std::filesystem::exists(path, ec)) throw JavaIoError("java.io.FileNotFoundException", path.string() + " (No such file or directory)");
    return ByteProvider::open(path);
  };
  return files;
}

}  // namespace

std::optional<Container> mount_dyld_cache(const ByteProvider& provider, bool probe) {
  if (probe && !dyld::is_dyld_cache(provider)) return std::nullopt;
  std::shared_ptr<dyld::CacheFs> fs;
  try {
    fs = dyld::CacheFs::mount(provider, local_siblings(provider), probe);
  } catch (const dyld::Failure& e) {
    throw ContainerFailure(e.message);
  }
  if (!fs) return std::nullopt;
  Index index;
  for (std::size_t i = 0; i < fs->entries().size(); ++i) index.store_file(fs->entries()[i].path, i, 0);
  Container c;
  c.type_ = "dyldcachev1";
  c.provider_ = provider;
  c.entries_ = std::move(index).finish();
  c.make_ = [fs, provider](const Container::Entry& e) {
    try {
      return provider.made(fs->extract(e.offset), e.name, "dyldcachev1", e.path);
    } catch (const dyld::Failure& f) {
      throw ContainerFailure(f.message);
    }
  };
  return c;
}

std::optional<Container> probe_container(const ByteProvider& provider, bool dyld_caches, MessageLog* log) {
  if (dyld_caches && dyld::is_dyld_cache(provider)) {
    // DyldCacheFileSystem: an IOException as it mounts is the caller's to log.
    try {
      if (auto c = mount_dyld_cache(provider)) return c;
    } catch (const IoError& e) {
      if (log != nullptr) log->append(e.what());
      return std::nullopt;
    }
  }
  // CoffArchiveFileSystemFactory: "!<arch>\n", then CoffArchiveFileSystem.mount, every member
  // but the linker and long names members, a Windows path's backslashes made slashes.
  if (!coff::is_archive(provider)) {
    // The common containers, as libarchive reads them.
    try {
      return mount_archive(provider, log);
    } catch (const IoError& e) {
      if (log != nullptr) log->append(provider.name() + ": " + e.what());
      return std::nullopt;
    }
  }
  try {
    const auto archive = coff::read_archive(provider);
    if (!archive) return std::nullopt;
    Index index;
    for (const coff::ArchiveMember& m : archive->members) {
      if (!m.is_coff()) continue;
      std::string name = m.name;
      std::ranges::replace(name, '\\', '/');
      index.store_file(name, m.payload_offset, m.size);
    }
    Container c;
    c.type_ = "coff";
    c.provider_ = provider;
    c.entries_ = std::move(index).finish();
    return c;
  } catch (const IoError&) {
    return std::nullopt;
  } catch (const coff::ArchiveError&) {
    return std::nullopt;
  }
}

std::optional<Container> open_container(const ByteProvider& provider, MessageLog* log) {
  if (auto cache = mount_dyld_cache(provider)) return cache;
  return probe_container(provider, false, log);
}

namespace {

/// A path's parts, empty ones dropped.
std::vector<std::string> parts_of(std::string_view path) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= path.size()) {
    const std::size_t slash = path.find('/', start);
    std::string_view part = path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
    if (!part.empty()) out.emplace_back(part);
    if (slash == std::string_view::npos) break;
    start = slash + 1;
  }
  return out;
}

const Container::Entry* child(const Container& c, const Container::Entry& dir, std::string_view name) {
  for (const std::size_t i : dir.listing) {
    if (c.entry(i).name == name) return &c.entry(i);
  }
  return nullptr;
}

Result<std::shared_ptr<const Container>> mounted(const ByteProvider& p, const std::string& what) {
  std::optional<Container> c;
  try {
    c = open_container(p);
  } catch (const IoError& e) {
    return fail(Errc::Io, what + ": " + e.what());
  } catch (const ContainerFailure& e) {
    return fail(Errc::Io, what + ": " + e.what());
  }
  if (!c) return fail(Errc::InvalidArgument, what + " isn't a container");
  return std::make_shared<const Container>(std::move(*c));
}

Result<ByteProvider> opened(const Container& c, const Container::Entry& e) {
  try {
    return c.open(e);
  } catch (const IoError& err) {
    return fail(Errc::Io, err.what());
  } catch (const ContainerFailure& err) {
    return fail(Errc::Io, err.what());
  }
}

}  // namespace

Result<Located> locate(const ByteProvider& outer, std::string_view path) {
  Located out;
  auto first = mounted(outer, outer.name());
  if (!first) return std::unexpected(first.error());
  out.containers.push_back(*first);
  const Container::Entry* at = &out.containers.back()->root();
  std::string walked;
  const std::vector<std::string> parts = parts_of(path);
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const Container& c = *out.containers.back();
    const Container::Entry* next = child(c, *at, parts[i]);
    walked += "/" + parts[i];
    if (next == nullptr) return fail(Errc::NotFound, walked + " isn't there");
    if (next->directory || i + 1 == parts.size()) {
      at = next;
      continue;
    }
    // A file the path goes on past: a container, opened in place.
    auto bytes = opened(c, *next);
    if (!bytes) return std::unexpected(bytes.error());
    auto nested = mounted(*bytes, walked);
    if (!nested) return std::unexpected(nested.error());
    out.containers.push_back(*nested);
    at = &out.containers.back()->root();
  }
  out.entry = at;
  if (!at->directory) {
    auto bytes = opened(*out.containers.back(), *at);
    if (!bytes) return std::unexpected(bytes.error());
    if (path.ends_with('/')) {
      // A file named with a slash after it: what's in it, the container it is opened.
      auto nested = mounted(*bytes, walked);
      if (!nested) return std::unexpected(nested.error());
      out.containers.push_back(*nested);
      out.entry = &out.containers.back()->root();
      return out;
    }
    out.file = std::move(*bytes);
  }
  return out;
}

Result<Located> locate_fsrl(std::string_view fsrl) {
  // The parts between "|", each "<type>://<path>[?MD5=<hex>]".
  std::vector<std::string_view> parts;
  for (std::size_t start = 0;;) {
    const std::size_t bar = fsrl.find('|', start);
    parts.push_back(fsrl.substr(start, bar == std::string_view::npos ? std::string_view::npos : bar - start));
    if (bar == std::string_view::npos) break;
    start = bar + 1;
  }
  const auto split = [](std::string_view part) -> std::optional<std::tuple<std::string, std::string, std::string>> {
    const std::size_t colon = part.find("://");
    if (colon == std::string_view::npos) return std::nullopt;
    std::string_view rest = part.substr(colon + 3);
    std::string md5;
    if (const std::size_t q = rest.find('?'); q != std::string_view::npos) {
      std::string_view query = rest.substr(q + 1);
      rest = rest.substr(0, q);
      if (query.starts_with("MD5=")) md5 = std::string(query.substr(4, query.find('&') == std::string_view::npos ? std::string_view::npos : query.find('&') - 4));
    }
    return std::tuple{std::string(part.substr(0, colon)), fsrl_unescape(rest), md5};
  };
  const auto host = split(parts.front());
  if (!host || std::get<0>(*host) != "file") return fail(Errc::InvalidArgument, "an FSRL starts with file://: " + std::string(fsrl));
  auto provider = ByteProvider::open(std::get<1>(*host));
  if (!provider) return std::unexpected(provider.error());
  const auto check_md5 = [](const ByteProvider& p, const std::string& md5, const std::string& what) -> Result<void> {
    if (md5.empty()) return {};
    std::string now = md5_hex(p.bytes());
    std::string want = md5;
    std::ranges::transform(want, want.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (now != want) return fail(Errc::InvalidArgument, what + " has changed: its MD5 is " + now + ", not " + md5);
    return {};
  };
  if (auto r = check_md5(*provider, std::get<2>(*host), std::get<1>(*host)); !r) return std::unexpected(r.error());
  Located out;
  ByteProvider current = std::move(*provider);
  for (std::size_t i = 1; i < parts.size(); ++i) {
    const auto part = split(parts[i]);
    if (!part) return fail(Errc::InvalidArgument, "not an FSRL part: " + std::string(parts[i]));
    const auto& [type, path, md5] = *part;
    auto c = mounted(current, current.name());
    if (!c) return std::unexpected(c.error());
    if ((*c)->type() != type) return fail(Errc::InvalidArgument, current.name() + " opens as " + (*c)->type() + ", not " + type);
    out.containers.push_back(*c);
    const Container::Entry* e = path.empty() || path == "/" ? &(*c)->root() : (*c)->lookup(path, [](std::string_view a, std::string_view b) { return a.compare(b); });
    if (e == nullptr) return fail(Errc::NotFound, path + " isn't in " + current.name());
    out.entry = e;
    out.file.reset();
    if (e->directory) {
      if (i + 1 < parts.size()) return fail(Errc::InvalidArgument, path + " is a directory");
      break;
    }
    auto bytes = opened(**c, *e);
    if (!bytes) return std::unexpected(bytes.error());
    if (auto r = check_md5(*bytes, md5, path); !r) return std::unexpected(r.error());
    current = *bytes;
    out.file = std::move(*bytes);
  }
  if (out.containers.empty()) {
    // Just the file: no container part.
    out.file = std::move(current);
  }
  return out;
}

}  // namespace geryon::loaders
