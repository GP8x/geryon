// The common containers as libarchive reads them: zip, tar, cpio and 7z archives,
// a compressed tar as one archive, and gzip, bzip2, xz and zstd files holding one file. Names and
// bytes are the archive's own, correct rather than Ghidra's quirks.

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <archive.h>
#include <archive_entry.h>
#include <unistd.h>

#include "geryon/base/hash.hh"
#include "geryon/base/mapped_file.hh"
#include "geryon/loaders/container.hh"

namespace geryon::loaders {

namespace {

/// An archive being read, freed with it.
struct Reader {
  archive* a = archive_read_new();
  Reader() = default;
  Reader(const Reader&) = delete;
  Reader& operator=(const Reader&) = delete;
  ~Reader() { archive_read_free(a); }
  [[nodiscard]] std::string error() const {
    const char* e = archive_error_string(a);
    return e != nullptr ? std::string(e) : std::string("unreadable");
  }
};

/// The session's passwords for encrypted archives.
std::mutex passwords_lock;
std::vector<std::string>& session_passwords() {
  static std::vector<std::string> passwords;
  return passwords;
}

std::size_t password_count() {
  const std::lock_guard lock(passwords_lock);
  return session_passwords().size();
}

/// Opens `bytes` with the common container formats: the archives (`raw` false), or one
/// compressed file's payload (`raw`); either way under the compressions, the session's passwords
/// offered, or `only` that one.
bool open(Reader& r, std::span<const std::byte> bytes, bool raw, const std::string* only = nullptr) {
  archive_read_support_filter_gzip(r.a);
  archive_read_support_filter_bzip2(r.a);
  archive_read_support_filter_xz(r.a);
  archive_read_support_filter_zstd(r.a);
  if (raw) {
    archive_read_support_format_raw(r.a);
  } else {
    archive_read_support_format_zip(r.a);
    archive_read_support_format_tar(r.a);
    archive_read_support_format_cpio(r.a);
    archive_read_support_format_7zip(r.a);
  }
  if (only != nullptr) {
    archive_read_add_passphrase(r.a, only->c_str());
  } else {
    const std::lock_guard lock(passwords_lock);
    for (const std::string& p : session_passwords()) archive_read_add_passphrase(r.a, p.c_str());
  }
  return archive_read_open_memory(r.a, bytes.data(), bytes.size()) == ARCHIVE_OK;
}

/// The unpack cache, when there's one.
std::mutex cache_lock;
std::optional<UnpackCache>& cache_options() {
  static std::optional<UnpackCache> cache;
  return cache;
}
std::atomic<std::uint64_t> part_count{0};

/// Bytes unpacked once, and what keeps them.
struct Unpacked {
  std::span<const std::byte> bytes;
  std::shared_ptr<const void> owner;
};

/// `bytes` decompressed through their compressions once, whole: in memory, or past the cache's
/// in-memory size into the cache, where a file of the same compressed bytes is used again. None
/// when they unpack to more than may be kept, or their compression is damaged: the archive is then
/// read from `bytes` each time, as it always was.
std::optional<Unpacked> unpack(std::span<const std::byte> bytes) {
  namespace fs = std::filesystem;
  std::optional<UnpackCache> cache;
  {
    const std::lock_guard lock(cache_lock);
    cache = cache_options();
  }
  fs::path kept;
  if (cache) {
    kept = cache->dir / (md5_hex(bytes) + ".unpacked");
    std::error_code ec;
    if (fs::is_regular_file(kept, ec)) {
      if (auto mapped = MappedFile::open(kept); mapped) {
        fs::last_write_time(kept, fs::file_time_type::clock::now(), ec);  // used now: the last to go
        std::shared_ptr<const MappedFile> owner(std::move(*mapped));
        return Unpacked{owner->bytes(), owner};
      }
    }
  }
  const std::uint64_t in_memory = cache ? std::min(cache->in_memory, cache->max_bytes) : kMaxInMemoryUnpack;
  const std::uint64_t most = cache ? cache->max_bytes : kMaxInMemoryUnpack;
  Reader r;
  if (!open(r, bytes, true)) return std::nullopt;
  archive_entry* e = nullptr;
  if (archive_read_next_header(r.a, &e) != ARCHIVE_OK) return std::nullopt;
  auto memory = std::make_shared<std::vector<std::byte>>();
  fs::path part;
  std::ofstream out;
  const auto give_up = [&] {
    if (out.is_open()) out.close();
    std::error_code ec;
    if (!part.empty()) fs::remove(part, ec);
    return std::nullopt;
  };
  std::uint64_t total = 0;
  std::vector<std::byte> buffer(1 << 20);
  for (;;) {
    const la_ssize_t n = archive_read_data(r.a, buffer.data(), buffer.size());
    if (n == 0) break;
    if (n < 0) return give_up();
    total += static_cast<std::uint64_t>(n);
    if (total > most) return give_up();
    if (!out.is_open() && total > in_memory) {
      // Past what stays in memory: into the cache, under a name of its own until it's whole.
      std::error_code ec;
      if (fs::create_directories(cache->dir, ec)) fs::permissions(cache->dir, fs::perms::owner_all, ec);
      part = cache->dir / (kept.stem().string() + "." + std::to_string(getpid()) + "." + std::to_string(++part_count) + ".part");
      out.open(part, std::ios::binary | std::ios::trunc);
      if (!out) return give_up();
      out.write(reinterpret_cast<const char*>(memory->data()), static_cast<std::streamsize>(memory->size()));
      memory->clear();
      memory->shrink_to_fit();
    }
    if (out.is_open()) {
      out.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(n));
      if (!out) return give_up();
    } else {
      memory->insert(memory->end(), buffer.begin(), buffer.begin() + n);
    }
  }
  if (!out.is_open()) return Unpacked{std::span<const std::byte>(*memory), memory};
  out.close();
  if (!out) return give_up();
  std::error_code ec;
  fs::rename(part, kept, ec);
  if (ec) return give_up();
  part.clear();
  auto mapped = MappedFile::open(kept);
  if (!mapped) return std::nullopt;
  std::shared_ptr<const MappedFile> owner(std::move(*mapped));
  prune_unpack_cache(*cache);
  return Unpacked{owner->bytes(), owner};
}

bool starts_with(std::span<const std::byte> bytes, std::string_view magic) {
  return bytes.size() >= magic.size() && std::equal(magic.begin(), magic.end(), bytes.begin(), [](char m, std::byte b) { return static_cast<std::byte>(m) == b; });
}

/// The type an FSRL names a container by, Ghidra's where Ghidra has the format.
std::optional<std::string> archive_type(int format) {
  switch (format & ARCHIVE_FORMAT_BASE_MASK) {
    case ARCHIVE_FORMAT_ZIP: return "zip";
    case ARCHIVE_FORMAT_TAR: return "tar";
    case ARCHIVE_FORMAT_CPIO: return "cpio";
    case ARCHIVE_FORMAT_7ZIP: return "7zip";
    default: return std::nullopt;
  }
}

std::optional<std::string> filter_type(int code) {
  switch (code) {
    case ARCHIVE_FILTER_GZIP: return "gzip";
    case ARCHIVE_FILTER_BZIP2: return "bzip2";
    case ARCHIVE_FILTER_XZ: return "xz";
    case ARCHIVE_FILTER_ZSTD: return "zstd";
    default: return std::nullopt;
  }
}

/// An archive's path made one from the root: separators collapsed, "." dropped, ".." taking the
/// part before it away but never past the root; "" for the root itself.
std::string normalize(std::string_view path) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start <= path.size()) {
    const std::size_t slash = path.find('/', start);
    const std::string_view part = path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
    if (part == "..") {
      if (!parts.empty()) parts.pop_back();
    } else if (!part.empty() && part != ".") {
      parts.emplace_back(part);
    }
    if (slash == std::string_view::npos) break;
    start = slash + 1;
  }
  std::string out;
  for (const std::string& p : parts) out += "/" + p;
  return out;
}

/// What a compressed file's payload is called, as its decompressor names it: the file's name
/// without the compression's suffix (".tgz" a ".tar"), else with ".out" added.
std::string payload_name(const std::string& file, const std::string& type) {
  static const std::map<std::string, std::vector<std::pair<std::string, std::string>>> suffixes = {
      {"gzip", {{".gz", ""}, {".gzip", ""}, {".tgz", ".tar"}, {".z", ""}}},
      {"bzip2", {{".bz2", ""}, {".bz", ""}, {".tbz2", ".tar"}, {".tbz", ".tar"}}},
      {"xz", {{".xz", ""}, {".txz", ".tar"}}},
      {"zstd", {{".zst", ""}, {".zstd", ""}, {".tzst", ".tar"}}},
  };
  std::string lower = file;
  std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (const auto it = suffixes.find(type); it != suffixes.end()) {
    for (const auto& [suffix, replacement] : it->second) {
      if (lower.size() > suffix.size() && lower.ends_with(suffix)) return file.substr(0, file.size() - suffix.size()) + replacement;
    }
  }
  return file + ".out";
}

/// What a mounted archive keeps to read its files again: the bytes, and each listed file's place
/// in the archive (a hard link's that of the file holding its bytes).
struct State {
  ByteProvider provider;
  std::string type;
  bool raw = false;
  /// What the archive is read from: the provider's bytes, or (`unpacked`) what they decompress
  /// to, unpacked once: a tar or cpio archive, or a compressed file's payload.
  std::span<const std::byte> data;
  std::shared_ptr<const void> data_owner;
  bool unpacked = false;
  std::vector<Container::Entry> entries;
  std::map<std::string, std::size_t> by_path;
  /// Where the bytes of a tar or cpio archive's file start in `data`, by its place in the archive,
  /// when `data` isn't compressed and they're there whole: such a file is a view of `data`.
  struct Place {
    std::uint64_t start = 0, length = 0;
  };
  std::map<std::uint64_t, Place> at;
};

/// The bytes of the file whose place in the archive is `ordinal`, when they're a part of `data`.
std::optional<std::span<const std::byte>> in_data(const State& s, std::uint64_t ordinal) {
  const auto found = s.at.find(ordinal);
  if (found == s.at.end()) return std::nullopt;
  return s.data.subspan(found->second.start, found->second.length);
}

/// The data of the `ordinal`th entry, read with the session's passwords or `only` that one; or its
/// first `limit` bytes. An encrypted file is read whole when the password may be the wrong one
/// (`checked`), so its CRC tells; `encrypted` says whether it is.
std::vector<std::byte> read_archived(const State& s, std::uint64_t ordinal, const std::string& path, std::size_t limit, const std::string* only, bool checked,
                                     bool& encrypted) {
  Reader r;
  if (!open(r, s.data, s.raw, only)) throw IoError(path + ": " + r.error());
  archive_entry* e = nullptr;
  for (std::uint64_t i = 0;; ++i) {
    const int rc = archive_read_next_header(r.a, &e);
    if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN) throw IoError(path + ": " + r.error());
    if (i == ordinal) break;
    archive_read_data_skip(r.a);
  }
  encrypted = archive_entry_is_encrypted(e) != 0;
  const std::size_t first = limit;
  if (encrypted && checked) limit = 0;
  std::vector<std::byte> out;
  // The declared size reserved up to 64 MiB: the header's word is no promise (a 41-byte zip can
  // claim 3 GB), and what's larger grows as it's read.
  if (archive_entry_size_is_set(e)) out.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(archive_entry_size(e), std::min<std::uint64_t>(kMaxExtractedSize, 64ULL << 20))));
  std::array<std::byte, 1 << 16> buffer{};
  for (;;) {
    const la_ssize_t n = archive_read_data(r.a, buffer.data(), buffer.size());
    if (n == 0) break;
    if (n < 0) {
      if (archive_entry_is_encrypted(e)) throw IoError(path + " is encrypted: " + r.error());
      throw IoError(path + ": " + r.error());
    }
    if (limit != 0 && out.size() + static_cast<std::uint64_t>(n) >= limit) {
      out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(limit - out.size()));
      return out;
    }
    if (out.size() + static_cast<std::uint64_t>(n) > kMaxExtractedSize) {
      throw IoError(path + " unpacks to more than " + std::to_string(kMaxExtractedSize >> 20) + " MiB, the most a container unpacks");
    }
    out.insert(out.end(), buffer.begin(), buffer.begin() + n);
  }
  if (first != 0 && out.size() > first) out.resize(first);
  return out;
}

/// The data of the `ordinal`th entry in the archive, or its first `limit` bytes.
std::vector<std::byte> read_entry(const State& s, std::uint64_t ordinal, const std::string& path, std::size_t limit = 0) {
  if (s.raw && s.unpacked) {
    // A compressed file's payload, unpacked already.
    const std::span<const std::byte> all = limit != 0 && limit < s.data.size() ? s.data.first(limit) : s.data;
    return {all.begin(), all.end()};
  }
  if (const auto bytes = in_data(s, ordinal)) {
    // A part of the uncompressed archive: no headers walked to reach it.
    const std::span<const std::byte> part = limit != 0 && limit < bytes->size() ? bytes->first(limit) : *bytes;
    return {part.begin(), part.end()};
  }
  // Traditional zip encryption checks a password by one byte: a wrong one passes about once in
  // 256, the first that passes is used, and what it reads is garbage only the CRC at the end
  // tells. With more than one password, an encrypted file is read whole, and when that fails,
  // with each password by itself.
  std::vector<std::string> passwords;
  {
    const std::lock_guard lock(passwords_lock);
    passwords = session_passwords();
  }
  bool encrypted = false;
  try {
    return read_archived(s, ordinal, path, limit, nullptr, passwords.size() > 1, encrypted);
  } catch (const IoError&) {
    if (!encrypted || passwords.size() < 2) throw;
    for (const std::string& p : passwords) {
      try {
        return read_archived(s, ordinal, path, limit, &p, true, encrypted);
      } catch (const IoError&) {
      }
    }
    throw;
  }
}

/// The entry a symbolic link names in the archive (`hops` deep), or the file itself.
const Container::Entry& target_of(const State& s, const Container::Entry& file, int hops = 0) {
  if (file.link.empty()) return file;
  if (hops > 40) throw IoError(file.path + ": too many links");
  const std::string dir = file.path.substr(0, file.path.rfind('/'));
  const std::string target = normalize(file.link.starts_with('/') ? file.link : dir + "/" + file.link);
  const auto found = s.by_path.find(target);
  if (found == s.by_path.end()) throw IoError(file.path + " links to " + file.link + ", which isn't in the archive");
  return target_of(s, s.entries[found->second], hops + 1);
}

std::vector<std::byte> peek_entry(const State& s, const Container::Entry& file, std::size_t n) {
  if (file.directory || file.special) return {};
  const Container::Entry& real = target_of(s, file);
  if (real.directory || real.special) return {};
  return read_entry(s, real.offset, file.path, n);
}

/// Every entry's first `n` bytes, in one pass over the archive: each file's by its place in it, a
/// link's its target's.
std::vector<std::vector<std::byte>> peek_every(const State& s, std::size_t n, const std::atomic<bool>* stop) {
  std::map<std::uint64_t, std::vector<std::byte>> by_ordinal;
  if (s.raw && s.unpacked) {
    by_ordinal[0] = read_entry(s, 0, {}, n);
  } else {
    Reader r;
    if (open(r, s.data, s.raw)) {
      // With more than one password, an encrypted file's first bytes are read by themselves
      // (read_entry), from the password that reads it.
      const bool several = password_count() > 1;
      std::vector<std::uint64_t> encrypted;
      std::vector<std::byte> buffer(n);
      archive_entry* e = nullptr;
      for (std::uint64_t ordinal = 0; archive_read_next_header(r.a, &e) >= ARCHIVE_WARN; ++ordinal) {
        if (stop != nullptr && stop->load()) break;
        if (several && archive_entry_is_encrypted(e) != 0) {
          encrypted.push_back(ordinal);
          archive_read_data_skip(r.a);
          continue;
        }
        std::size_t got = 0;
        while (got < n) {
          const la_ssize_t k = archive_read_data(r.a, buffer.data() + got, n - got);
          if (k <= 0) break;
          got += static_cast<std::size_t>(k);
        }
        by_ordinal[ordinal].assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(got));
        archive_read_data_skip(r.a);
      }
      for (const std::uint64_t ordinal : encrypted) {
        if (stop != nullptr && stop->load()) break;
        try {
          by_ordinal[ordinal] = read_entry(s, ordinal, {}, n);
        } catch (const IoError&) {
        }
      }
    }
  }
  std::vector<std::vector<std::byte>> out(s.entries.size());
  for (std::size_t i = 0; i < s.entries.size(); ++i) {
    const Container::Entry& e = s.entries[i];
    if (e.directory || e.special) continue;
    try {
      const Container::Entry& real = target_of(s, e);
      if (const auto it = by_ordinal.find(real.offset); it != by_ordinal.end() && !real.directory && !real.special) out[i] = it->second;
    } catch (const IoError&) {
    }
  }
  return out;
}

ByteProvider open_entry(const std::shared_ptr<const State>& s, const Container::Entry& file, int hops = 0) {
  // A directory opens as no bytes, as an ar archive's does.
  if (file.directory) return s->provider.made({}, file.name, s->type, file.path);
  if (file.special) throw IoError(file.path + " is a device, a FIFO or a socket: it has no bytes");
  if (!file.link.empty()) {
    // A symbolic link: its target in the archive, from its own directory or from the root.
    if (hops > 40) throw IoError(file.path + ": too many links");
    const std::string dir = file.path.substr(0, file.path.rfind('/'));
    const std::string target = normalize(file.link.starts_with('/') ? file.link : dir + "/" + file.link);
    const auto found = s->by_path.find(target);
    if (found == s->by_path.end()) throw IoError(file.path + " links to " + file.link + ", which isn't in the archive");
    return open_entry(s, s->entries[found->second], hops + 1);
  }
  // A compressed file's payload, unpacked once, or a part of an uncompressed archive: its bytes
  // shared, not copied.
  if (s->raw && s->unpacked) return s->provider.made(s->data, s->data_owner, file.name, s->type, file.path);
  if (const auto bytes = in_data(*s, file.offset)) return s->provider.made(*bytes, s->data_owner, file.name, s->type, file.path);
  return s->provider.made(read_entry(*s, file.offset, file.path), file.name, s->type, file.path);
}

/// Reads the listing: each entry's path, kind and size, a path repeated keeping its last entry.
void list(State& s, Reader& r, MessageLog* log) {
  s.entries.push_back({"", "/", true});
  s.by_path["/"] = 0;
  std::map<std::string, std::string> hard_links;  // a hard link's path, the path it links to
  const auto add = [&](const std::string& path, bool directory) -> std::size_t {
    const std::size_t slash = path.rfind('/');
    const std::string parent = slash == 0 ? std::string("/") : path.substr(0, slash);
    std::size_t at = 0;
    if (const auto p = s.by_path.find(parent); p != s.by_path.end()) {
      at = p->second;
    } else {
      // Its parents made first, so that every entry's parent is there before it.
      std::vector<std::string> missing;
      for (std::string d = parent; d != "/" && !s.by_path.contains(d); d = d.substr(0, std::max<std::size_t>(d.rfind('/'), 1))) missing.push_back(d);
      for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
        const std::size_t up = it->rfind('/');
        const std::string up_path = up == 0 ? std::string("/") : it->substr(0, up);
        s.entries.push_back({it->substr(up + 1), *it, true});
        s.by_path[*it] = s.entries.size() - 1;
        s.entries[s.by_path.at(up_path)].listing.push_back(s.entries.size() - 1);
      }
      at = s.by_path.at(parent);
    }
    s.entries.push_back({path.substr(slash + 1), path, directory});
    s.by_path[path] = s.entries.size() - 1;
    s.entries[at].listing.push_back(s.entries.size() - 1);
    return s.entries.size() - 1;
  };
  archive_entry* e = nullptr;
  // A tar or cpio archive read from uncompressed bytes: its files' bytes are parts of them.
  bool direct = false;
  for (std::uint64_t ordinal = 0;; ++ordinal) {
    const int rc = archive_read_next_header(r.a, &e);
    if (ordinal == 0) direct = !s.raw && (s.type == "tar" || s.type == "cpio") && archive_filter_count(r.a) == 1;
    if (rc == ARCHIVE_EOF) break;
    if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN) {
      if (log != nullptr) log->append(s.provider.name() + ": " + r.error() + "; listing what came before");
      break;
    }
    if (s.entries.size() >= kMaxFileEntries) throw IoError("Too many file entries: " + std::to_string(s.entries.size()));
    const char* name = archive_entry_pathname_utf8(e);
    if (name == nullptr) name = archive_entry_pathname(e);
    std::string path = s.raw ? "/" + payload_name(s.provider.name(), s.type) : normalize(name != nullptr ? name : "");
    const unsigned type = archive_entry_filetype(e);
    if (direct && type == AE_IFREG && archive_entry_size_is_set(e) && archive_entry_size(e) > 0 && archive_entry_hardlink(e) == nullptr) {
      // Its bytes where libarchive reads them from, in `data` itself: one run of them, in
      // order, all there (not a sparse file's).
      const void* block = nullptr;
      std::size_t size = 0;
      la_int64_t offset = 0;
      const std::byte* start = nullptr;
      std::uint64_t got = 0;
      bool whole = true;
      for (int rc = 0; (rc = archive_read_data_block(r.a, &block, &size, &offset)) == ARCHIVE_OK;) {
        const auto* p = static_cast<const std::byte*>(block);
        if (start == nullptr) start = p;
        if (p < s.data.data() || p + size > s.data.data() + s.data.size() || p != start + got || static_cast<std::uint64_t>(offset) != got) whole = false;
        got += size;
      }
      if (whole && start != nullptr && got == static_cast<std::uint64_t>(archive_entry_size(e))) {
        s.at[ordinal] = {static_cast<std::uint64_t>(start - s.data.data()), got};
      }
    } else {
      archive_read_data_skip(r.a);
    }
    if (path.empty()) continue;  // the root itself ("./")
    const bool directory = type == AE_IFDIR;
    std::size_t index = 0;
    if (const auto there = s.by_path.find(path); there != s.by_path.end()) {
      // A path repeated: its last entry is what extracting the archive leaves (a directory and a
      // file of one name can't both be, so the directory stays).
      if (s.entries[there->second].directory != directory) {
        if (log != nullptr) log->append(s.provider.name() + ": " + path + " is both a file and a directory; the directory is kept");
        continue;
      }
      index = there->second;
    } else {
      index = add(path, directory);
    }
    Container::Entry& entry = s.entries[index];
    entry.mode = archive_entry_mode(e);
    if (directory) continue;
    entry.offset = ordinal;  // its place in the archive, to read it again by
    entry.size_known = archive_entry_size_is_set(e) != 0;
    entry.length = entry.size_known ? static_cast<std::uint64_t>(archive_entry_size(e)) : 0;
    entry.encrypted = archive_entry_is_encrypted(e) != 0;
    entry.link.clear();
    entry.special = false;
    if (type == AE_IFLNK) {
      const char* target = archive_entry_symlink_utf8(e);
      entry.link = target != nullptr ? target : (archive_entry_symlink(e) != nullptr ? archive_entry_symlink(e) : "");
    } else if (type == AE_IFCHR || type == AE_IFBLK || type == AE_IFIFO || type == AE_IFSOCK) {
      entry.special = true;
    }
    if (const char* target = archive_entry_hardlink(e); target != nullptr) hard_links[path] = normalize(target);
  }
  // Hard links: the paths that link to each other share the bytes whichever of them holds them
  // (tar's first, cpio's last), each listed with that one's place and size.
  std::map<std::size_t, std::size_t> group;  // an entry, its group's first
  for (const auto& [path, target] : hard_links) {
    const auto from = s.by_path.find(path);
    const auto to = s.by_path.find(target);
    if (from == s.by_path.end() || to == s.by_path.end()) continue;
    std::size_t root = to->second;
    if (const auto g = group.find(root); g != group.end()) root = g->second;
    group[root] = root;
    group[from->second] = root;
  }
  std::map<std::size_t, std::size_t> holder;  // a group's first, the entry with its bytes
  for (const auto& [member, root] : group) {
    if (s.entries[member].length > 0 || !holder.contains(root)) holder[root] = member;
  }
  for (const auto& [member, root] : group) {
    const Container::Entry& with = s.entries[holder.at(root)];
    s.entries[member].offset = with.offset;
    s.entries[member].length = with.length;
    s.entries[member].size_known = with.size_known;
  }
  for (Container::Entry& dir : s.entries) {
    std::ranges::sort(dir.listing, [&](std::size_t a, std::size_t b) { return s.entries[a].name < s.entries[b].name; });
  }
}

}  // namespace

void add_container_passwords(const std::vector<std::string>& passwords) {
  const std::lock_guard lock(passwords_lock);
  for (const std::string& p : passwords) {
    if (std::ranges::find(session_passwords(), p) == session_passwords().end()) session_passwords().push_back(p);
  }
}

void set_unpack_cache(std::optional<UnpackCache> cache) {
  {
    const std::lock_guard lock(cache_lock);
    cache_options() = cache;
  }
  if (cache) prune_unpack_cache(*cache);
}

void prune_unpack_cache(const UnpackCache& cache) {
  namespace fs = std::filesystem;
  struct File {
    fs::path path;
    fs::file_time_type time;
    std::uint64_t size = 0;
  };
  std::vector<File> files;
  const fs::file_time_type now = fs::file_time_type::clock::now();
  std::error_code ec;
  for (fs::directory_iterator it(cache.dir, ec), end; !ec && it != end; it.increment(ec)) {
    std::error_code e;
    if (!it->is_regular_file(e)) continue;
    const fs::file_time_type time = it->last_write_time(e);
    if (e) continue;
    const std::string ext = it->path().extension().string();
    if (ext == ".part") {
      // One a process stopped writing: gone once it's surely not being written.
      if (now - time > std::chrono::hours(24)) fs::remove(it->path(), e);
      continue;
    }
    if (ext != ".unpacked") continue;
    if (now - time > cache.max_age) {
      fs::remove(it->path(), e);
      continue;
    }
    files.push_back({it->path(), time, it->file_size(e)});
  }
  // The folders of debug files written beside a program's, and of symbol files unpacked
  // from a store's CABs: each one as a file.
  for (fs::directory_iterator it(cache.dir / "beside", ec), end; !ec && it != end; it.increment(ec)) {
    std::error_code e;
    if (!it->is_directory(e) || it->is_symlink(e)) continue;
    const fs::file_time_type time = it->last_write_time(e);
    if (e) continue;
    if (now - time > cache.max_age) {
      fs::remove_all(it->path(), e);
      continue;
    }
    std::uint64_t size = 0;
    for (fs::directory_iterator in(it->path(), e), stop; !e && in != stop; in.increment(e)) {
      std::error_code e2;
      if (in->is_regular_file(e2)) size += in->file_size(e2);
    }
    files.push_back({it->path(), time, size});
  }
  for (fs::directory_iterator it(cache.dir / "pdb", ec), end; !ec && it != end; it.increment(ec)) {
    std::error_code e;
    if (!it->is_directory(e) || it->is_symlink(e)) continue;
    const fs::file_time_type time = it->last_write_time(e);
    if (e) continue;
    std::uint64_t size = 0;
    bool partial = false;
    for (fs::directory_iterator in(it->path(), e), stop; !e && in != stop; in.increment(e)) {
      std::error_code e2;
      if (in->is_regular_file(e2)) size += in->file_size(e2);
      partial = partial || in->path().extension() == ".part";
    }
    if (now - time > cache.max_age || (partial && now - time > std::chrono::hours(24))) {
      fs::remove_all(it->path(), e);
      continue;
    }
    files.push_back({it->path(), time, size});
  }
  // Past the size, the least recently used go first.
  std::ranges::sort(files, {}, &File::time);
  std::uint64_t total = 0;
  for (const File& f : files) total += f.size;
  for (const File& f : files) {
    if (total <= cache.max_bytes) break;
    std::error_code e;
    if (fs::remove_all(f.path, e) > 0) total -= f.size;
  }
}

Result<std::filesystem::path> unpack_singleton_cab(const std::filesystem::path& cab) {
  namespace fs = std::filesystem;
  std::optional<UnpackCache> cache;
  {
    const std::lock_guard lock(cache_lock);
    cache = cache_options();
  }
  if (!cache) return fail(Errc::Unsupported, "compressed symbol files are unpacked into the container cache, which is off");
  auto mapped = MappedFile::open(cab);
  if (!mapped) return std::unexpected(mapped.error());
  const std::span<const std::byte> bytes = (*mapped)->bytes();
  const fs::path folder = cache->dir / "pdb" / md5_hex(bytes);
  std::error_code ec;
  // Unpacked before: the one file there.
  for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
    std::error_code e;
    if (it->is_regular_file(e) && it->path().extension() != ".part") {
      fs::last_write_time(folder, fs::file_time_type::clock::now(), e);  // used now: the last to go
      return it->path();
    }
  }
  const auto unreadable = [&](const std::string& why) { return fail(Errc::Parse, cab.string() + ": " + why); };
  // The CAB's listing: exactly one file, else "Unable to find file to extract".
  std::string name;
  {
    Reader r;
    archive_read_support_format_cab(r.a);
    if (archive_read_open_memory(r.a, bytes.data(), bytes.size()) != ARCHIVE_OK) return unreadable(r.error());
    archive_entry* e = nullptr;
    int files = 0;
    for (int got; (got = archive_read_next_header(r.a, &e)) == ARCHIVE_OK;) {
      ++files;
      const char* path = archive_entry_pathname(e);
      name = path != nullptr ? path : "";
    }
    if (files != 1) return unreadable("Unable to find file to extract");
  }
  // GFile.getName: the last part of its path.
  if (const auto slash = name.find_last_of("/\\"); slash != std::string::npos) name = name.substr(slash + 1);
  if (name.empty() || name == "." || name == "..") return unreadable("Unable to find file to extract");
  Reader r;
  archive_read_support_format_cab(r.a);
  archive_entry* e = nullptr;
  if (archive_read_open_memory(r.a, bytes.data(), bytes.size()) != ARCHIVE_OK || archive_read_next_header(r.a, &e) != ARCHIVE_OK) return unreadable(r.error());
  if (fs::create_directories(folder, ec)) fs::permissions(folder, fs::perms::owner_all, ec);
  const fs::path part = folder / (name + "." + std::to_string(getpid()) + "." + std::to_string(++part_count) + ".part");
  std::ofstream out(part, std::ios::binary | std::ios::trunc);
  const auto give_up = [&](const std::string& why) {
    out.close();
    std::error_code e2;
    fs::remove(part, e2);
    return unreadable(why);
  };
  if (!out) return give_up("can't write " + part.string());
  std::uint64_t total = 0;
  std::vector<std::byte> buffer(1 << 20);
  for (;;) {
    const la_ssize_t n = archive_read_data(r.a, buffer.data(), buffer.size());
    if (n == 0) break;
    if (n < 0) return give_up(r.error());
    total += static_cast<std::uint64_t>(n);
    if (total > cache->max_bytes) return give_up("it unpacks to more than the container cache holds");
    out.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(n));
    if (!out) return give_up("can't write " + part.string());
  }
  out.close();
  if (!out) return give_up("can't write " + part.string());
  const fs::path kept = folder / name;
  fs::rename(part, kept, ec);
  if (ec) return give_up(ec.message());
  prune_unpack_cache(*cache);
  return kept;
}

void clear_container_passwords() {
  const std::lock_guard lock(passwords_lock);
  session_passwords().clear();
}

std::string_view file_kind(std::span<const std::byte> b) {
  const auto at = [&](std::size_t offset, std::string_view magic) {
    return b.size() >= offset + magic.size() && starts_with(b.subspan(offset), magic);
  };
  const auto u32 = [&](std::size_t o, bool big) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(b[o + i]) << (big ? 24 - 8 * i : 8 * i);
    return v;
  };
  if (at(0, "\x7f" "ELF")) return "elf";
  if (at(0, "MZ")) {
    if (b.size() >= 0x40) {
      const std::uint32_t pe = u32(0x3c, false);
      if (pe + 4 <= b.size() && at(pe, std::string_view("PE\0\0", 4))) return "pe";
    }
    return "mz";
  }
  if (b.size() >= 8) {
    const std::uint32_t le = u32(0, false), be = u32(0, true);
    if (le == 0xfeedface || le == 0xfeedfacf || be == 0xfeedface || be == 0xfeedfacf) return "macho";
    // 0xcafebabe is a fat Mach-O with a few architectures, or a Java class's major version.
    if (be == 0xcafebabe) return u32(4, true) < 40 ? "universal" : "java-class";
  }
  if (at(0, "dex\n")) return "dex";
  if (at(0, "!<arch>\n")) return "ar";
  if (at(0, "PK\x03\x04") || at(0, "PK\x05\x06")) return "zip";
  if (at(257, "ustar")) return "tar";
  if (at(0, "070701") || at(0, "070702") || at(0, "070707") || at(0, "\xc7\x71") || at(0, "\x71\xc7")) return "cpio";
  if (at(0, "7z\xBC\xAF\x27\x1C")) return "7zip";
  if (at(0, "\x1f\x8b")) return "gzip";
  if (at(0, "BZh")) return "bzip2";
  if (at(0, std::string_view("\xFD" "7zXZ\0", 6))) return "xz";
  if (at(0, "\x28\xb5\x2f\xfd")) return "zstd";
  if (at(0, "\x89PNG\r\n\x1a\n")) return "png";
  if (at(0, "\xff\xd8\xff")) return "jpeg";
  if (at(0, "GIF87a") || at(0, "GIF89a")) return "gif";
  if (at(0, "BM") && b.size() >= 26 && u32(14, false) >= 12 && u32(14, false) <= 124) return "bmp";
  const std::size_t n = std::min<std::size_t>(b.size(), 512);
  const bool text = n > 0 && std::all_of(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n), [](std::byte x) {
    const auto c = static_cast<unsigned char>(x);
    return c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7f);
  });
  return text ? "text" : "data";
}

std::optional<Container> mount_archive(const ByteProvider& provider, MessageLog* log) {
  const std::span<const std::byte> bytes = provider.bytes();
  auto state = std::make_shared<State>();
  state->provider = provider;
  state->data = bytes;
  state->data_owner = provider.owner();
  // A compressed archive or file is unpacked once, its files read from that.
  const auto use_unpacked = [&] {
    if (auto unpacked = unpack(bytes)) {
      state->data = unpacked->bytes;
      state->data_owner = std::move(unpacked->owner);
      state->unpacked = true;
    }
  };
  {
    Reader r;
    if (open(r, bytes, false)) {
      archive_entry* first = nullptr;
      const int rc = archive_read_next_header(r.a, &first);
      const std::optional<std::string> type = archive_type(archive_format(r.a));
      // A zip or 7z archive is one only from its first byte: one appended to a program (a
      // self-extracting installer) leaves the program a program.
      const bool at_start = !type || (*type != "zip" && *type != "7zip") ||
                            (*type == "zip" && (starts_with(bytes, "PK\x03\x04") || starts_with(bytes, "PK\x05\x06"))) ||
                            (*type == "7zip" && starts_with(bytes, "7z\xBC\xAF\x27\x1C"));
      if ((rc == ARCHIVE_OK || rc == ARCHIVE_WARN || rc == ARCHIVE_EOF) && type && at_start) {
        state->type = *type;
        // Under a compression (the last filter is the bytes themselves).
        if (archive_filter_count(r.a) > 1) use_unpacked();
        Reader again;
        if (!open(again, state->data, false)) return std::nullopt;
        list(*state, again, log);
      }
    }
  }
  if (state->type.empty()) {
    // One compressed file: the compression's filter, the raw format its payload.
    Reader r;
    if (!open(r, bytes, true)) return std::nullopt;
    archive_entry* first = nullptr;
    if (archive_read_next_header(r.a, &first) != ARCHIVE_OK) return std::nullopt;
    std::optional<std::string> type;
    for (int i = 0; i < archive_filter_count(r.a) && !type; ++i) type = filter_type(archive_filter_code(r.a, i));
    if (!type) return std::nullopt;
    state->type = *type;
    state->raw = true;
    use_unpacked();
    Reader again;
    if (!open(again, state->data, true)) return std::nullopt;
    list(*state, again, log);
    // Unpacked, its payload's size is known.
    if (state->unpacked) {
      for (Container::Entry& e : state->entries) {
        if (e.directory) continue;
        e.length = state->data.size();
        e.size_known = true;
      }
    }
  }
  Container c;
  c.type_ = state->type;
  c.provider_ = provider;
  c.entries_ = state->entries;
  std::shared_ptr<const State> shared = state;
  c.make_ = [shared](const Container::Entry& file) { return open_entry(shared, file); };
  c.peek_ = [shared](const Container::Entry& file, std::size_t n) { return peek_entry(*shared, file, n); };
  c.peek_all_ = [shared](std::size_t n, const std::atomic<bool>* stop) { return peek_every(*shared, n, stop); };
  return c;
}

}  // namespace geryon::loaders
