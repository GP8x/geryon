#pragma once

// The file systems Ghidra's FileSystemService opens a file as, natively: COFF and ar
// archives as CoffArchiveFileSystem lists them, and the common containers as libarchive
// reads them: zip, tar, cpio and 7z archives, and gzip, bzip2, xz and zstd files.
// analyzeHeadless -recursive, and the import dialog's batch import, import what's in one, each
// file in a folder named for it.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/loaders/bytes.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders {

/// A Java RuntimeException out of a file system (Range's IllegalArgumentException, an
/// IndexOutOfBoundsException, a NullPointerException), what() its toString(). Nothing between
/// the file system and what asked for it (an import) catches one, as an IOException is.
class ContainerFailure : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// A mounted container (GFileSystem), its files and directories as FileSystemIndexHelper lays
/// them out.
class Container {
 public:
  struct Entry {
    std::string name;  ///< unique in its directory: a repeat takes "[n]", n its file number
    std::string path;  ///< from the root, "/" first
    bool directory = false;
    std::uint64_t offset = 0, length = 0;
    /// What's in it (getListing), in the order its HashMap gives them. Even a file can have
    /// some: a member named under another member's name.
    std::vector<std::size_t> listing{};
    /// What an archive says of it: a symbolic link's target, as written; its mode
    /// (permissions and type, 0 where the format has none); whether its size is known before
    /// it's read (a compressed file's isn't); and whether its data is encrypted.
    std::string link{};
    std::uint32_t mode = 0;
    bool size_known = true;
    bool encrypted = false;
    bool special = false;  ///< a device, a FIFO or a socket: listed, with no bytes
  };

  /// The FileSystemInfo type, as FSRLs name it: "coff".
  [[nodiscard]] const std::string& type() const { return type_; }
  [[nodiscard]] const Entry& root() const { return entries_.front(); }
  [[nodiscard]] const Entry& entry(std::size_t index) const { return entries_[index]; }
  /// getByteProvider: a file's bytes, named for it, with its FSRL under the container's. A file
  /// the container makes (a dylib extracted from a dyld cache) is made now: IoError if it can't be,
  /// ContainerFailure for a RuntimeException.
  [[nodiscard]] ByteProvider open(const Entry& file) const;
  /// Its first `n` bytes at most, without unpacking the rest where the container can (what a
  /// file's kind is told by); IoError as open() has.
  [[nodiscard]] std::vector<std::byte> peek(const Entry& file, std::size_t n) const;
  /// Every file's first `n` bytes at most, by entry index (none for a directory, a device or a file
  /// that won't read), in one pass where the container is read in order (a compressed tar);
  /// `stop` ends it early.
  [[nodiscard]] std::vector<std::vector<std::byte>> peek_all(std::size_t n, const std::atomic<bool>* stop = nullptr) const;
  /// The FSRL a file has, without opening it: the container's, fully qualified (its MD5, as
  /// FileSystemService opens a container), then the file's path.
  [[nodiscard]] std::string fsrl(const Entry& file) const;
  /// The file system's own FSRL ("file:///x?MD5=…|coff://"), as FSRLRoot prints it.
  [[nodiscard]] std::string root_fsrl() const;
  /// FileSystemIndexHelper.lookup with a name comparator: each part of the path in its
  /// directory, the name itself if it's there, else the first that compares equal by name.
  [[nodiscard]] const Entry* lookup(std::string_view path, const std::function<int(std::string_view, std::string_view)>& compare) const;

 private:
  friend std::optional<Container> probe_container(const ByteProvider& provider, bool dyld_caches, MessageLog* log);
  friend std::optional<Container> mount_dyld_cache(const ByteProvider& provider, bool probe);
  friend std::optional<Container> mount_archive(const ByteProvider& provider, MessageLog* log);
  std::string type_;
  ByteProvider provider_;
  std::vector<Entry> entries_;
  /// How a made file is made; none for a container whose files are byte ranges of it.
  std::function<ByteProvider(const Entry&)> make_;
  /// How a made file's first bytes are read; none to make it and take them.
  std::function<std::vector<std::byte>(const Entry&, std::size_t)> peek_;
  /// How every file's are, in one pass.
  std::function<std::vector<std::vector<std::byte>>(std::size_t, const std::atomic<bool>*)> peek_all_;
};

/// FileSystemService.probeFileForFilesystem, choosing the first: the native file system that
/// opens the file, or none (also when mounting it fails, as an IOException would). A dyld shared
/// cache is one only with `dyld_caches` (as a library search path), the IOException its
/// mount fails with going to `log`; a RuntimeException is a ContainerFailure.
[[nodiscard]] std::optional<Container> probe_container(const ByteProvider& provider, bool dyld_caches = false, MessageLog* log = nullptr);

/// DyldCacheFileSystemFactory for a dyld shared cache, its split files its siblings in its folder:
/// probed first (none if it's not one, or a subcache), unless `probe` is off, as for an FSRL
/// naming the type. A failed mount is an IoError (its IOException) or a ContainerFailure.
[[nodiscard]] std::optional<Container> mount_dyld_cache(const ByteProvider& provider, bool probe = true);

/// A common container as libarchive reads it: a zip, tar, cpio or 7z archive
/// (a compressed tar as one archive), or a gzip, bzip2, xz or zstd file holding one file. None
/// when it's none of these. Its names are the archive's own, correct rather than Ghidra's:
/// paths made relative and normalized, a path repeated keeping its last entry (as
/// extracting it would), each directory's listing sorted. A damaged archive lists what came before
/// the damage, which goes to `log`. Its files' bytes are read when opened; past
/// kMaxExtractedSize, or encrypted, opening one is an IoError. A compressed tar or cpio archive,
/// or a compressed file, is unpacked once when mounted (in memory, or into the unpack cache), so
/// that each of its files is read without decompressing what comes before it again; one that
/// unpacks to more than the cache holds is read from the compressed bytes each time.
[[nodiscard]] std::optional<Container> mount_archive(const ByteProvider& provider, MessageLog* log = nullptr);

/// Where compressed archives are unpacked to once, by the MD5 of their compressed bytes,
/// and how much it may keep: the least recently used files go past `max_bytes`, and any not used
/// for `max_age`. An unpacking up to `in_memory` bytes stays in memory. Its beside/ folders (debug
/// files written beside a program in its container) are kept by the same limits.
struct UnpackCache {
  std::filesystem::path dir;
  std::uint64_t max_bytes = 4ULL << 30;
  std::chrono::seconds max_age = std::chrono::hours(24 * 7);
  std::uint64_t in_memory = 64ULL << 20;
};
/// The unpack cache from now on, pruned to its limits; none, and only what unpacks to at most
/// kMaxInMemoryUnpack bytes is unpacked (in memory).
void set_unpack_cache(std::optional<UnpackCache> cache);
/// The most a compressed archive is unpacked to in memory when there's no unpack cache.
inline constexpr std::uint64_t kMaxInMemoryUnpack = 256ULL << 20;
/// The files the unpack cache holds, pruned to `cache`'s limits (what set_unpack_cache does).
void prune_unpack_cache(const UnpackCache& cache);

/// A compressed symbol file (a symbol store's `.pd_`, a CAB holding one file) unpacked once,
/// as PdbUtils.extractSingletonCabToFile does but into the unpack cache, not the
/// store: its pdb/<the CAB's MD5>/ folder, the file named as the CAB names it, kept by the cache's
/// limits as its beside/ folders are. An error where there's no unpack cache, or the CAB doesn't
/// hold exactly one file ("Unable to find file to extract") or can't be read.
[[nodiscard]] Result<std::filesystem::path> unpack_singleton_cab(const std::filesystem::path& cab);

/// A file reached in containers: the containers it's in, outermost first, the entry it is
/// in the last (a directory, a file, or the container's root), and a file's bytes.
struct Located {
  std::vector<std::shared_ptr<const Container>> containers;
  const Container::Entry* entry = nullptr;
  std::optional<ByteProvider> file;
};

/// The file system a file opens as, natively: a dyld shared cache, an ar archive, a common
/// container; none if it's none of these.
[[nodiscard]] std::optional<Container> open_container(const ByteProvider& provider, MessageLog* log = nullptr);

/// `path` in the container `outer` is, its parts walked as folders, a file that's a container
/// opened as one where the path goes on past it ("/rootfs.cpio/bin/busybox"), or where a slash
/// follows it ("/rootfs.cpio/": its root); "" or "/" is the container's root. Errc::NotFound for a part that isn't there, InvalidArgument for a file the
/// path goes on past that isn't a container.
[[nodiscard]] Result<Located> locate(const ByteProvider& outer, std::string_view path);

/// What an FSRL names ("file:///x.zip?MD5=…|zip:///a.tar|tar:///b"): the file, then each part's
/// container opened, checked to be of the part's type, and its path looked up; an MD5 the FSRL
/// gives is checked against the bytes there now (a file that changed is refused).
[[nodiscard]] Result<Located> locate_fsrl(std::string_view fsrl);

/// Passwords for encrypted archives, tried on every one opened from now on and kept only while
/// the process runs (for the session).
void add_container_passwords(const std::vector<std::string>& passwords);
/// The session's passwords forgotten (FSB Clear Cached Passwords).
void clear_container_passwords();

/// What a file is, by its first bytes, as `file` would say it in a word: "elf", "pe", "mz",
/// "macho", "universal" (a fat Mach-O), "java-class", "dex", "ar", "zip", "tar", "cpio", "7zip",
/// "gzip", "bzip2", "xz", "zstd", "png", "jpeg", "gif", "bmp", "text", or "data".
[[nodiscard]] std::string_view file_kind(std::span<const std::byte> bytes);

/// The largest file a container unpacks (a limit against decompression bombs).
inline constexpr std::uint64_t kMaxExtractedSize = 2ULL << 30;

/// FileSystemIndexHelper.MAX_FILEENTRY_COUNT: past this many entries a mount fails.
inline constexpr std::size_t kMaxFileEntries = 500'000;

}  // namespace geryon::loaders
