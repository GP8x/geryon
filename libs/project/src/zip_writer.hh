#pragma once

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::project::detail {

/// A ZIP writer as java.util.jar.JarOutputStream writes (ArchiveTask's .gar): entries
/// deflated, each followed by a data descriptor (its sizes unknown when its header is written),
/// the first with the 0xCAFE JAR extra field, DOS times, an archive comment; ZIP64 records once
/// sizes, offsets or the count pass what the classic fields hold, as Java switches to them.
class ZipWriter {
 public:
  ~ZipWriter();
  [[nodiscard]] static Result<std::unique_ptr<ZipWriter>> create(const std::filesystem::path& path);
  /// An entry from bytes in memory, or a file's content read as it goes; `mtime` in ms since 1970.
  [[nodiscard]] Result<void> add(const std::string& name, const std::vector<std::byte>& data, std::int64_t mtime);
  [[nodiscard]] Result<void> add_file(const std::string& name, const std::filesystem::path& file, std::int64_t mtime);
  /// The central directory and the end records, then the file closed.
  [[nodiscard]] Result<void> finish(const std::string& comment);
  [[nodiscard]] std::uint64_t entries() const { return central_.size(); }
  [[nodiscard]] std::uint64_t bytes() const { return bytes_; }

 private:
  struct Central {
    std::string name;
    std::uint32_t crc = 0, dos_time = 0;
    std::uint64_t compressed = 0, size = 0, offset = 0;
    bool jar_magic = false;
  };
  ZipWriter() = default;
  template <typename Feed>
  [[nodiscard]] Result<void> write_entry(const std::string& name, std::int64_t mtime, Feed&& feed);
  [[nodiscard]] Result<void> put(const void* data, std::size_t n);
  std::FILE* out_ = nullptr;
  std::uint64_t at_ = 0, bytes_ = 0;
  std::vector<Central> central_;
};

}  // namespace geryon::project::detail
