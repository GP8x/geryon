#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/base/mapped_file.hh"

namespace geryon::project::detail {

/// A read-only ZIP archive (the JAR format of .gar project archives): the central
/// directory, ZIP64 included, and stored or deflated entries. Untrusted input: every
/// offset and size is checked, links and unsafe names are reported, and extraction stops
/// at the caller's byte budget.
class ZipReader {
 public:
  struct Entry {
    std::string name;  ///< as stored, '/'-separated
    std::uint64_t compressed = 0;
    std::uint64_t size = 0;
    std::uint32_t crc = 0;
    std::uint16_t method = 0;
    std::uint64_t local_header = 0;
    bool directory = false;
    bool symlink = false;  ///< Unix mode says link (never extracted)
  };

  [[nodiscard]] static Result<std::unique_ptr<ZipReader>> open(const std::filesystem::path& path);
  [[nodiscard]] const std::vector<Entry>& entries() const { return entries_; }
  /// Writes an entry's content to `out` (a new file; it must not exist), checking its CRC.
  /// `budget` is decremented by the bytes written; running out is an error.
  [[nodiscard]] Result<void> extract(const Entry& entry, const std::filesystem::path& out, std::uint64_t& budget) const;
  /// An entry's content, of `most` bytes at the most, its CRC checked.
  [[nodiscard]] Result<std::string> read(const Entry& entry, std::uint64_t most) const;

 private:
  ZipReader() = default;
  [[nodiscard]] Result<void> read_directory();
  /// Hands an entry's content over in pieces, checking its length and CRC; false from `sink` ends it.
  [[nodiscard]] Result<void> unpack(const Entry& entry, const std::function<bool(const unsigned char*, std::size_t)>& sink) const;

  std::string description_;
  std::unique_ptr<MappedFile> map_;
  std::vector<Entry> entries_;
};

}  // namespace geryon::project::detail
