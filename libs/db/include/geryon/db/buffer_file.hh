#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::db {

class BufferSource;

/// A Ghidra buffer file (*.gbf, *.fidbf), opened read-only and memory-mapped.
///
/// Layout (LocalBufferFile, header format 1): block 0 is the header; buffer i lives in
/// block i+1 as a 5-byte prefix (flags, buffer id) followed by buffer_size() data bytes.
/// Readers share the mapping without locks, so a BufferFile is safe to read from any
/// number of threads.
class BufferFile {
 public:
  /// The header's magic number.
  static constexpr std::uint64_t kMagic = 0x2f30312c34292c2aULL;

  ~BufferFile();
  BufferFile(const BufferFile&) = delete;
  BufferFile& operator=(const BufferFile&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<BufferFile>> open(const std::filesystem::path& path);
  /// Opens an already-open file descriptor (e.g. a memfd holding an unpacked packed DB).
  /// Takes ownership of `fd`.
  [[nodiscard]] static Result<std::unique_ptr<BufferFile>> open_fd(int fd, std::string description);
  /// Not a file at all: the buffers of something else that holds them, a commit of another store,
  /// for a store to be layered over it (Store::open). What's written to that store stays in it;
  /// what it hasn't changed is read through from `source`, which `keep` holds alive. Such a
  /// store is never saved: it has no descriptor to copy from.
  [[nodiscard]] static std::unique_ptr<BufferFile> over(const BufferSource& source, std::shared_ptr<const void> keep, std::string description,
                                                         std::int64_t file_id, int block_size, std::vector<int> free,
                                                         std::map<std::string, std::int32_t> parameters);

  [[nodiscard]] const std::string& description() const { return description_; }
  [[nodiscard]] int descriptor() const { return fd_; }
  [[nodiscard]] std::int64_t file_id() const { return file_id_; }
  [[nodiscard]] int block_size() const { return block_size_; }
  [[nodiscard]] int buffer_size() const { return block_size_ - kPrefixSize; }
  [[nodiscard]] int buffer_count() const { return buffer_count_; }
  [[nodiscard]] int first_free_buffer() const { return first_free_; }
  /// The free list (chained through empty buffers from first_free_buffer()), sorted.
  [[nodiscard]] const std::vector<int>& free_buffers() const { return free_; }
  /// User-defined header parameters (name -> value).
  [[nodiscard]] const std::map<std::string, std::int32_t>& parameters() const { return params_; }

  /// True if buffer `index` is on the free list.
  [[nodiscard]] Result<bool> is_empty(int index) const;
  /// The data of buffer `index`; an error for empty or out-of-range buffers.
  [[nodiscard]] Result<std::span<const std::byte>> buffer(int index) const;

 private:
  static constexpr int kPrefixSize = 5;
  BufferFile() = default;
  [[nodiscard]] Result<void> parse_header();
  [[nodiscard]] Result<void> read_free_list();

  std::string description_;
  const BufferSource* source_ = nullptr;  ///< what it reads through to, for one that isn't a file
  std::shared_ptr<const void> keep_;
  int fd_ = -1;
  const std::byte* map_ = nullptr;
  std::size_t map_size_ = 0;
  std::int64_t file_id_ = 0;
  int block_size_ = 0;
  int buffer_count_ = 0;
  int first_free_ = -1;
  std::map<std::string, std::int32_t> params_;
  std::vector<int> free_;
};

}  // namespace geryon::db
