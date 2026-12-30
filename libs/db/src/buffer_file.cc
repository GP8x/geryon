#include "geryon/db/buffer_file.hh"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "bytes.hh"
#include "geryon/db/store.hh"

namespace geryon::db {

namespace {
constexpr int kHeaderFormatVersion = 1;
constexpr int kMinimumBlockSize = 512;
constexpr int kMaximumBlockSize = 65536;
constexpr std::uint8_t kEmptyFlag = 0x01;
// Header: magic(8) file-id(8) format(4) block-size(4) first-free(4) parameter-count(4).
constexpr int kFixedHeaderLength = 32;
}  // namespace

std::unique_ptr<BufferFile> BufferFile::over(const BufferSource& source, std::shared_ptr<const void> keep, std::string description, std::int64_t file_id,
                                             int block_size, std::vector<int> free, std::map<std::string, std::int32_t> parameters) {
  std::unique_ptr<BufferFile> file(new BufferFile);
  file->description_ = std::move(description);
  file->source_ = &source;
  file->keep_ = std::move(keep);
  file->file_id_ = file_id;
  file->block_size_ = block_size;
  file->buffer_count_ = source.buffer_count();
  file->free_ = std::move(free);
  file->first_free_ = file->free_.empty() ? -1 : file->free_.front();
  file->params_ = std::move(parameters);
  return file;
}

BufferFile::~BufferFile() {
  if (map_ != nullptr) ::munmap(const_cast<std::byte*>(map_), map_size_);
  if (fd_ >= 0) ::close(fd_);
}

Result<std::unique_ptr<BufferFile>> BufferFile::open(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return fail(errno == ENOENT ? Errc::NotFound : Errc::Io,
                "cannot open " + path.string() + ": " + std::strerror(errno));
  }
  return open_fd(fd, path.string());
}

Result<std::unique_ptr<BufferFile>> BufferFile::open_fd(int fd, std::string description) {
  std::unique_ptr<BufferFile> f(new BufferFile);
  f->fd_ = fd;
  f->description_ = std::move(description);
  struct stat st {};
  if (::fstat(fd, &st) != 0) return fail(Errc::Io, f->description_ + ": " + std::strerror(errno));
  if (st.st_size < kFixedHeaderLength) {
    return fail(Errc::Parse, f->description_ + " is too small to be a buffer file");
  }
  f->map_size_ = static_cast<std::size_t>(st.st_size);
  void* m = ::mmap(nullptr, f->map_size_, PROT_READ, MAP_SHARED, fd, 0);
  if (m == MAP_FAILED) return fail(Errc::Io, f->description_ + ": mmap failed: " + std::strerror(errno));
  f->map_ = static_cast<const std::byte*>(m);
  if (auto r = f->parse_header(); !r) return std::unexpected(r.error());
  return f;
}

Result<void> BufferFile::parse_header() {
  const detail::Bytes b({map_, map_size_});
  auto bad = [&](std::string why) { return fail(Errc::Parse, description_ + ": " + why); };

  auto magic = b.i64(0);
  if (!magic || static_cast<std::uint64_t>(*magic) != kMagic) return bad("not a Ghidra buffer file (bad magic)");
  file_id_ = *b.i64(8);
  if (*b.i32(16) != kHeaderFormatVersion) return bad("unsupported buffer file header format");
  block_size_ = *b.i32(20);
  first_free_ = *b.i32(24);
  const std::int32_t nparams = *b.i32(28);
  if (block_size_ < kMinimumBlockSize || block_size_ > kMaximumBlockSize) {
    return bad("unsupported block size " + std::to_string(block_size_));
  }
  if (map_size_ % static_cast<std::size_t>(block_size_) != 0) return bad("file length is not a whole number of blocks");

  // Parameters are confined to the header block.
  const detail::Bytes header({map_, static_cast<std::size_t>(block_size_)});
  std::int64_t off = kFixedHeaderLength;
  if (nparams < 0) return bad("negative parameter count");
  for (std::int32_t i = 0; i < nparams; ++i) {
    auto len = header.i32(off);
    if (!len || *len < 0) return bad("corrupt header parameter");
    auto name = header.slice(off + 4, *len);
    if (!name) return bad("header parameter runs past the header block");
    auto value = header.i32(off + 4 + *len);
    if (!value) return bad("header parameter runs past the header block");
    params_[std::string(reinterpret_cast<const char*>(name->data()), name->size())] = *value;
    off += 8 + *len;
  }
  // As LocalBufferFile computes it: whole blocks after the header block.
  buffer_count_ = static_cast<int>(static_cast<std::int64_t>(map_size_) / block_size_) - 1;
  return read_free_list();
}

// Empty buffers chain through their prefix id field, ending in a negative index.
Result<void> BufferFile::read_free_list() {
  for (int index = first_free_; index >= 0;) {
    if (free_.size() >= static_cast<std::size_t>(buffer_count_)) {
      return fail(Errc::Parse, description_ + ": free buffer list loops");
    }
    auto empty = is_empty(index);
    if (!empty) return std::unexpected(empty.error());
    if (!*empty) return fail(Errc::Parse, description_ + ": free list names buffer " + std::to_string(index) + ", which is in use");
    free_.push_back(index);
    const auto offset = static_cast<std::size_t>(index + 1) * static_cast<std::size_t>(block_size_);
    index = *detail::Bytes({map_ + offset, map_size_ - offset}).i32(1);
  }
  std::sort(free_.begin(), free_.end());
  return {};
}

Result<bool> BufferFile::is_empty(int index) const {
  if (source_ != nullptr) return source_->is_empty(index);
  if (index < 0 || index >= buffer_count_) {
    return fail(Errc::Parse, description_ + ": buffer " + std::to_string(index) + " out of range");
  }
  const auto offset = static_cast<std::size_t>(index + 1) * static_cast<std::size_t>(block_size_);
  return (static_cast<std::uint8_t>(map_[offset]) & kEmptyFlag) != 0;
}

Result<std::span<const std::byte>> BufferFile::buffer(int index) const {
  if (source_ != nullptr) return source_->buffer(index);
  auto empty = is_empty(index);
  if (!empty) return std::unexpected(empty.error());
  if (*empty) return fail(Errc::Parse, description_ + ": buffer " + std::to_string(index) + " is free");
  const auto offset = static_cast<std::size_t>(index + 1) * static_cast<std::size_t>(block_size_);
  return std::span<const std::byte>(map_ + offset + kPrefixSize, static_cast<std::size_t>(buffer_size()));
}

}  // namespace geryon::db
