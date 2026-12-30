#pragma once

#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>

#include "geryon/base/error.hh"

namespace geryon {

/// A whole file mapped read-only (private), unmapped on destruction. An empty file maps
/// to an empty span.
class MappedFile {
 public:
  ~MappedFile();
  MappedFile(const MappedFile&) = delete;
  MappedFile& operator=(const MappedFile&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<MappedFile>> open(const std::filesystem::path& path);
  [[nodiscard]] std::span<const std::byte> bytes() const { return {data_, size_}; }

 private:
  MappedFile() = default;
  const std::byte* data_ = nullptr;
  std::size_t size_ = 0;
};

}  // namespace geryon
