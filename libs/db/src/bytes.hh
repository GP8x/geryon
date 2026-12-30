#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "geryon/base/error.hh"

namespace geryon::db::detail {

/// Bounds-checked big-endian reads over a byte span. Every read of file data goes through
/// this: Ghidra databases are big-endian, and a corrupt or hostile file must produce an
/// error, never an out-of-bounds access.
class Bytes {
 public:
  explicit Bytes(std::span<const std::byte> data) : data_(data) {}

  [[nodiscard]] std::size_t size() const { return data_.size(); }
  [[nodiscard]] std::span<const std::byte> span() const { return data_; }

  [[nodiscard]] bool has(std::int64_t offset, std::int64_t length) const {
    return offset >= 0 && length >= 0 && static_cast<std::uint64_t>(offset) <= data_.size() &&
           static_cast<std::uint64_t>(length) <= data_.size() - static_cast<std::uint64_t>(offset);
  }

  [[nodiscard]] Result<std::uint8_t> u8(std::int64_t offset) const {
    if (!has(offset, 1)) return out_of_range(offset, 1);
    return static_cast<std::uint8_t>(data_[static_cast<std::size_t>(offset)]);
  }
  [[nodiscard]] Result<std::int8_t> i8(std::int64_t offset) const {
    auto v = u8(offset);
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int8_t>(*v);
  }
  [[nodiscard]] Result<std::int16_t> i16(std::int64_t offset) const {
    auto v = be(offset, 2);
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int16_t>(*v);
  }
  [[nodiscard]] Result<std::int32_t> i32(std::int64_t offset) const {
    auto v = be(offset, 4);
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int32_t>(*v);
  }
  [[nodiscard]] Result<std::int64_t> i64(std::int64_t offset) const {
    auto v = be(offset, 8);
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int64_t>(*v);
  }
  [[nodiscard]] Result<std::span<const std::byte>> slice(std::int64_t offset, std::int64_t length) const {
    if (!has(offset, length)) return out_of_range(offset, length);
    return data_.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(length));
  }

 private:
  [[nodiscard]] Result<std::uint64_t> be(std::int64_t offset, int n) const {
    if (!has(offset, n)) return out_of_range(offset, n);
    std::uint64_t v = 0;
    for (int i = 0; i < n; ++i) {
      v = (v << 8) | static_cast<std::uint8_t>(data_[static_cast<std::size_t>(offset) + static_cast<std::size_t>(i)]);
    }
    return v;
  }
  [[nodiscard]] std::unexpected<Error> out_of_range(std::int64_t offset, std::int64_t length) const {
    return fail(Errc::Parse, "read of " + std::to_string(length) + " bytes at offset " +
                                 std::to_string(offset) + " exceeds " + std::to_string(data_.size()));
  }

  std::span<const std::byte> data_;
};

}  // namespace geryon::db::detail
