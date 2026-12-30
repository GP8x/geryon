#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace geryon {

/// Incremental SHA-256 (OpenSSL's implementation).
class Sha256 {
 public:
  Sha256();
  ~Sha256();
  Sha256(const Sha256&) = delete;
  Sha256& operator=(const Sha256&) = delete;

  void update(std::span<const std::byte> data);
  void update(std::string_view data) { update(std::as_bytes(std::span(data.data(), data.size()))); }
  /// The digest; the object is spent afterwards.
  [[nodiscard]] std::array<std::uint8_t, 32> finish();

 private:
  struct State;
  std::unique_ptr<State> state_;
};

/// Lower-case hex of `data`.
[[nodiscard]] std::string to_hex(std::span<const std::byte> data);
[[nodiscard]] std::string sha256_hex(std::span<const std::byte> data);
/// Lower-case hex of `data`'s MD5, as loaders record a file's (MD5Utilities.getMD5Hash).
[[nodiscard]] std::string md5_hex(std::span<const std::byte> data);
[[nodiscard]] inline std::string sha256_hex(std::string_view data) {
  return sha256_hex(std::as_bytes(std::span(data.data(), data.size())));
}

}  // namespace geryon
