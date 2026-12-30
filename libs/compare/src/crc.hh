#pragma once

// SimpleCRC32 (Ghidra's generic.hash): the CRC-32 table, hashOneByte, and Pinning's hashTwo.

#include <array>
#include <cstdint>

namespace geryon::compare::detail {

constexpr std::array<std::uint32_t, 256> crc_table() {
  std::array<std::uint32_t, 256> t{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int k = 0; k < 8; ++k) c = (c & 1) != 0 ? 0xedb88320u ^ (c >> 1) : c >> 1;
    t[i] = c;
  }
  return t;
}
inline constexpr std::array<std::uint32_t, 256> kCrc = crc_table();

/// SimpleCRC32.hashOneByte.
inline std::int32_t crc_byte(std::int32_t hash, std::int32_t value) {
  const auto h = static_cast<std::uint32_t>(hash);
  return static_cast<std::int32_t>(kCrc[(h ^ static_cast<std::uint32_t>(value)) & 0xff] ^ (h >> 8));
}

/// Pinning.hashTwo: both values' bytes, low first, into a CRC from zero.
inline std::int32_t hash_two(std::int32_t first, std::int32_t second) {
  std::int32_t r = 0;
  for (int i = 0; i < 4; ++i) r = crc_byte(r, first >> (i * 8));
  for (int i = 0; i < 4; ++i) r = crc_byte(r, second >> (i * 8));
  return r;
}

}  // namespace geryon::compare::detail
