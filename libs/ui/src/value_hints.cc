#include "geryon/ui/value_hints.hh"

#include <algorithm>
#include <cstdint>
#include <string>

namespace geryon::ui {

namespace {

/// The digits of a constant without its C suffix (U, L, UL, ULL in any case).
std::string_view digits(std::string_view printed) {
  while (!printed.empty() && (printed.back() == 'U' || printed.back() == 'u' || printed.back() == 'L' || printed.back() == 'l')) printed.remove_suffix(1);
  return printed;
}

}  // namespace

std::optional<QString> constant_text(std::string_view printed, bool big_endian) {
  std::string_view d = digits(printed);
  if (!d.starts_with("0x") && !d.starts_with("0X")) return std::nullopt;
  d.remove_prefix(2);
  while (!d.empty() && d.front() == '0') d.remove_prefix(1);
  if (d.empty() || d.size() > 16) return std::nullopt;
  std::uint64_t value = 0;
  for (const char c : d) {
    int v = 0;
    if (c >= '0' && c <= '9') {
      v = c - '0';
    } else if (c >= 'a' && c <= 'f') {
      v = c - 'a' + 10;
    } else if (c >= 'A' && c <= 'F') {
      v = c - 'A' + 10;
    } else {
      return std::nullopt;
    }
    value = (value << 4) | static_cast<std::uint64_t>(v);
  }
  // Its bytes, low first, up to the highest that isn't zero.
  std::string bytes;
  for (std::uint64_t v = value; v != 0; v >>= 8) bytes.push_back(static_cast<char>(v & 0xff));
  if (bytes.size() < 2) return std::nullopt;
  if (!std::ranges::all_of(bytes, [](char c) { return c >= 0x20 && c <= 0x7e; })) return std::nullopt;
  // One byte over and over is a mask or a fill (0x5555555555555555), not text.
  if (std::ranges::all_of(bytes, [&](char c) { return c == bytes.front(); })) return std::nullopt;
  if (big_endian) std::ranges::reverse(bytes);
  return QString::fromLatin1(bytes.data(), static_cast<qsizetype>(bytes.size()));
}

bool constant_is_zero(std::string_view printed) {
  std::string_view d = digits(printed);
  if (d.starts_with("0x") || d.starts_with("0X")) d.remove_prefix(2);
  return !d.empty() && std::ranges::all_of(d, [](char c) { return c == '0'; });
}

}  // namespace geryon::ui
