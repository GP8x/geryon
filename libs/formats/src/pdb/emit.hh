#pragma once

// What the type and symbol records' emit methods share: Java's DelimiterState, String.format for
// numbers (texts are appended, not formatted, so a NUL in one doesn't cut it short), and
// PdbByteReader.dumpBytes.

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace geryon::formats::pdb::emit {

/// DelimiterState: the start before the first value shown, the delimiter before each later one.
class Delimiter {
 public:
  Delimiter(std::string start, std::string delimiter) : start_(std::move(start)), delimiter_(std::move(delimiter)) {}
  std::string out(bool output, const std::string& value) {
    if (!output) return {};
    if (first_) {
      first_ = false;
      return start_ + value;
    }
    return delimiter_ + value;
  }

 private:
  std::string start_, delimiter_;
  bool first_ = true;
};

[[gnu::format(printf, 1, 2)]] inline std::string format(const char* f, ...) {
  std::va_list args;
  va_start(args, f);
  std::va_list again;
  va_copy(again, args);
  const int n = std::vsnprintf(nullptr, 0, f, args);
  va_end(args);
  std::string out(static_cast<std::size_t>(n), '\0');
  std::vsnprintf(out.data(), out.size() + 1, f, again);
  va_end(again);
  return out;
}

/// Java's %X of a long: its 64-bit two's complement, as unsigned long long.
inline unsigned long long ul(std::int64_t v) { return static_cast<unsigned long long>(v); }
/// Java's %X of an int.
inline unsigned u(std::int32_t v) { return static_cast<unsigned>(v); }
/// Java's %d of a long.
inline long long ll(std::int64_t v) { return static_cast<long long>(v); }

/// PdbByteReader.dumpBytes: sixteen to a line, each line after a newline and its offset.
inline std::string bytes_dump(const std::vector<std::uint8_t>& data) {
  std::string out;
  for (std::size_t i = 0; i < data.size();) {
    out += format("\n%06x", static_cast<unsigned>(i));
    for (int j = 0; j < 16 && i < data.size(); ++j, ++i) out += format(" %02x", data[i]);
  }
  return out;
}

}  // namespace geryon::formats::pdb::emit
