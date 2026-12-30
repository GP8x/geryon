#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace geryon {

/// Builds one compact JSON line and writes it to a FILE*. Strings escape only '"', '\' and
/// control characters (as \u00XX), the convention the Java oracles share, so equal dumps are
/// equal bytes. The caller supplies valid UTF-8 and the structure; nothing is checked.
class JsonLine {
 public:
  explicit JsonLine(std::FILE* out) : out_(out) {}

  JsonLine& raw(std::string_view s) {
    buf_.append(s);
    return *this;
  }
  JsonLine& num(std::int64_t v) {
    buf_.append(std::to_string(v));
    return *this;
  }
  JsonLine& boolean(bool v) { return raw(v ? "true" : "false"); }
  JsonLine& str(std::string_view s) {
    buf_.push_back('"');
    for (char c : s) {
      const auto u = static_cast<unsigned char>(c);
      if (c == '"' || c == '\\') {
        buf_.push_back('\\');
        buf_.push_back(c);
      } else if (u < 0x20) {
        constexpr char hex[] = "0123456789abcdef";
        buf_.append("\\u00");
        buf_.push_back(hex[u >> 4]);
        buf_.push_back(hex[u & 0xf]);
      } else {
        buf_.push_back(c);
      }
    }
    buf_.push_back('"');
    return *this;
  }
  /// `"k":`, preceded by a comma unless it opens an object.
  JsonLine& key(std::string_view k) {
    if (!buf_.empty() && buf_.back() != '{') buf_.push_back(',');
    str(k);
    buf_.push_back(':');
    return *this;
  }
  /// Ends the line and returns it instead of writing it (for output that is sorted first).
  [[nodiscard]] std::string take() {
    buf_.push_back('\n');
    std::string out;
    out.swap(buf_);
    return out;
  }
  /// Writes a line that take() produced.
  void put(std::string_view line) { std::fwrite(line.data(), 1, line.size(), out_); }
  /// Ends the line and writes it.
  void end() {
    buf_.push_back('\n');
    std::fwrite(buf_.data(), 1, buf_.size(), out_);
    buf_.clear();
  }

 private:
  std::FILE* out_;
  std::string buf_;
};

}  // namespace geryon
