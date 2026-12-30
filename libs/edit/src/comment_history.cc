#include "comment_history.hh"

#include <algorithm>
#include <cstdint>
#include <string>

namespace geryon::edit::detail {

namespace {

constexpr std::size_t kMinimumDiffSize = 100;       // StringDiffUtils.MINIMUM_DIFF_SIZE
constexpr std::size_t kLcsSizeLimit = 1'000'000;    // Lcs.DEFAULT_SIZE_LIMIT

std::u16string to_utf16(std::string_view s) {
  std::u16string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    const auto lead = static_cast<std::uint8_t>(s[i]);
    const int extra = lead < 0x80 ? 0 : (lead >> 5) == 6 ? 1 : (lead >> 4) == 14 ? 2 : (lead >> 3) == 30 ? 3 : 0;
    std::uint32_t cp = extra == 0 ? lead : lead & (0x3fU >> extra);
    for (int n = 1; n <= extra && i + static_cast<std::size_t>(n) < s.size(); ++n) {
      cp = (cp << 6) | (static_cast<std::uint8_t>(s[i + static_cast<std::size_t>(n)]) & 0x3fU);
    }
    i += static_cast<std::size_t>(extra) + 1;
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out.push_back(static_cast<char16_t>(0xd800 + (cp >> 10)));
      out.push_back(static_cast<char16_t>(0xdc00 + (cp & 0x3ff)));
    } else {
      out.push_back(static_cast<char16_t>(cp));
    }
  }
  return out;
}

std::string to_utf8(std::u16string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::uint32_t cp = s[i];
    if (cp >= 0xd800 && cp < 0xdc00 && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (s[++i] - 0xdc00);
    }
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
  }
  return out;
}

struct Line {
  std::u16string text;  // with its newline
  int start = 0;
  bool last = false;
  [[nodiscard]] std::u16string_view shown() const {
    std::u16string_view t = text;
    if (last && !t.empty() && t.back() == u'\n') t.remove_suffix(1);
    return t;
  }
};

std::vector<Line> split(const std::u16string& s) {
  std::vector<Line> out;
  if (!s.empty()) {
    int start = 0;
    std::size_t at = 0;
    while (true) {
      const std::size_t newline = s.find(u'\n', at);
      std::u16string text = s.substr(at, newline == std::u16string::npos ? newline : newline - at);
      text.push_back(u'\n');
      const int length = static_cast<int>(text.size());
      out.push_back(Line{std::move(text), start, false});
      start += length;
      if (newline == std::u16string::npos) break;
      at = newline + 1;
    }
  }
  if (out.empty()) out.push_back(Line{});
  out.back().last = true;
  return out;
}

// ReducingLcs: what's the same at either end is set aside first. The odd results at the edges,
// when one list runs out, are Ghidra's, and they shape what's stored.
std::size_t match_from_start(const std::vector<Line>& x, const std::vector<Line>& y) {
  std::size_t n = 0;
  while (n < x.size() && n < y.size()) {
    if (x[n].text != y[n].text) return n;
    ++n;
  }
  return 0;
}

std::size_t match_from_end(const std::vector<Line>& x, const std::vector<Line>& y) {
  std::size_t n = 0;
  for (std::size_t xi = x.size(), yi = y.size(); xi > 0 && yi > 0; --xi, --yi) {
    if (x[xi - 1].text != y[yi - 1].text) return n == 0 ? 0 : n - 1;
    ++n;
  }
  return 0;
}

std::vector<const Line*> common_lines(const std::vector<Line>& x, const std::vector<Line>& y) {
  const std::size_t start = match_from_start(x, y);
  const std::size_t end = match_from_end(x, y);
  const auto cut = [&](const std::vector<Line>& v) { return v.size() - end <= start ? start : v.size() - end; };
  const std::size_t end_x = cut(x);
  const std::size_t end_y = cut(y);
  const std::size_t nx = end_x - start;
  const std::size_t ny = end_y - start;
  std::vector<const Line*> middle;
  if (nx * ny <= kLcsSizeLimit) {
    std::vector<std::vector<int>> c(nx + 1, std::vector<int>(ny + 1, 0));
    for (std::size_t i = 1; i <= nx; ++i) {
      for (std::size_t j = 1; j <= ny; ++j) {
        c[i][j] = x[start + i - 1].text == y[start + j - 1].text ? c[i - 1][j - 1] + 1 : std::max(c[i][j - 1], c[i - 1][j]);
      }
    }
    std::size_t i = nx;
    std::size_t j = ny;
    while (i > 0 && j > 0) {
      if (c[i][j] == c[i - 1][j - 1] + 1 && x[start + i - 1].text == y[start + j - 1].text) {
        middle.push_back(&x[start + i - 1]);
        --i;
        --j;
      } else if (c[i][j] == c[i - 1][j]) {
        --i;
      } else {
        --j;
      }
    }
    std::ranges::reverse(middle);
  }
  std::vector<const Line*> out;
  for (std::size_t i = 0; i < start; ++i) out.push_back(&x[i]);
  out.insert(out.end(), middle.begin(), middle.end());
  for (std::size_t i = end_x; i < x.size(); ++i) out.push_back(&x[i]);
  return out;
}

std::size_t index_of(const std::vector<Line>& lines, const Line& line, std::size_t from) {
  for (std::size_t i = from; i < lines.size(); ++i) {
    if (lines[i].text == line.text) return i;
  }
  return lines.size();
}

CommentDiff inserted(std::u16string_view text, int start) { return CommentDiff{start, -1, true, to_utf8(text)}; }

// createDelete, whose loop leaves it with the last line's bounds alone: a run of lines is
// recorded as just its last line.
CommentDiff deleted(const std::vector<Line>& lines, std::size_t end, bool keep_last_newline) {
  const Line& last = lines[end - 1];
  int start = last.start;
  const int stop = last.start + static_cast<int>(last.text.size());
  if (!keep_last_newline && last.last) start -= 1;  // the newline before it
  return CommentDiff{start, stop, false, {}};
}

}  // namespace

std::vector<CommentDiff> line_diffs(std::string_view to, std::string_view from) {
  const std::u16string a_text = to_utf16(to);
  const std::u16string b_text = to_utf16(from);
  const CommentDiff replaced{-1, -1, true, std::string(from)};
  if (b_text.size() < kMinimumDiffSize) return {replaced};
  const std::vector<Line> a = split(a_text);
  const std::vector<Line> b = split(b_text);
  const std::vector<const Line*> commons = common_lines(a, b);
  if (commons.empty()) return {replaced};

  std::vector<CommentDiff> out;
  std::size_t a_last = 0;
  std::size_t b_last = 0;
  const auto joined = [&](std::size_t first, std::size_t end, bool leading_newline) {
    std::u16string text;
    if (leading_newline) text.push_back(u'\n');
    for (std::size_t i = first; i < end; ++i) text += b[i].shown();
    return text;
  };
  for (const Line* common : commons) {
    const std::size_t a_index = index_of(a, *common, a_last);
    const std::size_t b_index = index_of(b, *common, b_last);
    if (a_index > a_last) out.push_back(deleted(a, a_index, true));
    if (b_index > b_last) out.push_back(inserted(joined(b_last, b_index, false), a[a_index].start));
    a_last = a_index + 1;
    b_last = b_index + 1;
  }
  if (a_last < a.size()) out.push_back(deleted(a, a.size(), false));
  if (b_last < b.size()) out.push_back(inserted(joined(b_last, b.size(), true), static_cast<int>(a_text.size())));
  return out;
}

}  // namespace geryon::edit::detail
