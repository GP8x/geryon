#include "geryon/formats/golang/version.hh"

#include <charconv>
#include <cstdint>

namespace geryon::formats::golang {

namespace {

/// Integer.parseInt: an optional sign, then decimal digits, within an int.
bool parse_int(std::string_view s, int& out) {
  if (s.empty()) return false;
  std::string_view digits = s;
  bool negative = false;
  if (digits.front() == '+' || digits.front() == '-') {
    negative = digits.front() == '-';
    digits.remove_prefix(1);
  }
  if (digits.empty()) return false;
  long long v = 0;
  const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), v);
  if (ec != std::errc() || end != digits.data() + digits.size()) return false;
  if (negative) v = -v;
  if (v < INT32_MIN || v > INT32_MAX) return false;
  out = static_cast<int>(v);
  return true;
}

GoVer parse_with(std::string_view s, int missing_patch) {
  // replaceAll("[^.0-9].*$", ""): everything from the first other character on goes.
  const std::size_t cut = s.find_first_not_of(".0123456789");
  if (cut != std::string_view::npos) s = s.substr(0, cut);
  // split("\\."): trailing empty parts dropped.
  std::vector<std::string_view> parts;
  std::size_t from = 0;
  while (true) {
    const std::size_t dot = s.find('.', from);
    parts.push_back(s.substr(from, dot == std::string_view::npos ? std::string_view::npos : dot - from));
    if (dot == std::string_view::npos) break;
    from = dot + 1;
  }
  while (!parts.empty() && parts.back().empty()) parts.pop_back();
  if (parts.size() < 2) return GoVer::invalid();
  GoVer v;
  if (!parse_int(parts[0], v.major) || !parse_int(parts[1], v.minor)) return GoVer::invalid();
  v.patch = missing_patch;
  if (parts.size() > 2 && !parse_int(parts[2], v.patch)) return GoVer::invalid();
  return v;
}

bool blank(std::string_view s) { return s.find_first_not_of(" \t\n\v\f\r\x1c\x1d\x1e\x1f") == std::string_view::npos; }

std::string_view trim(std::string_view s) {
  // String.trim: what's at or under U+0020 at either end.
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
  return s;
}

}  // namespace

GoVer GoVer::parse(std::string_view s) { return parse_with(s, 0); }

GoVer GoVer::parse_wildcard_patch(std::string_view s) { return parse_with(s, -1); }

int GoVer::compare(const GoVer& o) const {
  if (major != o.major) return major < o.major ? -1 : 1;
  if (minor != o.minor) return minor < o.minor ? -1 : 1;
  if (patch == -1 || o.patch == -1 || patch == o.patch) return 0;
  return patch < o.patch ? -1 : 1;
}

std::string GoVer::str() const {
  std::string s = std::to_string(major) + "." + std::to_string(minor);
  if (patch != -1) s += "." + std::to_string(patch);
  return s;
}

GoVerRange GoVerRange::parse(std::string_view s) {
  // split("[+-]", -1): every part, empty ones included.
  const std::size_t sep = s.find_first_of("+-");
  const std::string_view start_text = s.substr(0, sep);
  GoVerRange r;
  r.start = blank(start_text) ? GoVer::any() : GoVer::parse_wildcard_patch(start_text);
  if (sep == std::string_view::npos) {
    r.end = r.start;  // endStr == startStr: the one part
  } else {
    std::string_view end_text = s.substr(sep + 1);
    end_text = end_text.substr(0, end_text.find_first_of("+-"));
    r.end = blank(end_text) ? GoVer::any() : GoVer::parse_wildcard_patch(end_text);
  }
  if ((r.start.is_wildcard() && r.end.is_wildcard()) || r.start.is_invalid() || r.end.is_invalid()) return {};
  return r;
}

bool GoVerRange::contains(const GoVer& v) const {
  return !start.is_invalid() && !end.is_invalid() && (start.is_wildcard() || start.compare(v) <= 0) && (end.is_wildcard() || end.compare(v) >= 0);
}

Result<GoVerSet> GoVerSet::parse(std::string_view s) {
  const std::string_view whole = trim(s);
  if (whole.size() == 3 && (whole[0] | 0x20) == 'a' && (whole[1] | 0x20) == 'l' && (whole[2] | 0x20) == 'l') return all();
  GoVerSet out;
  std::size_t from = 0;
  while (from <= s.size()) {
    const std::size_t comma = s.find(',', from);
    const std::string_view part = trim(s.substr(from, comma == std::string_view::npos ? std::string_view::npos : comma - from));
    from = comma == std::string_view::npos ? s.size() + 1 : comma + 1;
    if (part.empty()) continue;
    const GoVerRange range = GoVerRange::parse(part);
    if (range.is_empty()) continue;
    if (range.start.is_wildcard() && !out.ranges.empty()) {
      return fail(Errc::Parse, "Invalid start wildcard position: [" + std::string(s) + "]");
    }
    if (!out.ranges.empty() && out.ranges.back().end.is_wildcard()) {
      return fail(Errc::Parse, "Invalid end wildcard position: [" + std::string(s) + "]");
    }
    out.ranges.push_back(range);
  }
  return out;
}

bool GoVerSet::contains(const GoVer& v) const {
  for (const GoVerRange& r : ranges) {
    if (r.contains(v)) return true;
  }
  return false;
}

}  // namespace geryon::formats::golang
