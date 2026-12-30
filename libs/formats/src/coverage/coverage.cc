#include "geryon/formats/coverage.hh"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace geryon::formats::coverage {

namespace {

constexpr std::string_view kDrcov = "DRCOV VERSION:";
/// More warnings than this about one thing are counted, not listed.
constexpr std::size_t kMostWarnings = 8;

std::string_view text_of(std::span<const std::byte> bytes) {
  return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
  return s;
}

/// The text up to the next line feed, from `at`, which moves past it.
std::string_view next_line(std::string_view text, std::size_t& at) {
  const std::size_t end = text.find('\n', at);
  const std::size_t stop = end == std::string_view::npos ? text.size() : end;
  std::string_view line = text.substr(at, stop - at);
  at = end == std::string_view::npos ? text.size() : end + 1;
  if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
  return line;
}

std::string shown(std::string_view s) {
  std::string out;
  for (char c : s.substr(0, 60)) out += static_cast<unsigned char>(c) < 0x20 || c == 0x7f ? '?' : c;
  if (s.size() > 60) out += "…";
  return out;
}

/// A number in hex ("0x" before it, or `hex`) or decimal, all of `s`.
std::optional<std::uint64_t> number(std::string_view s, bool hex) {
  s = trim(s);
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s.remove_prefix(2);
    hex = true;
  }
  if (s.empty()) return std::nullopt;
  std::uint64_t v = 0;
  const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, hex ? 16 : 10);
  if (ec != std::errc() || end != s.data() + s.size()) return std::nullopt;
  return v;
}

std::string base_name(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

std::string_view prefix_of(std::string_view line, std::string_view key) {
  if (!line.starts_with(key)) return {};
  return trim(line.substr(key.size()));
}

std::string at_line(std::size_t line) { return "line " + std::to_string(line) + ": "; }

/// "Module Table: 11" or "Module Table: version 2, count 11".
Result<std::pair<int, std::uint64_t>> module_table_header(std::string_view line, std::size_t n) {
  const std::string_view rest = prefix_of(line, "Module Table:");
  if (!line.starts_with("Module Table:")) return fail(Errc::Parse, at_line(n) + "expected \"Module Table:\", not \"" + shown(line) + "\"");
  if (rest.find(',') == std::string_view::npos) {
    const auto count = number(rest, false);
    if (!count) return fail(Errc::Parse, at_line(n) + "the module table's count isn't a number: \"" + shown(rest) + "\"");
    return std::pair{1, *count};
  }
  const std::size_t comma = rest.find(',');
  const std::string_view version = trim(rest.substr(0, comma)), count = trim(rest.substr(comma + 1));
  if (!version.starts_with("version ") || !count.starts_with("count ")) {
    return fail(Errc::Parse, at_line(n) + "expected \"version N, count M\" after \"Module Table:\", not \"" + shown(rest) + "\"");
  }
  const auto v = number(version.substr(8), false);
  const auto c = number(count.substr(6), false);
  if (!v || !c || *v < 2 || *v > 64) return fail(Errc::Parse, at_line(n) + "the module table's version or count isn't one: \"" + shown(rest) + "\"");
  return std::pair{static_cast<int>(*v), *c};
}

/// A module's line, by the table's columns: each field up to a comma, the path (the last column)
/// all that's left, commas and all.
Result<Module> module_line(std::string_view line, const std::vector<std::string>& columns, int table_version, std::size_t n) {
  Module m;
  bool has_id = false, has_path = false;
  std::size_t at = 0;
  for (std::size_t c = 0; c < columns.size(); ++c) {
    std::string_view field;
    if (c + 1 == columns.size()) {
      field = line.substr(std::min(at, line.size()));
    } else {
      const std::size_t comma = line.find(',', at);
      if (comma == std::string_view::npos) {
        return fail(Errc::Parse, at_line(n) + "a module has " + std::to_string(c + 1) + " of the table's " + std::to_string(columns.size()) + " columns");
      }
      field = line.substr(at, comma - at);
      at = comma + 1;
    }
    field = trim(field);
    const std::string& column = columns[c];
    if (column == "path") {
      if (field.empty()) return fail(Errc::Parse, at_line(n) + "a module has no path");
      m.path = std::string(field);
      has_path = true;
      continue;
    }
    // The id and containing_id are decimal; the rest of the numbers hex, "0x" or not.
    const bool decimal = column == "id" || column == "containing_id" || (table_version == 1 && column == "size");
    std::optional<std::uint64_t> v;
    if (column == "id" || column == "containing_id" || column == "base" || column == "start" || column == "end" || column == "entry" ||
        column == "offset" || column == "preferred_base" || column == "size") {
      v = number(field, !decimal);
      // drcov writes containing_id as a signed number, which is -1 for none in some versions.
      if (!v && column == "containing_id" && field == "-1") v = ~std::uint64_t{0};
      if (!v) return fail(Errc::Parse, at_line(n) + "a module's " + column + " isn't a number: \"" + shown(field) + "\"");
    }
    if (column == "id") {
      if (*v > 0xffffffffu) return fail(Errc::Parse, at_line(n) + "a module's id is out of range");
      m.id = static_cast<std::int64_t>(*v);
      has_id = true;
    } else if (column == "containing_id") {
      m.containing_id = *v == ~std::uint64_t{0} || *v > 0xffffffffu ? -1 : static_cast<std::int64_t>(*v);
    } else if (column == "base" || column == "start") {
      m.base = *v;
      m.mapped = true;
    } else if (column == "end") {
      m.end = *v;
    } else if (column == "size") {
      m.end = m.base + *v;
    } else if (column == "entry") {
      m.entry = *v;
    } else if (column == "offset") {
      m.offset = *v;
    } else if (column == "preferred_base") {
      m.preferred_base = *v;
    }
    // checksum, timestamp and what drcov may add later: not needed.
  }
  if (!has_id || !has_path) return fail(Errc::Parse, at_line(n) + "the module table has no id or path column");
  if (m.mapped && m.end < m.base) return fail(Errc::Parse, at_line(n) + "a module ends before it starts");
  m.name = base_name(m.path);
  return m;
}

void warn(File& f, std::string text) {
  if (f.warnings.size() < kMostWarnings * 4) f.warnings.push_back(std::move(text));
}

/// A text BB table's records: "module[  3]: 0x0000000000001234,  12".
Result<void> text_blocks(File& f, std::string_view text, std::size_t& at, std::size_t& line_number, const std::map<std::int64_t, std::size_t>& by_id) {
  std::size_t unknown = 0;
  for (std::uint64_t i = 0; i < f.claimed_blocks && at < text.size(); ++i) {
    ++line_number;
    const std::string_view line = trim(next_line(text, at));
    if (line.empty()) {
      --i;
      continue;
    }
    const std::size_t open = line.find('['), close = line.find(']'), colon = line.find(':');
    if (!line.starts_with("module") || open == std::string_view::npos || close == std::string_view::npos || close < open || colon == std::string_view::npos || colon < close) {
      return fail(Errc::Parse, at_line(line_number) + "expected \"module[N]: start, size\", not \"" + shown(line) + "\"");
    }
    const auto id = number(line.substr(open + 1, close - open - 1), false);
    const std::string_view rest = line.substr(colon + 1);
    const std::size_t comma = rest.find(',');
    const auto start = comma == std::string_view::npos ? std::nullopt : number(rest.substr(0, comma), true);
    const auto size = comma == std::string_view::npos ? std::nullopt : number(rest.substr(comma + 1), false);
    if (!id || !start || !size || *start > 0xffffffffu || *size > 0xffffu) {
      return fail(Errc::Parse, at_line(line_number) + "a block's module, start or size isn't a number in range: \"" + shown(line) + "\"");
    }
    const auto module = by_id.find(static_cast<std::int64_t>(*id));
    if (module == by_id.end()) {
      ++unknown;
      continue;
    }
    f.blocks.push_back({*start, static_cast<std::uint32_t>(*size), static_cast<std::int32_t>(module->second), -1});
  }
  if (unknown != 0) warn(f, unknown == 1 ? std::string("1 block names a module the module table doesn't have") : std::to_string(unknown) + " blocks name a module the module table doesn't have");
  if (f.blocks.size() + unknown < f.claimed_blocks) {
    warn(f, "the BB table says it holds " + std::to_string(f.claimed_blocks) + " blocks; the file has " + std::to_string(f.blocks.size() + unknown));
  }
  return {};
}

std::uint32_t le32(const std::byte* p) {
  return static_cast<std::uint32_t>(p[0]) | static_cast<std::uint32_t>(p[1]) << 8 | static_cast<std::uint32_t>(p[2]) << 16 | static_cast<std::uint32_t>(p[3]) << 24;
}
std::uint16_t le16(const std::byte* p) { return static_cast<std::uint16_t>(static_cast<unsigned>(p[0]) | static_cast<unsigned>(p[1]) << 8); }

/// Comment or empty: skipped by the text formats.
bool skipped(std::string_view line) { return line.empty() || line.front() == '#' || line.front() == ';'; }

/// "<offset>[ ,]<size>": the offset in hex, the size in decimal or 0x hex.
Result<std::pair<std::uint64_t, std::uint32_t>> offset_and_size(std::string_view text, std::size_t n, std::string_view what) {
  text = trim(text);
  const std::size_t gap = text.find_first_of(" \t,");
  const std::string_view first = gap == std::string_view::npos ? text : text.substr(0, gap);
  const auto offset = number(first, true);
  if (!offset) return fail(Errc::Parse, at_line(n) + std::string(what) + " isn't a hex number: \"" + shown(first) + "\"");
  std::uint32_t size = 0;
  if (gap != std::string_view::npos) {
    std::string_view rest = trim(text.substr(gap));
    if (!rest.empty() && rest.front() == ',') rest = trim(rest.substr(1));
    const auto s = number(rest, false);
    if (!s || *s > 0xffffffffu) return fail(Errc::Parse, at_line(n) + "a size isn't a number in range: \"" + shown(rest) + "\"");
    size = static_cast<std::uint32_t>(*s);
  }
  return std::pair{*offset, size};
}

std::string_view without_bom(std::string_view text) {
  if (text.starts_with("\xEF\xBB\xBF")) text.remove_prefix(3);
  return text;
}

}  // namespace

namespace {

/// A Tenet line's pairs: "name=0x…" or "mr=0x…:hex", comma-separated; none where it isn't one.
std::optional<std::vector<std::pair<std::string_view, std::string_view>>> tenet_pairs(std::string_view line) {
  std::vector<std::pair<std::string_view, std::string_view>> out;
  std::size_t at = 0;
  while (at <= line.size()) {
    const std::size_t comma = std::min(line.find(',', at), line.size());
    const std::string_view part = trim(line.substr(at, comma - at));
    at = comma + 1;
    if (part.empty()) continue;
    const std::size_t eq = part.find('=');
    if (eq == std::string_view::npos || eq == 0) return std::nullopt;
    const std::string_view name = part.substr(0, eq), value = part.substr(eq + 1);
    if (!std::ranges::all_of(name, [](char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); })) return std::nullopt;
    if (!value.starts_with("0x") && !value.starts_with("0X")) return std::nullopt;
    out.emplace_back(name, value);
  }
  if (out.empty()) return std::nullopt;
  return out;
}

bool same_name(std::string_view a, std::string_view b) {
  return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y)); });
}

}  // namespace

std::string_view format_name(Format format) {
  switch (format) {
    case Format::Drcov: return "drcov";
    case Format::ModuleOffsets: return "module+offset";
    case Format::Addresses: return "addresses";
    case Format::Tenet: return "tenet";
  }
  return {};
}

std::optional<Format> format_by_name(std::string_view name) {
  if (name == "drcov") return Format::Drcov;
  if (name == "module+offset" || name == "modoff") return Format::ModuleOffsets;
  if (name == "addresses") return Format::Addresses;
  if (name == "tenet") return Format::Tenet;
  return std::nullopt;
}

std::optional<Format> detect(std::span<const std::byte> bytes) {
  const std::string_view text = without_bom(text_of(bytes));
  if (text.starts_with(kDrcov)) return Format::Drcov;
  std::size_t at = 0;
  while (at < text.size()) {
    const std::string_view line = trim(next_line(text, at));
    if (skipped(line)) continue;
    if (tenet_pairs(line)) return Format::Tenet;
    return line.find('+') != std::string_view::npos ? Format::ModuleOffsets : Format::Addresses;
  }
  return std::nullopt;
}

Result<File> read_drcov(std::span<const std::byte> bytes) {
  File f;
  f.format = Format::Drcov;
  const std::string_view all = text_of(bytes);
  const std::size_t bom = without_bom(all).size() != all.size() ? 3 : 0;
  std::size_t at = bom, n = 0;
  const auto line = [&] {
    ++n;
    return next_line(all, at);
  };
  // DRCOV VERSION: 2, then DRCOV FLAVOR: drcov.
  const std::string_view first = line();
  if (!first.starts_with(kDrcov)) return fail(Errc::Parse, "not a drcov log: it doesn't start with \"DRCOV VERSION:\"");
  const auto version = number(prefix_of(first, kDrcov), false);
  if (!version) return fail(Errc::Parse, at_line(1) + "the drcov version isn't a number: \"" + shown(prefix_of(first, kDrcov)) + "\"");
  if (*version != 2 && *version != 3) return fail(Errc::Unsupported, "drcov version " + std::to_string(*version) + " isn't one Geryon reads: versions 2 and 3 are");
  f.version = static_cast<int>(*version);
  std::string_view next = line();
  if (next.starts_with("DRCOV FLAVOR:")) {
    f.flavor = std::string(prefix_of(next, "DRCOV FLAVOR:"));
    next = line();
  } else {
    warn(f, "it has no DRCOV FLAVOR line");
  }
  // The module table.
  auto header = module_table_header(trim(next), n);
  if (!header) return std::unexpected(header.error());
  f.module_table_version = header->first;
  const std::uint64_t count = header->second;
  if (f.module_table_version == 1) {
    f.columns = {"id", "size", "path"};
  } else {
    const std::string_view columns = trim(line());
    if (!columns.starts_with("Columns:")) return fail(Errc::Parse, at_line(n) + "expected the module table's \"Columns:\" line, not \"" + shown(columns) + "\"");
    std::string_view rest = prefix_of(columns, "Columns:");
    while (!rest.empty()) {
      const std::size_t comma = rest.find(',');
      f.columns.emplace_back(trim(rest.substr(0, comma)));
      if (comma == std::string_view::npos) break;
      rest = rest.substr(comma + 1);
    }
    if (f.columns.size() > 32) return fail(Errc::Parse, at_line(n) + "the module table has more columns than any drcov writes");
    if (std::ranges::find(f.columns, "id") == f.columns.end() || f.columns.back() != "path") {
      return fail(Errc::Parse, at_line(n) + "the module table's columns have no id, or don't end with the path");
    }
  }
  std::map<std::int64_t, std::size_t> by_id;
  for (std::uint64_t i = 0; i < count; ++i) {
    if (at >= all.size()) {
      return fail(Errc::Parse, "the module table says it holds " + std::to_string(count) + " modules; the file ends after " + std::to_string(i));
    }
    const std::string_view text = trim(line());
    if (text.starts_with("BB Table:")) {
      return fail(Errc::Parse, at_line(n) + "the module table says it holds " + std::to_string(count) + " modules; it has " + std::to_string(i));
    }
    auto m = module_line(text, f.columns, f.module_table_version, n);
    if (!m) return std::unexpected(m.error());
    if (!by_id.emplace(m->id, f.modules.size()).second) return fail(Errc::Parse, at_line(n) + "module id " + std::to_string(m->id) + " appears twice");
    f.modules.push_back(std::move(*m));
  }
  // A containing module that isn't in the table stands alone.
  for (Module& m : f.modules) {
    if (m.containing_id >= 0 && !by_id.contains(m.containing_id)) m.containing_id = -1;
  }
  // BB Table: 861 bbs
  std::string_view table;
  while (at < all.size()) {
    table = trim(line());
    if (!table.empty()) break;
  }
  if (!table.starts_with("BB Table:")) {
    return fail(Errc::Parse, table.empty() ? std::string("the file ends before its BB table") : at_line(n) + "expected \"BB Table: N bbs\", not \"" + shown(table) + "\"");
  }
  std::string_view claimed = prefix_of(table, "BB Table:");
  if (const std::size_t space = claimed.find(' '); space != std::string_view::npos) claimed = claimed.substr(0, space);
  const auto blocks = number(claimed, false);
  if (!blocks) return fail(Errc::Parse, at_line(n) + "the BB table's count isn't a number: \"" + shown(claimed) + "\"");
  f.claimed_blocks = *blocks;
  // The text form starts "module id, start, size:"; else the records are binary.
  const std::string_view rest = all.substr(std::min(at, all.size()));
  if (rest.starts_with("module id")) {
    const std::string_view head = trim(line());
    if (head != "module id, start, size:") return fail(Errc::Parse, at_line(n) + "expected \"module id, start, size:\", not \"" + shown(head) + "\"");
    if (auto r = text_blocks(f, all, at, n, by_id); !r) return std::unexpected(r.error());
    return f;
  }
  constexpr std::size_t kRecord = 8;
  const std::size_t held = rest.size() / kRecord;
  const std::uint64_t taken = std::min<std::uint64_t>(held, *blocks);
  f.blocks.reserve(static_cast<std::size_t>(taken));
  std::size_t unknown = 0;
  for (std::uint64_t i = 0; i < taken; ++i) {
    const std::byte* p = bytes.data() + at + i * kRecord;
    const std::uint32_t start = le32(p);
    const std::uint16_t size = le16(p + 4);
    const std::uint16_t module = le16(p + 6);
    const auto it = by_id.find(module);
    if (it == by_id.end()) {
      ++unknown;
      continue;
    }
    f.blocks.push_back({start, size, static_cast<std::int32_t>(it->second), -1});
  }
  if (unknown != 0) warn(f, unknown == 1 ? std::string("1 block names a module the module table doesn't have") : std::to_string(unknown) + " blocks name a module the module table doesn't have");
  if (held < *blocks) warn(f, "the BB table says it holds " + std::to_string(*blocks) + " blocks; the file has " + std::to_string(held));
  if (const std::size_t extra = rest.size() - taken * kRecord; extra != 0 && held >= *blocks) {
    warn(f, std::to_string(extra) + " bytes follow the BB table");
  }
  return f;
}

Result<File> read_module_offsets(std::string_view text) {
  File f;
  f.format = Format::ModuleOffsets;
  text = without_bom(text);
  std::map<std::string, std::size_t, std::less<>> by_name;
  std::size_t at = 0, n = 0;
  while (at < text.size()) {
    ++n;
    const std::string_view line = trim(next_line(text, at));
    if (skipped(line)) continue;
    // The module's name is all before the last '+', which may have '+' of its own ("libstdc++.so").
    const std::size_t plus = line.rfind('+');
    if (plus == std::string_view::npos || plus == 0) return fail(Errc::Parse, at_line(n) + "expected module+offset, not \"" + shown(line) + "\"");
    const std::string_view name = trim(line.substr(0, plus));
    if (name.empty()) return fail(Errc::Parse, at_line(n) + "a line has no module's name: \"" + shown(line) + "\"");
    auto place = offset_and_size(line.substr(plus + 1), n, "an offset");
    if (!place) return std::unexpected(place.error());
    auto it = by_name.find(name);
    if (it == by_name.end()) {
      Module m;
      m.id = static_cast<std::int64_t>(f.modules.size());
      m.path = std::string(name);
      m.name = base_name(name);
      it = by_name.emplace(std::string(name), f.modules.size()).first;
      f.modules.push_back(std::move(m));
    }
    f.blocks.push_back({place->first, place->second, static_cast<std::int32_t>(it->second), -1});
  }
  return f;
}

Result<File> read_addresses(std::string_view text) {
  File f;
  f.format = Format::Addresses;
  text = without_bom(text);
  std::map<std::string, std::size_t, std::less<>> spaces;
  std::size_t at = 0, n = 0;
  while (at < text.size()) {
    ++n;
    std::string_view line = trim(next_line(text, at));
    if (skipped(line)) continue;
    // "ram:00401000": a space's name before a colon.
    std::int32_t space = -1;
    if (const std::size_t colon = line.find(':'); colon != std::string_view::npos) {
      const std::string_view name = trim(line.substr(0, colon));
      const bool word = !name.empty() && name.size() <= 64 && std::ranges::all_of(name, [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
      });
      if (!word) return fail(Errc::Parse, at_line(n) + "what's before the colon isn't a space's name: \"" + shown(line) + "\"");
      auto it = spaces.find(name);
      if (it == spaces.end()) {
        it = spaces.emplace(std::string(name), f.spaces.size()).first;
        f.spaces.emplace_back(name);
      }
      space = static_cast<std::int32_t>(it->second);
      line = line.substr(colon + 1);
    }
    auto place = offset_and_size(line, n, "an address");
    if (!place) return std::unexpected(place.error());
    f.blocks.push_back({place->first, place->second, -1, space});
  }
  return f;
}

Result<File> read_tenet(std::string_view text, std::string_view pc) {
  File f;
  f.format = Format::Tenet;
  text = without_bom(text);
  std::set<std::uint64_t> seen;
  std::size_t at = 0, n = 0, missing = 0;
  bool first = true;
  while (at < text.size()) {
    ++n;
    const std::string_view line = trim(next_line(text, at));
    if (line.empty()) continue;
    const auto pairs = tenet_pairs(line);
    if (!pairs) return fail(Errc::Parse, at_line(n) + "expected name=0x… pairs, not \"" + shown(line) + "\"");
    // "slide=0x…" alone on the first line.
    if (first && pairs->size() == 1 && same_name(pairs->front().first, "slide")) {
      first = false;
      const auto slide = number(pairs->front().second, true);
      if (!slide) return fail(Errc::Parse, at_line(n) + "the slide isn't a number: \"" + shown(line) + "\"");
      f.slide = *slide;
      continue;
    }
    first = false;
    if (f.pc_register.empty()) {
      // The program's program counter, else the first of the usual ones this line has.
      for (const std::string_view name : pc.empty() ? std::vector<std::string_view>{"rip", "eip", "pc", "ip"} : std::vector<std::string_view>{pc}) {
        if (std::ranges::any_of(*pairs, [&](const auto& p) { return same_name(p.first, name); })) {
          f.pc_register = std::string(name);
          break;
        }
      }
    }
    const auto it = std::ranges::find_if(*pairs, [&](const auto& p) { return !f.pc_register.empty() && same_name(p.first, f.pc_register); });
    if (it == pairs->end()) {
      ++missing;
      continue;
    }
    const auto value = number(it->second, true);
    if (!value) return fail(Errc::Parse, at_line(n) + "the program counter isn't a number: \"" + shown(line) + "\"");
    if (f.slide && *value < *f.slide) {
      ++missing;
      continue;
    }
    const std::uint64_t offset = f.slide ? *value - *f.slide : *value;
    if (seen.insert(offset).second) f.blocks.push_back({offset, 0, -1, -1});
  }
  if (f.pc_register.empty() && !pc.empty()) return fail(Errc::Parse, "no line of the trace has the program counter " + std::string(pc));
  if (f.pc_register.empty() && n > 0 && missing > 0) return fail(Errc::Parse, "no line of the trace has rip, eip, pc or ip: say which register is the program counter");
  if (missing != 0) warn(f, std::to_string(missing) + (missing == 1 ? " line has" : " lines have") + " no program counter (" + f.pc_register + ") in the program");
  return f;
}

Result<File> read(std::span<const std::byte> bytes, std::optional<Format> format, std::string_view pc) {
  if (!format) format = detect(bytes);
  if (!format) return fail(Errc::Parse, "the file is empty: it has no coverage");
  switch (*format) {
    case Format::Drcov: return read_drcov(bytes);
    case Format::ModuleOffsets: return read_module_offsets(text_of(bytes));
    case Format::Addresses: return read_addresses(text_of(bytes));
    case Format::Tenet: return read_tenet(text_of(bytes), pc);
  }
  return fail(Errc::InvalidArgument, "no such coverage format");
}

std::size_t family_of(const File& file, std::size_t module) {
  if (module >= file.modules.size()) return module;
  const std::int64_t containing = file.modules[module].containing_id;
  if (containing < 0) return module;
  for (std::size_t i = 0; i < file.modules.size(); ++i) {
    if (file.modules[i].id == containing) return i;
  }
  return module;
}

}  // namespace geryon::formats::coverage
