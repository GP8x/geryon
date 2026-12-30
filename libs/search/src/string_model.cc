#include "geryon/search/string_model.hh"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <map>
#include <string>

#include "geryon/base/java_char.hh"
#include "geryon/search/charsets.hh"

namespace geryon::search {

namespace {

constexpr int kAsciiCount = 128;
constexpr double kBadScore = -20;
constexpr double kMaxThreshold = -6.3;
constexpr std::array<double, 101> kThresholds = {
    10.0,  10.0,  10.0,  10.0,  -2.71, -3.26, -3.52, -3.84, -4.23, -4.49, -4.55, -4.74, -4.88, -5.03, -5.06, -5.2,  -5.24, -5.29, -5.29, -5.42, -5.51,
    -5.52, -5.53, -5.6,  -5.6,  -5.62, -5.7,  -5.7,  -5.78, -5.79, -5.81, -5.81, -5.84, -5.85, -5.86, -5.88, -5.92, -5.92, -5.93, -5.95, -5.99, -6.0,
    -6.0,  -6.0,  -6.02, -6.02, -6.02, -6.05, -6.06, -6.07, -6.08, -6.1,  -6.12, -6.12, -6.13, -6.13, -6.13, -6.13, -6.13, -6.13, -6.13, -6.15, -6.15,
    -6.16, -6.16, -6.16, -6.17, -6.19, -6.19, -6.21, -6.21, -6.21, -6.21, -6.21, -6.21, -6.25, -6.25, -6.25, -6.25, -6.25, -6.25, -6.25, -6.26, -6.26,
    -6.26, -6.26, -6.26, -6.26, -6.26, -6.26, -6.26, -6.29, -6.29, -6.3,  -6.3,  -6.3,  -6.3,  -6.3,  -6.3,  -6.3,  -6.3};

/// Character code of a model file's description of one.
int code_of(std::string_view text) {
  static const std::map<std::string_view, int> kNames = {
      {"[NUL]", 0},  {"[SOH]", 1},  {"[STX]", 2},  {"[ETX]", 3},  {"[EOT]", 4},  {"[ENQ]", 5},  {"[ACK]", 6},  {"[BEL]", 7},  {"[BS]", 8},   {"[HT]", 9},   {"[LF]", 10}, {"[VT]", 11},
      {"[FF]", 12},  {"[CR]", 13},  {"[SO]", 14},  {"[SI]", 15},  {"[DLE]", 16}, {"[DC1]", 17}, {"[DC2]", 18}, {"[DC3]", 19}, {"[DC4]", 20}, {"[NAK]", 21}, {"[SYN]", 22}, {"[ETB]", 23},
      {"[CAN]", 24}, {"[EM]", 25},  {"[SUB]", 26}, {"[ESC]", 27}, {"[FS]", 28},  {"[GS]", 29},  {"[RS]", 30},  {"[US]", 31},  {"[SP]", 32},  {"[DEL]", 127}};
  if (text.size() == 1) return static_cast<unsigned char>(text[0]);
  const auto found = kNames.find(text);
  return found != kNames.end() ? found->second : -1;
}

}  // namespace

Result<StringModel> StringModel::load(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) return fail(Errc::Io, "Was not able to load the strings model file (" + path.string() + ")");
  std::vector<std::int32_t> begin(kAsciiCount * kAsciiCount), end(kAsciiCount * kAsciiCount), tri(kAsciiCount * kAsciiCount * kAsciiCount);
  std::int64_t total = 0;
  std::string line, type;
  constexpr std::string_view kTypePrefix = "Model Type: ";
  while (std::getline(in, line)) {
    if (line.ends_with('\r')) line.pop_back();
    if (line.starts_with('#')) {
      if (line.find(kTypePrefix) != std::string::npos) type = line.substr(kTypePrefix.size() + 2);
      continue;
    }
    if (line.find_first_not_of(" \t") == std::string::npos) continue;
    std::array<std::string_view, 4> parts;
    std::size_t from = 0;
    std::size_t count = 0;
    while (from <= line.size() && count < parts.size()) {
      const std::size_t tab = std::min(line.find('\t', from), line.size());
      parts[count++] = std::string_view(line).substr(from, tab - from);
      from = tab + 1;
    }
    if (count != parts.size() || from <= line.size()) return fail(Errc::Parse, "In model file " + path.string() + ", this line should split into 4 parts: " + line);
    const int occurrences = std::atoi(std::string(parts[3]).c_str());
    const bool first = parts[0] == "[^]";
    const bool last = parts[2] == "[$]";
    const int a = first ? 0 : code_of(parts[0]);
    const int b = code_of(parts[1]);
    const int c = last ? 0 : code_of(parts[2]);
    if (a < 0 || b < 0 || c < 0 || a >= kAsciiCount || b >= kAsciiCount || c >= kAsciiCount) return fail(Errc::Parse, "Can not parse line: " + line + " in model file");
    if (first) {
      // One-character strings, if any got into it.
      if (!last) begin[static_cast<std::size_t>(b * kAsciiCount + c)] += occurrences;
    } else if (last) {
      end[static_cast<std::size_t>(a * kAsciiCount + b)] += occurrences;
    } else {
      tri[static_cast<std::size_t>((a * kAsciiCount + b) * kAsciiCount + c)] += occurrences;
    }
    total += occurrences;
  }
  if (type.empty()) return fail(Errc::Parse, "Model file: " + path.string() + " does not contain the model type.");
  // Smoothed: what's never been seen counts once.
  for (const auto* counts : {&begin, &end, &tri}) total += std::ranges::count(*counts, 0);
  StringModel model;
  model.lower_case_ = type.size() == 9 && std::ranges::equal(type, std::string_view("lowercase"), [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) == y; });
  const double once = std::log10(1.0 / static_cast<double>(total));
  const auto logs = [&](const std::vector<std::int32_t>& counts, std::vector<double>& out) {
    out.assign(counts.size(), once);
    for (std::size_t i = 0; i < counts.size(); ++i) {
      if (counts[i] > 1) out[i] = std::log10(static_cast<double>(counts[i]) / static_cast<double>(total));
    }
  };
  logs(begin, model.begin_);
  logs(end, model.end_);
  logs(tri, model.trigrams_);
  return model;
}

double StringModel::score(const std::vector<int>& codes) const {
  if (codes.size() < 3) return kBadScore;
  const auto pair = [](int a, int b) { return static_cast<std::size_t>(a * kAsciiCount + b); };
  const std::size_t last = codes.size() - 3;
  double likelihood = begin_[pair(codes[0], codes[1])];
  std::size_t i = 1;
  for (; i <= last; ++i) likelihood += trigrams_[pair(codes[i], codes[i + 1]) * kAsciiCount + static_cast<std::size_t>(codes[i + 2])];
  likelihood += end_[pair(codes[i], codes[i + 1])];
  return likelihood / static_cast<double>(codes.size());
}

bool StringModel::accepts(const std::vector<int>& codes) const {
  const double threshold = codes.size() >= kThresholds.size() ? kMaxThreshold : kThresholds[codes.size()];
  return score(codes) > threshold;
}

std::vector<int> StringModel::codes(std::u32string_view text) const {
  // toLowerCase (which makes the Kelvin sign a k, and U+0130 an i and a combining dot), then
  // replaceInvalidAscii: anything past ASCII a space.
  std::vector<int> codes;
  codes.reserve(text.size());
  for (const char32_t c : text) {
    if (lower_case_ && c == 0x130) {
      codes.push_back('i');
      codes.push_back(' ');
      continue;
    }
    if (lower_case_ && c == 0x212a) {
      codes.push_back('k');
      continue;
    }
    if (c >= static_cast<char32_t>(kAsciiCount)) {
      codes.push_back(' ');
      continue;
    }
    const int code = static_cast<int>(c);
    codes.push_back(lower_case_ && code >= 'A' && code <= 'Z' ? code - 'A' + 'a' : code);
  }
  // normalizeSpaces: String.trim, then runs of spaces, then runs of tabs, each to one.
  const auto trimmed = [](int c) { return c <= ' '; };
  while (!codes.empty() && trimmed(codes.back())) codes.pop_back();
  codes.erase(codes.begin(), std::ranges::find_if_not(codes, trimmed));
  for (const int run : {static_cast<int>(' '), static_cast<int>('\t')}) {
    const auto gone = std::ranges::unique(codes, [&](int a, int b) { return a == run && b == run; });
    codes.erase(gone.begin(), gone.end());
  }
  return codes;
}

namespace {

/// Trigram.decodeCodePoint: one code point as itself, the start and end markers 0, \uXXXX and
/// \UXXXXXXXX, a control's [description]; else the first code point.
std::optional<char32_t> trigram_code(std::string_view rep) {
  if (rep.empty()) return std::nullopt;
  const std::u32string cps = detail::code_points(rep);
  if (cps.size() == 1) return cps[0];
  if (rep == "[^]" || rep == "[$]") return 0;
  const auto hex = [](std::string_view digits) -> std::optional<char32_t> {
    std::uint64_t v = 0;
    for (const char c : digits) {
      if (!std::isxdigit(static_cast<unsigned char>(c))) return std::nullopt;
      v = v * 16 + static_cast<std::uint64_t>(std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : std::tolower(static_cast<unsigned char>(c)) - 'a' + 10);
    }
    if (v > 0xffffffffu) return std::nullopt;
    return static_cast<char32_t>(v);
  };
  if (rep.size() == 6 && rep.starts_with("\\u")) return hex(rep.substr(2));
  if (rep.size() == 10 && rep.starts_with("\\U")) return hex(rep.substr(2));
  if (rep.starts_with('[')) {
    const int named = code_of(rep);
    if (named < 0) return std::nullopt;
    return static_cast<char32_t>(named);
  }
  return cps[0];
}

}  // namespace

Result<TrigramModel> TrigramModel::load(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) return fail(Errc::Io, "Error reading string model file " + path.string());
  std::map<std::array<char32_t, 3>, std::int64_t> counts;
  std::int64_t total = 0;
  std::string type;
  std::vector<double> thresholds;
  std::int64_t symbols = 128;
  bool header = true;
  std::string line;
  int number = 0;
  while (std::getline(in, line)) {
    ++number;
    if (line.ends_with('\r')) line.pop_back();
    if (line.find_first_not_of(" \t\n\v\f\r") == std::string::npos) continue;  // isBlank
    if (header && line.starts_with('#')) {
      // parseHeaderLine: "name: value", trimmed.
      std::string_view rest = std::string_view(line).substr(1);
      const auto trim = [](std::string_view s) {
        while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
        while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
        return s;
      };
      rest = trim(rest);
      const std::size_t colon = rest.find(':');
      if (colon == std::string_view::npos || colon == 0) continue;
      const std::string_view name = trim(rest.substr(0, colon)), value = trim(rest.substr(colon + 1));
      if (name == "Model Type") {
        type = std::string(value);
      } else if (name == "Thresholds") {
        thresholds.clear();
        std::size_t from = 0;
        while (from <= value.size()) {
          const std::size_t comma = std::min(value.find(',', from), value.size());
          thresholds.push_back(std::stod(std::string(trim(value.substr(from, comma - from)))));
          from = comma + 1;
        }
      } else if (name == "Symbol Size") {
        symbols = std::stoll(std::string(value));
      }
      continue;
    }
    header = false;
    // String.split("\\t"): trailing empty fields dropped.
    std::vector<std::string_view> parts;
    std::size_t from = 0;
    while (true) {
      const std::size_t tab = line.find('\t', from);
      parts.push_back(std::string_view(line).substr(from, tab == std::string::npos ? std::string::npos : tab - from));
      if (tab == std::string::npos) break;
      from = tab + 1;
    }
    while (!parts.empty() && parts.back().empty()) parts.pop_back();
    if (parts.size() != 4) return fail(Errc::Parse, "Invalid field count in ngram " + path.filename().string() + ":" + std::to_string(number) + ": " + line);
    const auto a = trigram_code(parts[0]), b = trigram_code(parts[1]), c = trigram_code(parts[2]);
    if (!a || !b || !c) return fail(Errc::Parse, "Error parsing string ngram " + path.filename().string() + ":" + std::to_string(number) + ": " + line);
    const std::int64_t count = std::stoll(std::string(parts[3]));
    if (*b == 0 || (*a == 0 && *c == 0)) continue;  // start and end markers that don't go together
    counts[{*a, *b, *c}] += count;
    total += count;
  }
  // What was never seen counts once: symbols^3 trigrams, and the start and end doublets.
  total += symbols * symbols * symbols + symbols * symbols * 2 - static_cast<std::int64_t>(counts.size());
  TrigramModel model;
  model.lower_case_ = type == "lowercase";
  model.thresholds_ = std::move(thresholds);
  model.missing_ = std::log10(1.0 / static_cast<double>(total));
  for (const auto& [trigram, count] : counts) model.logs_[trigram] = std::log10(static_cast<double>(count) / static_cast<double>(total));
  return model;
}

std::pair<double, double> TrigramModel::score(std::u32string_view text) const {
  // The transformer: toLowerCase for a lowercase model, then trim and runs of spaces and tabs.
  std::u32string s;
  s.reserve(text.size());
  for (const char32_t c : text) {
    if (lower_case_ && c == 0x130) {
      s.push_back('i');
      s.push_back(0x307);
    } else {
      s.push_back(lower_case_ ? java_char::to_lower(c) : c);
    }
  }
  while (!s.empty() && s.back() <= ' ') s.pop_back();
  s.erase(s.begin(), std::ranges::find_if(s, [](char32_t c) { return c > ' '; }));
  for (const char32_t run : {U' ', U'\t'}) {
    const auto gone = std::ranges::unique(s, [&](char32_t a, char32_t b) { return a == run && b == run; });
    s.erase(gone.begin(), gone.end());
  }
  // StringTrigramIterator: none under 3 code points; else each code point with the two before it
  // (0 before the first), and the end, the first ("\0\0c") thrown away. PRESERVE_BUG_SKIP_TRIGRAM
  // leaves the second out of the score but not the count.
  double total = -20;  // DEFAULT_LOG_VALUE
  int count = 0;
  if (s.size() >= 3) {
    total = 0;
    std::array<char32_t, 2> prev{0, 0};
    for (std::size_t i = 0; i <= s.size(); ++i) {
      const char32_t c = i < s.size() ? s[i] : 0;
      const std::array<char32_t, 3> trigram{prev[0], prev[1], c};
      prev = {prev[1], c};
      if (i == 0) continue;
      ++count;
      if (count == 2) continue;
      const auto it = logs_.find(trigram);
      total += it != logs_.end() ? it->second : missing_;
    }
    total /= count;
  }
  // getThresholdForStringOfLength.
  double threshold = 10.0;
  if (count >= 4 && !thresholds_.empty()) threshold = thresholds_[std::min<std::size_t>(static_cast<std::size_t>(count - 4), thresholds_.size() - 1)];
  return {total, threshold};
}

bool TrigramModel::valid(std::u32string_view text) const {
  const auto [s, threshold] = score(text);
  return s > threshold;
}

}  // namespace geryon::search
