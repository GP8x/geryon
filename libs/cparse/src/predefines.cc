#include "geryon/cparse/predefines.hh"

#include <algorithm>
#include <cctype>

namespace geryon::cparse {

namespace {

#include "gen/predefines.inc"

bool same_text(std::string_view a, std::string_view b) {
  return std::ranges::equal(a, b, [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y)); });
}

bool windows(const PredefinedSet& s) { return s.compiler == "msvc" || s.id.find("mingw") != std::string_view::npos; }
bool macos(const PredefinedSet& s) { return s.id.find("macos") != std::string_view::npos; }

}  // namespace

const std::vector<PredefinedSet>& predefined_sets() {
  static const std::vector<PredefinedSet> sets(std::begin(kPredefinedSets), std::end(kPredefinedSets));
  return sets;
}

const PredefinedSet* predefined_set(std::string_view id) {
  for (const PredefinedSet& s : predefined_sets()) {
    if (s.id == id) return &s;
  }
  return nullptr;
}

const PredefinedSet* choose_predefined(std::string_view language_id, std::string_view compiler_spec, std::string_view dialect) {
  if (dialect == "none") return nullptr;
  // "PROC:ENDIAN:SIZE:VARIANT".
  std::vector<std::string_view> parts;
  for (std::size_t at = 0; at <= language_id.size();) {
    const auto colon = language_id.find(':', at);
    parts.push_back(language_id.substr(at, colon == std::string_view::npos ? std::string_view::npos : colon - at));
    if (colon == std::string_view::npos) break;
    at = colon + 1;
  }
  if (parts.size() < 3) return nullptr;
  int size = 0;
  for (const char c : parts[2]) {
    if (c < '0' || c > '9') return nullptr;
    size = size * 10 + (c - '0');
  }
  const bool for_windows = compiler_spec == "windows";
  const std::string_view want = !dialect.empty() ? dialect : for_windows ? "msvc" : "gcc";
  std::vector<const PredefinedSet*> fits;
  for (const PredefinedSet& s : predefined_sets()) {
    if (same_text(s.processor, parts[0]) && same_text(s.endian, parts[1]) && s.size == size) fits.push_back(&s);
  }
  const auto first = [&](auto&& wanted) -> const PredefinedSet* {
    const auto it = std::ranges::find_if(fits, [&](const PredefinedSet* f) { return wanted(*f); });
    return it != fits.end() ? *it : nullptr;
  };
  if (want == "msvc") {
    if (const PredefinedSet* s = first([](const PredefinedSet& c) { return c.compiler == "msvc"; })) return s;
  }
  if (want == "gcc") {
    if (const PredefinedSet* s = first([&](const PredefinedSet& c) { return c.compiler == "gcc" && windows(c) == for_windows; })) return s;
  }
  if (want == "clang" || want == "gcc") {
    // Clang's: a Mac's where the dialect asks for it, else the one for the processor.
    if (want == "clang") {
      if (const PredefinedSet* s = first([](const PredefinedSet& c) { return c.compiler == "clang" && macos(c); })) return s;
    }
    if (const PredefinedSet* s = first([](const PredefinedSet& c) { return c.compiler == "clang" && !macos(c); })) return s;
    if (const PredefinedSet* s = first([](const PredefinedSet& c) { return c.compiler == "clang"; })) return s;
  }
  // Whatever there is for the processor, the dialect's kind first.
  if (const PredefinedSet* s = first([&](const PredefinedSet& c) { return c.compiler == want; })) return s;
  return fits.empty() ? nullptr : fits.front();
}

std::string_view standard_predefines() {
  return "#define __STDC__ 1\n"
         "#define __STDC_VERSION__ 201710L\n"
         "#define __STDC_HOSTED__ 1\n"
         "#define __STDC_UTF_16__ 1\n"
         "#define __STDC_UTF_32__ 1\n";
}

}  // namespace geryon::cparse
