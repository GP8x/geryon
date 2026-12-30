#include "geryon/ui_core/fuzzy.hh"

#include <algorithm>
#include <string>

namespace geryon::ui {

namespace {

using Fit = FuzzyMatch::Fit;
constexpr std::size_t kNone = std::string_view::npos;

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

bool word_start(std::string_view text, std::size_t i) {
  if (i == 0) return true;
  const char prev = text[i - 1], cur = text[i];
  if (std::string_view(" ._/:-~<(*&,\"'[").contains(prev)) return true;
  return prev >= 'a' && prev <= 'z' && cur >= 'A' && cur <= 'Z';
}

/// Past the last letter of `p` where the text has all of it from `i` on, its spaces passed over.
std::size_t run_end(std::string_view p, std::string_view text, std::size_t i) {
  for (std::size_t k = 0; i < text.size(); ++i) {
    if (text[i] == ' ') continue;
    if (lower(text[i]) != p[k]) return kNone;
    if (++k == p.size()) return i + 1;
  }
  return kNone;
}

/// The best place the text has all of `p` together: the best fit, the first of its kind.
std::optional<FuzzyMatch> run_match(std::string_view p, std::string_view text) {
  std::size_t best = kNone, best_end = 0, own = kNone;
  Fit fit = Fit::Loose;
  for (std::size_t i = 0; i < text.size() && fit != Fit::Whole; ++i) {
    if (lower(text[i]) != p[0]) continue;
    const std::size_t end = run_end(p, text, i);
    if (end == kNone) continue;
    if (own == kNone) own = own_part(text);
    Fit here = word_start(text, i) ? Fit::Word : Fit::Inside;
    if (i == 0 || i == own) here = end == text.size() ? Fit::Whole : Fit::Start;
    if (best != kNone && here <= fit) continue;
    best = i;
    best_end = end;
    fit = here;
  }
  if (best == kNone) return std::nullopt;
  FuzzyMatch m;
  m.fit = fit;
  for (std::size_t i = best; i < best_end; ++i) {
    if (text[i] != ' ') m.positions.push_back(static_cast<int>(i));
  }
  return m;
}

/// Its letters in order, wherever they are: left to right, but each prefers a word's start ahead of
/// it over the next plain occurrence, which finds "cp" in "Command Palette" where its words begin.
FuzzyMatch letters_match(std::string_view p, std::string_view text) {
  // Whether p's letters from `k` on are in the text from `i` on.
  const auto rest_fits = [&](std::size_t k, std::size_t i) {
    for (; i < text.size() && k < p.size(); ++i) k += lower(text[i]) == p[k] ? 1 : 0;
    return k == p.size();
  };
  FuzzyMatch m;
  std::size_t t = 0;
  int strewn = 0;
  for (std::size_t k = 0; k < p.size(); ++k) {
    std::size_t found = kNone, start = kNone;
    for (std::size_t i = t; i < text.size(); ++i) {
      if (lower(text[i]) != p[k]) continue;
      if (found == kNone) found = i;
      if (word_start(text, i)) {
        start = i;
        break;
      }
    }
    // A run is kept going, and a word's start isn't worth losing the letters after it for.
    const bool runs_on = !m.positions.empty() && found == static_cast<std::size_t>(m.positions.back()) + 1;
    const std::size_t pick = !runs_on && start != kNone && rest_fits(k + 1, start + 1) ? start : found;
    if (!runs_on && pick != start) ++strewn;
    m.positions.push_back(static_cast<int>(pick));
    t = pick + 1;
  }
  // One letter out of place is a word shortened ("undrline"); more, or one of three, is chance.
  m.fit = strewn > 1 || (strewn == 1 && p.size() < 4) ? Fit::Loose : Fit::Letters;
  return m;
}

}  // namespace

std::size_t own_part(std::string_view name) {
  // An operator's own signs aren't brackets ("a::operator<", "a::operator->").
  constexpr std::string_view kOperator = "::operator";
  if (const std::size_t at = name.rfind(kOperator); at != kNone) {
    const std::size_t after = at + kOperator.size();
    const char next = after < name.size() ? name[after] : ' ';
    if (!(next == '_' || (next >= '0' && next <= '9') || (lower(next) >= 'a' && lower(next) <= 'z'))) return at + 2;
  }
  int depth = 0;
  for (std::size_t i = name.size(); i > 1; --i) {
    const char c = name[i - 1];
    if (c == '>' || c == ')') ++depth;
    else if ((c == '<' || c == '(') && depth > 0) --depth;
    else if (c == ':' && depth == 0 && name[i - 2] == ':') return i;
  }
  return 0;
}

std::optional<FuzzyMatch> fuzzy_match(std::string_view pattern, std::string_view text) {
  std::string p;
  for (char c : pattern) {
    if (c != ' ') p.push_back(lower(c));
  }
  if (p.empty()) return FuzzyMatch{};
  // Most texts don't have the letters at all, and every name of a program is asked at each key.
  std::size_t k = 0;
  for (std::size_t i = 0; i < text.size() && k < p.size(); ++i) k += lower(text[i]) == p[k] ? 1 : 0;
  if (k < p.size()) return std::nullopt;
  std::optional<FuzzyMatch> m = run_match(p, text);
  if (!m) m = letters_match(p, text);
  int score = 0;
  for (std::size_t i = 0; i < m->positions.size(); ++i) {
    score += 10;
    if (word_start(text, static_cast<std::size_t>(m->positions[i]))) score += 20;
    if (i > 0 && m->positions[i] == m->positions[i - 1] + 1) score += 15;
  }
  score -= std::min(m->positions.front(), 20);                              // earlier is better
  score -= static_cast<int>(std::min<std::size_t>(text.size(), 80)) / 8;  // shorter is better
  if (text.contains(pattern)) score += 2;                                 // and as it was typed
  constexpr int kStep = 10000;  // more than any of it adds up to
  m->score = static_cast<int>(m->fit) * kStep + std::clamp(score, 1, kStep - 1);
  return m;
}

}  // namespace geryon::ui
