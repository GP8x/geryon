#include "geryon/ui_core/plurals.hh"

#include <cctype>

namespace geryon::ui {

namespace {

/// Whether a placeholder starts at `at`: "%n", "%Ln", "%1", "%L1"; its length, and whether it's the count.
std::optional<std::pair<std::size_t, bool>> placeholder(std::string_view s, std::size_t at) {
  if (at + 1 >= s.size() || s[at] != '%') return std::nullopt;
  std::size_t k = at + 1;
  if (s[k] == 'L') ++k;
  if (k < s.size() && s[k] == 'n') return std::pair{k + 1 - at, true};
  const std::size_t digits = k;
  while (k < s.size() && std::isdigit(static_cast<unsigned char>(s[k])) != 0) ++k;
  if (k == digits) return std::nullopt;
  return std::pair{k - at, false};
}

/// The plural mark at `at`, if there's one.
std::string_view mark_at(std::string_view s, std::size_t at) {
  for (const std::string_view mark : {std::string_view("(s)"), std::string_view("(es)"), std::string_view("(ies)")}) {
    if (s.substr(at, mark.size()) == mark) return mark;
  }
  return {};
}

}  // namespace

std::optional<std::string> english_plurals(std::string_view message, int n) {
  if (message.find('(') == std::string_view::npos || (message.find("%n") == std::string_view::npos && message.find("%Ln") == std::string_view::npos)) return std::nullopt;
  std::string out;
  out.reserve(message.size());
  bool counted = false;  // the nearest number so far is %n
  bool changed = false;
  for (std::size_t i = 0; i < message.size();) {
    if (const auto p = placeholder(message, i)) {
      counted = p->second;
      out.append(message.substr(i, p->first));
      i += p->first;
      continue;
    }
    // "(s)", "(es)", "(ies)" right after a word's letters.
    const std::string_view mark = i > 0 && std::isalpha(static_cast<unsigned char>(message[i - 1])) != 0 ? mark_at(message, i) : std::string_view();
    if (mark.empty()) {
      out += message[i++];
      continue;
    }
    i += mark.size();
    if (!counted) {
      out.append(mark);
      continue;
    }
    changed = true;
    const bool one = n == 1;
    if (mark == "(ies)") {
      // "librar(ies)": library, libraries; "entry(ies)": entry, entries.
      const bool has_y = !out.empty() && out.back() == 'y';
      if (one && !has_y) out += 'y';
      if (!one) {
        if (has_y) out.pop_back();
        out += "ies";
      }
    } else if (!one) {
      out += mark.substr(1, mark.size() - 2);
    }
  }
  if (!changed) return std::nullopt;
  return out;
}

}  // namespace geryon::ui
