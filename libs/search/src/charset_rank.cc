#include "geryon/search/charset_rank.hh"

#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <string_view>

#include "geryon/base/java_char.hh"
#include "geryon/search/charsets.hh"

namespace geryon::search {

namespace {

bool is_letter(char32_t cp) {
  if (!java_char::is_letter_or_digit(cp)) return false;
  return cp > 0xffff || java_char::digit(static_cast<char16_t>(cp), 10) < 0;
}

bool is_cased(char32_t cp) { return cp <= 0xffff && (java_char::to_lower(cp) != cp || java_char::to_upper(cp) != cp); }
bool is_lower(char32_t cp) { return is_cased(cp) && !java_char::is_upper_case(cp); }
bool is_upper(char32_t cp) { return is_cased(cp) && java_char::is_upper_case(cp); }

/// A mark written on the letter before it: combining diacritics, Hebrew points, Arabic harakat,
/// Thai vowel signs, the kana voicing marks.
bool is_mark(char32_t cp) {
  static constexpr std::array<std::pair<char32_t, char32_t>, 19> kMarks = {{{0x0300, 0x036f},
                                                                            {0x0483, 0x0489},
                                                                            {0x0591, 0x05bd},
                                                                            {0x05bf, 0x05bf},
                                                                            {0x05c1, 0x05c2},
                                                                            {0x05c4, 0x05c5},
                                                                            {0x05c7, 0x05c7},
                                                                            {0x0610, 0x061a},
                                                                            {0x064b, 0x065f},
                                                                            {0x0670, 0x0670},
                                                                            {0x06d6, 0x06ed},
                                                                            {0x0e31, 0x0e31},
                                                                            {0x0e34, 0x0e3a},
                                                                            {0x0e47, 0x0e4e},
                                                                            {0x1ab0, 0x1aff},
                                                                            {0x1dc0, 0x1dff},
                                                                            {0x20d0, 0x20ff},
                                                                            {0x3099, 0x309a},
                                                                            {0xfe20, 0xfe2f}}};
  return std::ranges::any_of(kMarks, [cp](const auto& r) { return cp >= r.first && cp <= r.second; });
}

/// Where scripts are written together: Japanese mixes kanji and both kana.
std::string_view script_group(std::string_view script) {
  if (script == "HIRAGANA" || script == "KATAKANA") return "HAN";
  return script;
}

bool is_han(char32_t cp) { return cp >= 0x80 && is_letter(cp) && script_group(java_char::unicode_script(cp)) == "HAN"; }

/// Punctuation that sits inside words: apostrophes, hyphens, the soft hyphen and middle dots.
/// CJK writing's own punctuation and fullwidth forms count too (、。「」，).
bool word_punctuation(char32_t cp) {
  return cp < 0x80 || cp == 0x00ad || cp == 0x00b7 || (cp >= 0x2010 && cp <= 0x201f) || cp == 0x2027 || (cp >= 0x3000 && cp <= 0x303f) ||
         (cp >= 0xff01 && cp <= 0xff0f) || (cp >= 0xff1a && cp <= 0xff20);
}

/// Whether a letter is among the ones its script's main language uses most (Russian, modern
/// Greek, Arabic, Hebrew: the most used, which make up about three quarters of a text, of the
/// letters by how often they're used; the other Cyrillic languages' letters after Russian's, and
/// Greek's rare ones with dialytika last): what tells apart the readings single-byte charsets give
/// the same bytes in different scripts. None for a letter of another script.
std::optional<bool> common_letter(char32_t cp) {
  static constexpr std::array<std::size_t, 4> kCommon = {15, 12, 12, 10};
  static const std::array<std::u32string_view, 4> kOrders = {
      U"оеаинтсрвлкмдпуяыьгзбч"
      U"йхжшюцщэфъёіїєґўђјљњћџ",
      U"αοειτσνηυρπκμλωδγχθφβξζψ"
      U"ϊϋΐΰ",
      U"اليمونهرتبةكعفدسقحجطصشخ"
      U"زثذضغظىءئؤ",
      U"יוהלארמתבשנדכעקפחסגזצט"};
  char32_t c = java_char::to_lower(cp);
  switch (c) {
    case 0x03ac: c = 0x03b1; break;  // Greek with tonos, final sigma
    case 0x03ad: c = 0x03b5; break;
    case 0x03ae: c = 0x03b7; break;
    case 0x03af: c = 0x03b9; break;
    case 0x03cc: c = 0x03bf; break;
    case 0x03cd: c = 0x03c5; break;
    case 0x03ce: c = 0x03c9; break;
    case 0x03c2: c = 0x03c3; break;
    case 0x0623: case 0x0625: case 0x0622: c = 0x0627; break;  // alef with hamza or madda
    case 0x05da: c = 0x05db; break;  // Hebrew final forms
    case 0x05dd: c = 0x05de; break;
    case 0x05df: c = 0x05e0; break;
    case 0x05e3: c = 0x05e4; break;
    case 0x05e5: c = 0x05e6; break;
    default: break;
  }
  for (std::size_t i = 0; i < kOrders.size(); ++i) {
    if (const std::size_t at = kOrders[i].find(c); at != std::u32string_view::npos) return at < kCommon[i];
  }
  return std::nullopt;
}

constexpr std::array<std::string_view, 6> kCjk = {"GBK", "GB18030", "Big5", "EUC-KR", "Shift_JIS", "EUC-JP"};

/// For the CJK charsets, whether a character of two bytes or more is in the block the charset
/// keeps its most used ones in (GB2312's level 1 hanzi, Big5's common hanzi, EUC-KR's Hangul,
/// JIS level 1 kanji, kana, and the punctuation rows); a half-width katakana isn't. None for one
/// byte otherwise, or another charset.
std::optional<bool> common_cjk(std::string_view charset, std::span<const std::uint8_t> code, char32_t cp) {
  if (cp >= 0xff61 && cp <= 0xff9f) return false;
  if (code.size() < 2) return std::nullopt;
  const std::uint8_t lead = code[0], trail = code[1];
  if (charset == "GBK" || charset == "GB18030") return code.size() == 2 && trail >= 0xa1 && ((lead >= 0xa1 && lead <= 0xa3) || (lead >= 0xb0 && lead <= 0xd7));
  if (charset == "Big5") return lead >= 0xa1 && lead <= 0xc6;
  if (charset == "EUC-KR") return (lead >= 0xa1 && lead <= 0xa3) || (lead >= 0xb0 && lead <= 0xc8);
  if (charset == "Shift_JIS") return lead == 0x81 || lead == 0x82 || lead == 0x83 || (lead >= 0x88 && lead <= 0x97);
  if (charset == "EUC-JP") return code.size() == 2 && (lead == 0xa1 || lead == 0xa4 || lead == 0xa5 || (lead >= 0xb0 && lead <= 0xcf));
  return std::nullopt;
}

/// A CJK character read from a Unicode charset: common if one of the CJK charsets keeps it with
/// its most used ones.
bool common_in_any_cjk(char32_t cp) {
  if (cp >= 0xff61 && cp <= 0xff9f) return false;
  return std::ranges::any_of(kCjk, [cp](std::string_view cs) {
    const auto code = detail::encode(cs, cp);
    return code && common_cjk(cs, *code, cp).value_or(false);
  });
}

/// A symbol past ASCII that text seldom has many of: box drawing, maths, currency, ©. Not
/// letters, digits, spaces, marks, quotes, dashes or the ellipsis.
bool rare_symbol(char32_t cp) {
  if (cp < 0x80 || cp == 0xfffd || java_char::is_letter_or_digit(cp) || java_char::is_whitespace(cp) || java_char::is_space_char(cp) || is_mark(cp)) return false;
  if (word_punctuation(cp) || cp == 0x00a1 || cp == 0x00ab || cp == 0x00bb || cp == 0x00bf || cp == 0x2026) return false;
  return !java_char::is_iso_control(cp);
}

/// How many bytes are in UTF-8 sequences of two or more, if all of them are UTF-8; none if any
/// byte isn't part of a well-formed sequence.
std::optional<std::size_t> utf8_multibyte(std::span<const std::uint8_t> bytes) {
  std::size_t in = 0;
  for (std::size_t i = 0; i < bytes.size();) {
    const std::uint8_t b = bytes[i];
    if (b < 0x80) {
      ++i;
      continue;
    }
    std::size_t n = 0;
    std::uint8_t lo = 0x80, hi = 0xbf;
    if (b >= 0xc2 && b <= 0xdf) n = 2;
    else if (b == 0xe0) n = 3, lo = 0xa0;
    else if (b >= 0xe1 && b <= 0xec) n = 3;
    else if (b == 0xed) n = 3, hi = 0x9f;
    else if (b >= 0xee && b <= 0xef) n = 3;
    else if (b == 0xf0) n = 4, lo = 0x90;
    else if (b >= 0xf1 && b <= 0xf3) n = 4;
    else if (b == 0xf4) n = 4, hi = 0x8f;
    else return std::nullopt;
    if (i + n > bytes.size()) return std::nullopt;
    for (std::size_t k = 1; k < n; ++k) {
      const std::uint8_t c = bytes[i + k];
      if (c < (k == 1 ? lo : 0x80) || c > (k == 1 ? hi : 0xbf)) return std::nullopt;
    }
    in += n;
    i += n;
  }
  return in;
}

/// Whether a run of non-space characters reads as a word. It doesn't with a lowercase letter
/// followed by two capitals ("оПХБЕР", a case-swapped reading) or an accented capital between
/// lowercase letters ("vÚrifiez"); with a symbol between two letters ("Я№ш"); with a mark that
/// isn't on a letter; or with three letters or more that are mostly accented Latin ones, or all
/// of them (another script read as Latin-1, "Ïðèâåò").
bool odd_word(std::u32string_view w) {
  std::size_t letters = 0, accented = 0;
  for (std::size_t i = 0; i < w.size(); ++i) {
    const char32_t c = w[i];
    if (is_letter(c)) {
      ++letters;
      if (c >= 0x80 && java_char::unicode_script(c) == "LATIN") ++accented;
    }
    if (i + 2 < w.size() && is_lower(c) && is_upper(w[i + 1]) && is_upper(w[i + 2])) return true;
    if (i > 0 && i + 1 < w.size() && c >= 0x80 && is_upper(c) && is_lower(w[i - 1]) && is_lower(w[i + 1])) return true;
    if (is_mark(c)) {
      if (i == 0 || (!is_letter(w[i - 1]) && !is_mark(w[i - 1]))) return true;
      continue;
    }
    if (i > 0 && i + 1 < w.size() && !java_char::is_letter_or_digit(c) && !word_punctuation(c) && is_letter(w[i - 1]) && is_letter(w[i + 1])) return true;
  }
  if (letters >= 3 && accented == letters) return true;
  return letters >= 4 && accented * 2 > letters;
}

bool is_space(char32_t c) { return java_char::is_whitespace(c) || java_char::is_space_char(c); }

CharsetReading read(std::span<const std::uint8_t> bytes, const std::string& charset, bool big_endian, std::optional<std::size_t> utf8) {
  CharsetReading r;
  r.charset = charset;
  const std::string name = detail::with_endian(charset, big_endian);
  std::u32string cps = detail::code_points(detail::decode(name, bytes));
  while (!cps.empty() && cps.back() == 0) cps.pop_back();
  for (const char32_t c : cps) detail::append_utf8(r.text, c);
  r.characters = cps.size();
  if (cps.empty()) return r;
  const bool unicode = name.starts_with("UTF-");
  const bool cjk = std::ranges::find(kCjk, std::string_view(charset)) != kCjk.end();
  std::map<std::string_view, std::size_t> by_script, groups;
  std::size_t foreign = 0, ranked = 0, common = 0;
  for (const char32_t c : cps) {
    if (c == 0xfffd || c > 0x10ffff || !java_char::is_defined(c) || (java_char::is_iso_control(c) && c != '\t' && c != '\n' && c != '\r')) ++r.unreadable;
    if (!is_letter(c)) continue;
    const std::string_view s = java_char::unicode_script(c);
    if (s == "COMMON" || s == "INHERITED" || s == "UNKNOWN") continue;
    ++by_script[s];
    // ASCII letters read the same in every charset that has them, so they say nothing.
    if (c < 0x80) continue;
    const std::string_view group = script_group(s);
    ++groups[group];
    ++foreign;
    std::optional<bool> known = common_letter(c);
    if (!known && unicode && (group == "HAN" || group == "HANGUL")) known = common_in_any_cjk(c);
    if (known) {
      ++ranked;
      if (*known) ++common;
    }
  }
  r.readable = static_cast<double>(cps.size() - r.unreadable) / static_cast<double>(cps.size());
  if (foreign > 0) {
    std::size_t most = 0;
    for (const auto& [g, n] : groups) most = std::max(most, n);
    r.script = static_cast<double>(most) / static_cast<double>(foreign);
  }
  std::vector<std::pair<std::string_view, std::size_t>> order(by_script.begin(), by_script.end());
  std::ranges::stable_sort(order, [](const auto& a, const auto& b) { return a.second > b.second; });
  for (const auto& [s, n] : order) r.scripts.emplace_back(s);
  // Words, split at spaces: their letters, and the symbols in them (one standing alone, as "©",
  // isn't odd).
  struct Word {
    std::size_t from, to, letters;
    bool odd;
  };
  std::vector<Word> words;
  std::size_t symbols = 0;
  for (std::size_t i = 0; i < cps.size();) {
    while (i < cps.size() && is_space(cps[i])) ++i;
    std::size_t j = i;
    while (j < cps.size() && !is_space(cps[j])) ++j;
    if (j == i) break;
    const std::u32string_view w(cps.data() + i, j - i);
    const auto n = static_cast<std::size_t>(std::ranges::count_if(w, is_letter));
    if (w.size() > 1) symbols += static_cast<std::size_t>(std::ranges::count_if(w, rare_symbol));
    words.push_back({i, j, n, n > 0 && odd_word(w)});
    i = j;
  }
  // Chinese and Japanese aren't written with spaces between their characters (Korean is).
  for (std::size_t k = 1; k < words.size(); ++k) {
    if (is_han(cps[words[k - 1].to - 1]) && is_han(cps[words[k].from])) words[k - 1].odd = words[k].odd = true;
  }
  std::size_t letters = 0, odd = 0;
  for (const Word& w : words) {
    letters += w.letters;
    if (w.odd) odd += w.letters;
  }
  if (letters > 0) r.words = 1.0 - static_cast<double>(odd) / static_cast<double>(letters);
  r.plain = 1.0 - static_cast<double>(symbols) / static_cast<double>(cps.size());
  // A CJK charset's characters by their codes.
  if (cjk) {
    for (std::size_t i = 0; i < bytes.size();) {
      const auto one = detail::decode_one(name, bytes.subspan(i));
      if (!one || one->second == 0) {
        ++i;
        continue;
      }
      if (const auto known = common_cjk(charset, bytes.subspan(i, one->second), one->first)) {
        ++ranked;
        if (*known) ++common;
      }
      i += one->second;
    }
  }
  if (ranked > 0) r.common = static_cast<double>(common) / static_cast<double>(ranked);
  // Bytes that are another encoding's: UTF-16 or UTF-32 units past U+00FF that are ASCII text read
  // two or four bytes at a time (every byte printable ASCII), or Latin UTF-16 in the other byte
  // order (an ASCII byte and zeros); and UTF-8 read a byte at a time. (Chinese in UTF-16 has many
  // units of two printable bytes, but not all of them.)
  const bool wide16 = name.starts_with("UTF-16"), wide32 = name.starts_with("UTF-32");
  if (wide16 || wide32) {
    const std::size_t unit = wide16 ? 2 : 4;
    const bool big = name.ends_with("BE");
    const auto printable = [](std::uint8_t b) { return b >= 0x20 && b <= 0x7e; };
    std::size_t end = bytes.size();
    while (end > 0 && bytes[end - 1] == 0) --end;
    const bool ascii_text = std::all_of(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(end),
                                        [&](std::uint8_t b) { return printable(b) || b == '\t' || b == '\n' || b == '\r'; });
    std::size_t units = 0, ascii = 0;
    for (std::size_t i = 0; i + unit <= bytes.size(); i += unit) {
      const auto u = bytes.subspan(i, unit);
      if (std::ranges::all_of(u, [](std::uint8_t b) { return b == 0; })) continue;
      ++units;
      std::uint64_t value = 0;
      for (std::size_t k = 0; k < unit; ++k) value |= static_cast<std::uint64_t>(u[big ? unit - 1 - k : k]) << (8 * k);
      const bool zero = std::ranges::any_of(u, [](std::uint8_t b) { return b == 0; });
      if (value > 0xff && (zero || ascii_text) && std::ranges::all_of(u, [&](std::uint8_t b) { return b == 0 || printable(b); })) ++ascii;
    }
    if (units > 0) r.own_bytes = 1.0 - static_cast<double>(ascii) / static_cast<double>(units);
  } else if (name != "UTF-8" && utf8 && *utf8 > 0) {
    const auto nonzero = static_cast<std::size_t>(std::ranges::count_if(bytes, [](std::uint8_t b) { return b != 0; }));
    if (nonzero > 0) r.own_bytes = 1.0 - static_cast<double>(std::min(*utf8, nonzero)) / static_cast<double>(nonzero);
  }
  r.score = r.readable * r.plain * r.script * r.own_bytes * (3.0 + r.words) / 4.0 * (1.0 + r.common) / 2.0;
  return r;
}

}  // namespace

std::vector<CharsetReading> rank_charsets(std::span<const std::uint8_t> bytes, const std::vector<std::string>& charsets, bool big_endian) {
  const std::optional<std::size_t> utf8 = utf8_multibyte(bytes);
  std::vector<CharsetReading> out;
  out.reserve(charsets.size());
  for (const std::string& c : charsets) {
    if (!detail::known_charset(detail::with_endian(c, big_endian))) continue;
    out.push_back(read(bytes, c, big_endian, utf8));
  }
  std::ranges::stable_sort(out, [](const CharsetReading& a, const CharsetReading& b) { return a.score > b.score; });
  return out;
}

}  // namespace geryon::search
