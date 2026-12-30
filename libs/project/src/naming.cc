#include "geryon/project/naming.hh"

#include <algorithm>
#include <cstdint>
#include <span>

#include "geryon/base/java_char.hh"

namespace geryon::project {

namespace {

constexpr std::u32string_view kSymbols = U".-=@ _()[]~+";

// Java's StringUtils.isBlank: empty or only whitespace.
bool is_blank(std::u32string_view s) {
  return std::ranges::all_of(s, [](char32_t c) {
    return c == ' ' || (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x1f) || c == 0x1680 ||
           (c >= 0x2000 && c <= 0x2006) || (c >= 0x2008 && c <= 0x200a) || c == 0x2028 || c == 0x2029 ||
           c == 0x205f || c == 0x3000;
  });
}

}  // namespace

bool is_letter_or_digit(char32_t cp) { return java_char::is_letter_or_digit(cp); }

bool decode_utf8(std::string_view s, std::u32string& out) {
  out.clear();
  const auto* p = reinterpret_cast<const unsigned char*>(s.data());
  const auto* end = p + s.size();
  while (p < end) {
    const unsigned char c = *p;
    int n = 0;
    char32_t cp = 0;
    char32_t min = 0;
    if (c < 0x80) {
      out.push_back(c);
      ++p;
      continue;
    }
    if ((c & 0xe0) == 0xc0) {
      n = 1, cp = c & 0x1fu, min = 0x80;
    } else if ((c & 0xf0) == 0xe0) {
      n = 2, cp = c & 0x0fu, min = 0x800;
    } else if ((c & 0xf8) == 0xf0) {
      n = 3, cp = c & 0x07u, min = 0x10000;
    } else {
      return false;
    }
    if (end - p <= n) return false;
    for (int i = 1; i <= n; ++i) {
      if ((p[i] & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (p[i] & 0x3fu);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    out.push_back(cp);
    p += n + 1;
  }
  return true;
}

std::string encode_utf8(std::u32string_view s) {
  std::string out;
  for (char32_t cp : s) {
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

Result<void> check_name(std::string_view name, std::string_view what) {
  std::u32string cps;
  if (!decode_utf8(name, cps)) return fail(Errc::InvalidArgument, std::string(what) + " is not valid UTF-8");
  if (is_blank(cps)) return fail(Errc::InvalidArgument, "A blank " + std::string(what) + " is not allowed");
  if (cps.front() == U'.') {
    return fail(Errc::InvalidArgument, std::string(what) + " starting with '.' is not permitted");
  }
  for (char32_t cp : cps) {
    if (is_letter_or_digit(cp) || kSymbols.find(cp) != std::u32string_view::npos) continue;
    return fail(Errc::InvalidArgument,
                std::string(what) + " contains invalid character: '" + encode_utf8(std::u32string(1, cp)) + "'");
  }
  return {};
}

Result<void> check_item_name(std::string_view name) {
  std::u32string cps;
  if (!decode_utf8(name, cps)) return fail(Errc::InvalidArgument, "name is not valid UTF-8");
  if (cps.empty()) return fail(Errc::InvalidArgument, "path or name is empty or null");
  // String.length: UTF-16 units, so a character past the BMP counts twice.
  const std::size_t units = cps.size() + static_cast<std::size_t>(std::ranges::count_if(cps, [](char32_t c) { return c > 0xffff; }));
  if (units > 254) return fail(Errc::InvalidArgument, "Project file names within Ghidra must be less than 254 characters in length.");
  if (name.starts_with(".ghidra.")) {
    return fail(Errc::InvalidArgument, std::string(name) + " starts with a reserved prefix '.ghidra.'");
  }
  constexpr std::u32string_view kInvalid = U"/\\'`\"*:<>?|";
  for (char32_t c : cps) {
    if (c < 0x20 || c > 0xff || kInvalid.find(c) != std::u32string_view::npos) {
      // Java's char: a character past the BMP is its lone high surrogate, which prints as '?'.
      const std::string shown = c > 0xffff ? std::string("?") : encode_utf8(std::u32string(1, c));
      return fail(Errc::InvalidArgument, std::string(name) + " contains an invalid character: '" + shown + "'");
    }
  }
  return {};
}

Result<void> check_folder_path(std::string_view path) {
  if (path.empty()) return fail(Errc::InvalidArgument, "path or name is empty or null");
  if (path == "/") return {};
  if (path.starts_with('/')) path.remove_prefix(1);
  // String.split: the empty elements at the end go; one between slashes is an error.
  while (path.ends_with('/')) path.remove_suffix(1);
  for (std::size_t start = 0;;) {
    const std::size_t slash = path.find('/', start);
    if (auto r = check_item_name(path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start)); !r) return r;
    if (slash == std::string_view::npos) return {};
    start = slash + 1;
  }
}

Result<void> check_project_location(const std::filesystem::path& dir) {
  for (const auto& element : dir.lexically_normal()) {
    const std::string e = element.string();
    if (e.empty() || e == "/") continue;
    if (auto r = check_name(e, "Project path element '" + e + "'"); !r) return r;
  }
  return {};
}

// Java mangles UTF-16 code units; outside the BMP nothing is upper case, so code points
// give the same result.
std::string mangle(std::string_view name) {
  std::u32string cps;
  if (!decode_utf8(name, cps)) return std::string(name);
  std::u32string out;
  for (char32_t c : cps) {
    if (c == U'_') {
      out += U"__";
    } else if (java_char::is_upper_case(c)) {
      out.push_back(U'_');
      out.push_back(java_char::to_lower(c));
    } else {
      out.push_back(c);
    }
  }
  return encode_utf8(out);
}

std::string demangle(std::string_view mangled) {
  std::u32string cps;
  if (!decode_utf8(mangled, cps)) return std::string(mangled);
  std::u32string out;
  bool pending = false;
  for (char32_t c : cps) {
    if (pending) {
      pending = false;
      out.push_back(c == U'_' ? U'_' : java_char::to_upper(c));
    } else if (c == U'_') {
      pending = true;
    } else {
      out.push_back(c);
    }
  }
  return encode_utf8(out);
}

}  // namespace geryon::project
