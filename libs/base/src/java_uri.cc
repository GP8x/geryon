#include "geryon/base/java_uri.hh"

#include <cstdint>
#include <optional>
#include <vector>

#include "geryon/base/java_char.hh"

namespace geryon::java_uri {

namespace {

// URI's character classes (its L_ and H_ masks), ASCII only.
bool is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool is_digit(char c) { return c >= '0' && c <= '9'; }
bool is_alphanum(char c) { return is_alpha(c) || is_digit(c); }
bool is_hex(char c) { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
bool is_one_of(char c, std::string_view set) { return c != '\0' && set.find(c) != std::string_view::npos; }
bool is_unreserved(char c) { return is_alphanum(c) || is_one_of(c, "-_.!~*'()"); }
bool is_path(char c) { return is_unreserved(c) || is_one_of(c, ":@&=+$,;/"); }
bool is_userinfo(char c) { return is_unreserved(c) || is_one_of(c, ";:&=+$,"); }
bool is_server(char c) { return is_userinfo(c) || c == '-' || is_one_of(c, ".:@[]"); }
bool is_reg_name(char c) { return is_unreserved(c) || is_one_of(c, "$,;:@&=+"); }

/// The code point at `at` and its length; a byte that doesn't start a UTF-8 sequence is itself.
std::pair<char32_t, std::size_t> code_point(std::string_view s, std::size_t at) {
  const auto b = static_cast<unsigned char>(s[at]);
  std::size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
  if (n == 0 || at + n > s.size()) return {b, 1};
  char32_t cp = n == 1 ? b : n == 2 ? (b & 0x1f) : n == 3 ? (b & 0x0f) : (b & 0x07);
  for (std::size_t i = 1; i < n; ++i) {
    const auto c = static_cast<unsigned char>(s[at + i]);
    if ((c >> 6) != 2) return {b, 1};
    cp = (cp << 6) | (c & 0x3f);
  }
  return {cp, n};
}

void append_escape(std::string& out, unsigned char b) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out += '%';
  out += kHex[b >> 4];
  out += kHex[b & 0xf];
}

int hex_value(char c) { return is_digit(c) ? c - '0' : (c | 0x20) - 'a' + 10; }

/// Integer.parseInt of decimal digits: nothing where it overflows.
std::optional<std::int64_t> parse_int(std::string_view digits) {
  while (digits.size() > 1 && digits.front() == '0') digits.remove_prefix(1);
  if (digits.size() > 10) return std::nullopt;
  std::int64_t v = 0;
  for (const char c : digits) v = v * 10 + (c - '0');
  if (v > 0x7fffffff) return std::nullopt;
  return v;
}

/// decode(): %XX back to the bytes they stand for.
std::string decode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size() && is_hex(s[i + 1]) && is_hex(s[i + 2])) {
      out += static_cast<char>((hex_value(s[i + 1]) << 4) | hex_value(s[i + 2]));
      i += 2;
    } else {
      out += s[i];
    }
  }
  return out;
}

// URI.normalize(String): RFC 2396's step 6. The path is split into segments, the slashes before
// each made '\0', and joined again without what's dropped.

/// needsNormalization: -1 if the path's already normal, else how many segments it has.
int needs_normalization(std::string_view path) {
  bool normal = true;
  int segments = 0;
  const std::size_t n = path.size();
  std::size_t p = 0;
  while (p < n && path[p] == '/') ++p;
  if (p > 1) normal = false;
  while (p < n) {
    if (path[p] == '.' && (p + 1 == n || path[p + 1] == '/' || (path[p + 1] == '.' && (p + 2 == n || path[p + 2] == '/')))) normal = false;
    ++segments;
    while (p < n) {
      if (path[p++] != '/') continue;
      while (p < n && path[p] == '/') {
        normal = false;
        ++p;
      }
      break;
    }
  }
  return normal ? -1 : segments;
}

void split(std::string& path, std::vector<std::ptrdiff_t>& segs) {
  const std::size_t n = path.size();
  std::size_t p = 0;
  while (p < n && path[p] == '/') path[p++] = '\0';
  std::size_t i = 0;
  while (p < n) {
    segs[i++] = static_cast<std::ptrdiff_t>(p++);
    while (p < n) {
      if (path[p++] != '/') continue;
      path[p - 1] = '\0';
      while (p < n && path[p] == '/') path[p++] = '\0';
      break;
    }
  }
}

void remove_dots(const std::string& path, std::vector<std::ptrdiff_t>& segs) {
  const std::size_t ns = segs.size();
  const std::size_t end = path.size() - 1;
  for (std::size_t i = 0; i < ns; ++i) {
    int dots = 0;
    do {
      const auto p = static_cast<std::size_t>(segs[i]);
      if (path[p] == '.') {
        if (p == end || path[p + 1] == '\0') {
          dots = 1;
          break;
        }
        if (path[p + 1] == '.' && (p + 1 == end || path[p + 2] == '\0')) {
          dots = 2;
          break;
        }
      }
      ++i;
    } while (i < ns);
    if (i > ns || dots == 0) break;
    if (dots == 1) {
      segs[i] = -1;
      continue;
    }
    // A ".." takes the segment before it, unless that's a ".." too.
    std::ptrdiff_t j = static_cast<std::ptrdiff_t>(i) - 1;
    while (j >= 0 && segs[static_cast<std::size_t>(j)] == -1) --j;
    if (j >= 0) {
      const auto q = static_cast<std::size_t>(segs[static_cast<std::size_t>(j)]);
      if (!(path[q] == '.' && path[q + 1] == '.' && path[q + 2] == '\0')) {
        segs[i] = -1;
        segs[static_cast<std::size_t>(j)] = -1;
      }
    }
  }
}

std::size_t join(std::string& path, const std::vector<std::ptrdiff_t>& segs) {
  const std::size_t n = path.size();
  std::size_t p = 0;
  if (path[p] == '\0') path[p++] = '/';
  for (const std::ptrdiff_t seg : segs) {
    if (seg == -1) continue;
    auto q = static_cast<std::size_t>(seg);
    if (p == q) {
      while (p < n && path[p] != '\0') ++p;
      if (p < n) path[p++] = '/';
    } else {
      while (q < n && path[q] != '\0') path[p++] = path[q++];
      if (q < n) path[p++] = '/';
    }
  }
  return p;
}

std::string normalize(std::string path) {
  const int segments = needs_normalization(path);
  if (segments < 0) return path;
  std::vector<std::ptrdiff_t> segs(static_cast<std::size_t>(segments));
  split(path, segs);
  remove_dots(path, segs);
  path.resize(join(path, segs));
  return path;
}

/// URI.Parser, as far as a quoted file path takes it.
class Parser {
 public:
  explicit Parser(std::string input) : s_(std::move(input)) {}

  /// The path component of "file:" + a path that starts with '/'.
  Result<std::string> path() {
    const std::size_t n = s_.size();
    std::size_t p = 5;  // after "file:"
    // parseHierarchical.
    if (at(p, n, '/') && at(p + 1, n, '/')) {
      p += 2;
      std::size_t q = p;
      while (q < n && !is_one_of(s_[q], "/?#")) ++q;
      if (q > p) {
        if (auto r = authority(p, q); !r) return std::unexpected(r.error());
        p = q;
      } else if (q >= n) {
        return expecting("authority", p);
      }
    }
    return s_.substr(p);
  }

 private:
  bool at(std::size_t p, std::size_t n, char c) const { return p < n && s_[p] == c; }

  /// Characters of a class, with escapes and visible non-ASCII ones (scan with L_ESCAPED).
  std::size_t scan_escaped(std::size_t p, std::size_t n, bool (*in)(char)) const {
    while (p < n) {
      if (in(s_[p])) {
        ++p;
      } else if (s_[p] == '%' && p + 3 <= n && is_hex(s_[p + 1]) && is_hex(s_[p + 2])) {
        p += 3;
      } else if (static_cast<unsigned char>(s_[p]) >= 0x80) {
        const auto [cp, len] = code_point(s_, p);
        if (cp <= 128 || java_char::is_space_char(cp) || java_char::is_iso_control(cp)) break;
        p += len;
      } else {
        break;
      }
    }
    return p;
  }
  std::size_t scan(std::size_t p, std::size_t n, bool (*in)(char)) const {
    while (p < n && in(s_[p])) ++p;
    return p;
  }

  /// URISyntaxException.getMessage(): the index is Java's, in UTF-16 units.
  std::unexpected<Error> failure(std::string_view reason, std::size_t p) const {
    std::size_t index = 0;
    for (std::size_t i = 0; i < p && i < s_.size();) {
      const auto [cp, len] = code_point(s_, i);
      index += cp >= 0x10000 ? 2 : 1;
      i += len;
    }
    return std::unexpected(Error{Errc::InvalidArgument, std::string(reason) + " at index " + std::to_string(index) + ": " + s_});
  }
  std::unexpected<Error> expecting(std::string_view what, std::size_t p) const { return failure("Expected " + std::string(what), p); }

  /// parseAuthority, insisting on a server's (the multi-argument constructors' parse(true)).
  Result<void> authority(std::size_t p, std::size_t n) {
    const bool server = scan_escaped(p, n, is_server) == n;
    const bool registry = scan_escaped(p, n, is_reg_name) == n;
    if (registry && !server) return {};
    if (!server) return failure("Illegal character in authority", p);
    return parse_server(p, n);
  }

  Result<void> parse_server(std::size_t p, std::size_t n) {
    // userinfo
    std::size_t q = p;
    while (q < n && s_[q] != '@') ++q;
    if (q < n) {
      if (const std::size_t bad = scan_escaped(p, q, is_userinfo); bad < q) return failure("Illegal character in user info", bad);
      p = q + 1;
    }
    // A hostname or an IPv4 address ('[' is always quoted, so never an IPv6 one).
    if (auto v4 = ipv4(p, n); v4 && *v4 > p) {
      p = *v4;
    } else {
      auto host = hostname(p, n);
      if (!host) return std::unexpected(host.error());
      p = *host;
    }
    // port
    // port: the rest of the authority, digits only.
    if (at(p, n, ':')) {
      ++p;
      if (p < n) {
        if (const std::size_t bad = scan(p, n, is_digit); bad < n) return failure("Illegal character in port number", bad);
        if (!parse_int(std::string_view(s_).substr(p, n - p))) return failure("Malformed port number", p);
        p = n;
      }
    }
    if (p < n) return expecting("port number", p);
    return {};
  }

  /// parseIPv4Address: where the address ends, or nothing.
  std::optional<std::size_t> ipv4(std::size_t start, std::size_t n) const {
    const std::size_t m = scan(start, n, [](char c) { return is_digit(c) || c == '.'; });
    if (m <= start) return std::nullopt;
    std::size_t p = start;
    // scanByte: digits, worth no more than 255; Integer.parseInt's overflow is a failure.
    const auto byte = [&](std::size_t from) -> std::optional<std::size_t> {
      const std::size_t q = scan(from, m, is_digit);
      if (q <= from) return q;
      const auto value = parse_int(std::string_view(s_).substr(from, q - from));
      if (!value) return std::nullopt;
      return *value > 255 ? from : q;
    };
    for (int part = 0; part < 4; ++part) {
      if (part > 0) {
        if (!at(p, m, '.')) return std::nullopt;
        ++p;
      }
      const auto q = byte(p);
      if (!q || *q <= p) return std::nullopt;
      p = *q;
    }
    if (p < m) return std::nullopt;
    if (p < n && s_[p] != ':') return std::nullopt;
    return p;
  }

  /// parseHostname: labels of letters, digits and inner dashes, joined by dots, the last
  /// starting with a letter.
  Result<std::size_t> hostname(std::size_t start, std::size_t n) {
    std::size_t p = start;
    std::optional<std::size_t> last;
    do {
      std::size_t q = scan(p, n, is_alphanum);
      if (q <= p) break;
      last = p;
      p = q;
      q = scan(p, n, [](char c) { return is_alphanum(c) || c == '-'; });
      if (q > p) {
        if (s_[q - 1] == '-') return failure("Illegal character in hostname", q - 1);
        p = q;
      }
      if (!at(p, n, '.')) break;
      ++p;
    } while (p < n);
    if (p < n && !at(p, n, ':')) return failure("Illegal character in hostname", p);
    if (!last) return expecting("hostname", start);
    if (*last > start && !is_alpha(s_[*last])) return failure("Illegal character in hostname", *last);
    return p;
  }

  std::string s_;
};

}  // namespace

std::string quote_path(std::string_view path) {
  std::string out;
  out.reserve(path.size());
  for (std::size_t i = 0; i < path.size();) {
    const auto [cp, len] = code_point(path, i);
    if (cp < 0x80) {
      if (is_path(static_cast<char>(cp))) {
        out += static_cast<char>(cp);
      } else {
        append_escape(out, static_cast<unsigned char>(cp));
      }
    } else if (len > 1 && (java_char::is_space_char(cp) || java_char::is_iso_control(cp))) {
      for (std::size_t k = 0; k < len; ++k) append_escape(out, static_cast<unsigned char>(path[i + k]));
    } else {
      out.append(path.substr(i, len));
    }
    i += len;
  }
  return out;
}

Result<std::string> normalized_file_path(std::string_view path) {
  const std::string quoted = quote_path(path);
  // checkPath: a scheme needs an absolute path.
  if (!path.empty() && path.front() != '/') return fail(Errc::InvalidArgument, "Relative path in absolute URI: file:" + quoted);
  // An empty one leaves "file:", which is opaque with nothing after the scheme.
  if (path.empty()) return fail(Errc::InvalidArgument, "Expected scheme-specific part at index 5: file:");
  Parser parser("file:" + quoted);
  auto component = parser.path();
  if (!component) return std::unexpected(component.error());
  if (component->empty()) return std::string();
  return decode(normalize(std::move(*component)));
}

}  // namespace geryon::java_uri
