#include "geryon/project/properties.hh"

#include <expat.h>

#include <charconv>
#include <cstdio>
#include <fstream>
#include <memory>
#include <sstream>
#include <vector>

#include "geryon/project/naming.hh"

namespace geryon::project {

namespace {

constexpr std::size_t kMaxPropertyFile = 1 << 20;  // real ones are a few hundred bytes

Result<std::string> slurp(const std::filesystem::path& path, std::size_t max_size) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return fail(Errc::NotFound, "cannot read " + path.string());
  std::string data;
  char buf[8192];
  while (in.read(buf, sizeof buf) || in.gcount() > 0) {
    data.append(buf, static_cast<std::size_t>(in.gcount()));
    if (data.size() > max_size) return fail(Errc::Parse, path.string() + " is too large");
  }
  return data;
}

// Element nesting the reader accepts: FILE_INFO > BASIC_INFO > STATE*. Anything else is
// an error, as Ghidra's pull parser's start()/end() calls make it.
struct Parse {
  int depth = 0;
  bool error = false;
  std::string message;
  std::map<std::string, PropertyFile::Entry, std::less<>> entries;
};

void on_start(void* user, const XML_Char* name, const XML_Char** attrs) {
  auto* p = static_cast<Parse*>(user);
  const std::string_view n(name);
  const char* expected = p->depth == 0 ? "FILE_INFO" : p->depth == 1 ? "BASIC_INFO" : p->depth == 2 ? "STATE" : nullptr;
  if (expected == nullptr || n != expected) {
    p->error = true;
    p->message = "unexpected element <" + std::string(n) + ">";
  }
  if (p->depth == 2 && !p->error) {
    std::string pname, ptype, pvalue;
    bool has_name = false;
    for (int i = 0; attrs[i] != nullptr; i += 2) {
      const std::string_view a(attrs[i]);
      if (a == "NAME") {
        pname = attrs[i + 1];
        has_name = true;
      } else if (a == "TYPE") {
        ptype = attrs[i + 1];
      } else if (a == "VALUE") {
        pvalue = attrs[i + 1];
      }
    }
    if (has_name) p->entries[pname] = PropertyFile::Entry{std::move(ptype), std::move(pvalue)};
  }
  ++p->depth;
}

void on_end(void* user, const XML_Char*) { --static_cast<Parse*>(user)->depth; }

template <class T>
bool parse_java_int(std::string_view s, T& out) {
  // Integer.parseInt / Long.parseLong: optional sign, decimal digits, in range.
  if (!s.empty() && s.front() == '+') s.remove_prefix(1);
  if (s.empty()) return false;
  auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), out);
  return err == std::errc{} && end == s.data() + s.size();
}

}  // namespace

Result<PropertyFile> PropertyFile::read(const std::filesystem::path& path) {
  auto data = slurp(path, kMaxPropertyFile);
  if (!data) return std::unexpected(data.error());
  return parse(*data, path.string());
}

Result<PropertyFile> PropertyFile::parse(std::string_view xml, std::string_view what) {
  std::unique_ptr<std::remove_pointer_t<XML_Parser>, decltype(&XML_ParserFree)> parser(XML_ParserCreate("UTF-8"),
                                                                                         &XML_ParserFree);
  if (!parser) return fail(Errc::Internal, "XML parser allocation failed");
  Parse p;
  XML_SetUserData(parser.get(), &p);
  XML_SetElementHandler(parser.get(), on_start, on_end);
  // External entities are never fetched; expat's amplification limits stay at their defaults.
  if (XML_Parse(parser.get(), xml.data(), static_cast<int>(xml.size()), 1) == XML_STATUS_ERROR) {
    return fail(Errc::Parse, std::string(what) + ": XML error: " + XML_ErrorString(XML_GetErrorCode(parser.get())));
  }
  if (p.error) return fail(Errc::Parse, std::string(what) + ": " + p.message);
  PropertyFile f;
  f.entries_ = std::move(p.entries);
  return f;
}

std::optional<std::string> PropertyFile::get_string(std::string_view name) const {
  auto it = entries_.find(name);
  if (it == entries_.end() || it->second.type != "string") return std::nullopt;
  return it->second.value;
}

std::string PropertyFile::get_string(std::string_view name, std::string_view fallback) const {
  return get_string(name).value_or(std::string(fallback));
}

std::int32_t PropertyFile::get_int(std::string_view name, std::int32_t fallback) const {
  auto it = entries_.find(name);
  std::int32_t v = 0;
  if (it == entries_.end() || it->second.type != "int" || !parse_java_int(it->second.value, v)) return fallback;
  return v;
}

std::int64_t PropertyFile::get_long(std::string_view name, std::int64_t fallback) const {
  auto it = entries_.find(name);
  std::int64_t v = 0;
  if (it == entries_.end() || it->second.type != "long" || !parse_java_int(it->second.value, v)) return fallback;
  return v;
}

bool PropertyFile::get_bool(std::string_view name, bool fallback) const {
  auto it = entries_.find(name);
  if (it == entries_.end() || it->second.type != "boolean") return fallback;
  const std::string& v = it->second.value;  // Boolean.parseBoolean: "true", any case
  return v.size() == 4 && (v[0] | 0x20) == 't' && (v[1] | 0x20) == 'r' && (v[2] | 0x20) == 'u' && (v[3] | 0x20) == 'e';
}

std::map<std::string, std::string> parse_java_properties(std::string_view text) {
  std::map<std::string, std::string> out;
  // Join logical lines first: a line ending in an odd number of backslashes continues,
  // and the next line's leading whitespace is dropped.
  std::vector<std::string> lines;
  std::string logical;
  bool continuing = false;
  std::size_t pos = 0;
  while (pos <= text.size()) {
    std::size_t end = text.find_first_of("\r\n", pos);
    if (end == std::string_view::npos) end = text.size();
    std::string_view line = text.substr(pos, end - pos);
    pos = end + 1;
    if (end < text.size() && text[end] == '\r' && pos < text.size() && text[pos] == '\n') ++pos;
    if (continuing) {
      while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\f')) line.remove_prefix(1);
    } else {
      std::size_t i = 0;
      while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\f')) ++i;
      if (i == line.size() || line[i] == '#' || line[i] == '!') {
        if (end >= text.size()) break;
        continue;
      }
      line.remove_prefix(i);
    }
    std::size_t backslashes = 0;
    while (backslashes < line.size() && line[line.size() - 1 - backslashes] == '\\') ++backslashes;
    if (backslashes % 2 == 1) {
      logical.append(line.substr(0, line.size() - 1));
      continuing = true;
    } else {
      logical.append(line);
      lines.push_back(std::move(logical));
      logical.clear();
      continuing = false;
    }
    if (end >= text.size()) break;
  }
  if (continuing) lines.push_back(std::move(logical));

  auto unescape = [](std::string_view s) {
    std::string res;
    for (std::size_t i = 0; i < s.size(); ++i) {
      if (s[i] != '\\' || i + 1 == s.size()) {
        res.push_back(s[i]);
        continue;
      }
      const char c = s[++i];
      if (c == 'u' && i + 4 < s.size() + 0) {
        unsigned v = 0;
        auto [e, err] = std::from_chars(s.data() + i + 1, s.data() + std::min(s.size(), i + 5), v, 16);
        if (err == std::errc{} && e == s.data() + i + 5) {
          char32_t cp = v;
          // A surrogate pair arrives as two escapes.
          if (v >= 0xd800 && v <= 0xdbff && i + 10 < s.size() + 0 && s[i + 5] == '\\' && s[i + 6] == 'u') {
            unsigned lo = 0;
            auto [e2, err2] = std::from_chars(s.data() + i + 7, s.data() + i + 11, lo, 16);
            if (err2 == std::errc{} && e2 == s.data() + i + 11 && lo >= 0xdc00 && lo <= 0xdfff) {
              cp = 0x10000 + ((v - 0xd800) << 10) + (lo - 0xdc00);
              i += 6;
            }
          }
          res += encode_utf8(std::u32string(1, cp));
          i += 4;
          continue;
        }
      }
      switch (c) {
        case 't': res.push_back('\t'); break;
        case 'n': res.push_back('\n'); break;
        case 'r': res.push_back('\r'); break;
        case 'f': res.push_back('\f'); break;
        default: res.push_back(c); break;
      }
    }
    return res;
  };

  for (const std::string& l : lines) {
    std::size_t i = 0;
    while (i < l.size()) {
      const char c = l[i];
      if (c == '\\') {
        i += 2;
        continue;
      }
      if (c == '=' || c == ':' || c == ' ' || c == '\t' || c == '\f') break;
      ++i;
    }
    const std::size_t key_end = std::min(i, l.size());
    std::size_t v = key_end;
    while (v < l.size() && (l[v] == ' ' || l[v] == '\t' || l[v] == '\f')) ++v;
    if (v < l.size() && (l[v] == '=' || l[v] == ':')) ++v;
    while (v < l.size() && (l[v] == ' ' || l[v] == '\t' || l[v] == '\f')) ++v;
    out[unescape(std::string_view(l).substr(0, key_end))] = unescape(std::string_view(l).substr(v));
  }
  return out;
}

Result<std::map<std::string, std::string>> read_java_properties(const std::filesystem::path& path,
                                                                std::size_t max_size) {
  auto data = slurp(path, max_size);
  if (!data) return std::unexpected(data.error());
  // Properties.load(InputStream) reads ISO-8859-1; Ghidra's preferences are written that
  // way, with \u escapes for everything else.
  std::string latin1;
  for (unsigned char c : *data) latin1 += c < 0x80 ? std::string(1, static_cast<char>(c)) : encode_utf8(std::u32string(1, c));
  return parse_java_properties(latin1);
}

namespace {

/// XmlUtilities.escapeElementEntities: control characters (but tab, LF, CR) dropped, code
/// points from U+007F as &#xHEX;, and the five XML specials.
std::string escape_element_entities(std::string_view text) {
  std::u32string cps;
  if (!decode_utf8(text, cps)) cps.assign(text.begin(), text.end());
  std::string out;
  for (char32_t c : cps) {
    if (c < 0x20 && c != 0x09 && c != 0x0a && c != 0x0d) continue;
    if (c >= 0x7f) {
      char buf[16];
      std::snprintf(buf, sizeof buf, "&#x%X;", static_cast<unsigned>(c));
      out += buf;
      continue;
    }
    switch (c) {
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '\'': out += "&apos;"; break;
      case '"': out += "&quot;"; break;
      case '&': out += "&amp;"; break;
      default: out += static_cast<char>(c);
    }
  }
  return out;
}

}  // namespace

std::string PropertyFile::render() const {
  std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FILE_INFO>\n    <BASIC_INFO>\n";
  for (const auto& [name, e] : entries_) {
    out += "        <STATE NAME=\"" + escape_element_entities(name) + "\" TYPE=\"" + escape_element_entities(e.type) +
           "\" VALUE=\"" + escape_element_entities(e.value) + "\" />\n";
  }
  out += "    </BASIC_INFO>\n</FILE_INFO>\n";
  return out;
}

Result<void> PropertyFile::write(const std::filesystem::path& path) const {
  const std::filesystem::path tmp = path.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << render();
    if (!out) return fail(Errc::Io, "can't write " + tmp.string());
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  if (ec) return fail(Errc::Io, "can't replace " + path.string() + ": " + ec.message());
  return {};
}

}  // namespace geryon::project
