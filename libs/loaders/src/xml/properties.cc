// PropertiesXmlMgr: PROPERTIES' entries, an address's in a user property map, the rest
// program options (a "list.name" each), with Java's conversions of each type's text.

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <filesystem>

#include "geryon/program/data.hh"
#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

JavaError sax(std::string message) { return JavaError("org.xml.sax.SAXParseException", std::move(message)); }

const Event& must(const Event* e) {
  if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return *e;
}

void utf8(std::string& out, std::uint32_t cp) {
  if (cp < 0x80) {
    out += static_cast<char>(cp);
  } else if (cp < 0x800) {
    out += static_cast<char>(0xC0 | (cp >> 6));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    out += static_cast<char>(0xE0 | (cp >> 12));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else {
    out += static_cast<char>(0xF0 | (cp >> 18));
    out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  }
}

/// String.replaceAll of a literal.
std::string replace_all(std::string s, std::string_view from, std::string_view to) {
  std::string out;
  for (std::size_t i = 0;;) {
    const std::size_t at = s.find(from, i);
    if (at == std::string::npos) return out + s.substr(i);
    out += s.substr(i, at - i);
    out += to;
    i = at + from.size();
  }
}

/// XmlUtilities.unEscapeElementEntities: each "&#x<hex>;" its character (through
/// Matcher.appendReplacement, which a '$' or '\' it makes throws in), then the named entities.
std::string unescape_entities(const std::string* escaped) {
  if (escaped == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"java.lang.CharSequence.length()\" because \"this.text\" is null");
  const std::string& s = *escaped;
  std::string out;
  std::size_t i = 0;
  while (i < s.size()) {
    if (s.compare(i, 3, "&#x") == 0) {
      std::size_t j = i + 3;
      while (j < s.size() && std::isxdigit(static_cast<unsigned char>(s[j])) != 0) ++j;
      if (j > i + 3 && j < s.size() && s[j] == ';') {
        const std::string hex = s.substr(i + 3, j - i - 3);
        std::uint64_t v = 0;
        for (const char c : hex) {
          v = v * 16 + static_cast<std::uint64_t>(std::isdigit(static_cast<unsigned char>(c)) != 0 ? c - '0' : (c | 0x20) - 'a' + 10);
          if (v > 0x7FFFFFFF) throw JavaError("java.lang.NumberFormatException", "For input string: \"" + hex + "\" under radix 16");
        }
        if (v > 0x10FFFF) {
          char buf[48];
          std::snprintf(buf, sizeof buf, "Not a valid Unicode code point: 0x%llX", static_cast<unsigned long long>(v));
          throw JavaError("java.lang.IllegalArgumentException", buf);
        }
        if (v == '$') throw JavaError("java.lang.IllegalArgumentException", "Illegal group reference: group index is missing");
        if (v == '\\') throw JavaError("java.lang.IllegalArgumentException", "character to be escaped is missing");
        utf8(out, static_cast<std::uint32_t>(v));
        i = j + 1;
        continue;
      }
    }
    out += s[i++];
  }
  for (const auto& [from, to] : {std::pair<std::string_view, std::string_view>{"&lt;", "<"}, {"&gt;", ">"}, {"&apos;", "'"}, {"&quot;", "\""}, {"&amp;", "&"}}) {
    out = replace_all(std::move(out), from, to);
  }
  return out;
}

/// Double.parseDouble / Float.parseFloat: Java's grammar, after trimming.
double java_parse_double(const std::string* text, bool single) {
  if (text == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.trim()\" because \"in\" is null");
  std::string_view s = *text;
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= 0x20) s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20) s.remove_suffix(1);
  const std::string trimmed(s);
  const auto bad = [&]() { return JavaError("java.lang.NumberFormatException", trimmed.empty() ? "empty String" : "For input string: \"" + trimmed + "\""); };
  bool negative = false;
  if (!s.empty() && (s.front() == '+' || s.front() == '-')) {
    negative = s.front() == '-';
    s.remove_prefix(1);
  }
  double v = 0;
  if (s == "NaN") {
    v = std::nan("");
  } else if (s == "Infinity") {
    v = HUGE_VAL;
  } else {
    if (!s.empty() && (s.back() == 'f' || s.back() == 'F' || s.back() == 'd' || s.back() == 'D')) s.remove_suffix(1);
    const bool hex = s.starts_with("0x") || s.starts_with("0X");
    if (hex) s.remove_prefix(2);
    // What from_chars takes beyond Java's grammar (a hex float with no 'p', "inf", "nan") isn't Java's.
    const bool letters = std::ranges::any_of(s, [&](char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0 && !(hex ? std::isxdigit(static_cast<unsigned char>(c)) || c == 'p' || c == 'P' : c == 'e' || c == 'E'); });
    if (s.empty() || letters || (hex && s.find_first_of("pP") == std::string_view::npos) || s.front() == '+' || s.front() == '-') throw bad();
    const auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v, hex ? std::chars_format::hex : std::chars_format::general);
    if (end != s.data() + s.size() || (err != std::errc{} && err != std::errc::result_out_of_range)) throw bad();
    if (err == std::errc::result_out_of_range) v = std::abs(v) < 1 ? 0.0 : HUGE_VAL;
  }
  if (single) v = static_cast<float>(v);
  return negative ? -v : v;
}

/// AbstractOptions.validateOptionName, of the full name: no ".." outside quotes, no '.' at either end.
void check_option_name(const std::string& full) {
  bool quoted = false;
  for (std::size_t i = 0; i + 1 < full.size(); ++i) {
    if (full[i] == '"') quoted = !quoted;
    if (!quoted && full[i] == '.' && full[i + 1] == '.') {
      throw JavaError("java.lang.IllegalArgumentException", "Name cannot contain consecutive delimiters: " + full + " in Options ");
    }
  }
  if (full.starts_with(".")) throw JavaError("java.lang.IllegalArgumentException", "Name cannot start with a delimiter: " + full + " in Options ");
  if (full.ends_with(".")) throw JavaError("java.lang.IllegalArgumentException", "Name cannot end with a delimiter: " + full + " in Options ");
}

/// new File(path).getAbsolutePath(): slashes doubled or trailing dropped, a relative path from
/// the working directory.
std::string absolute_file(const std::string* path) {
  if (path == nullptr) throw JavaError("java.lang.NullPointerException", "");
  std::string out;
  for (const char c : *path) {
    if (c == '/' && !out.empty() && out.back() == '/') continue;
    out += c;
  }
  if (out.size() > 1 && out.back() == '/') out.pop_back();
  if (!out.starts_with("/")) {
    std::error_code ec;
    const std::string cwd = std::filesystem::current_path(ec).string();
    out = out.empty() ? cwd : cwd + "/" + out;
  }
  return out;
}

void set_option(Context& ctx, const std::string& list, const std::string& name, std::string_view type, std::string value) {
  check_option_name(list + "." + name);
  ctx.apply("option_set", {{"list", Value::text(list)}, {"name", Value::text(name)}, {"type", Value::text(std::string(type))}, {"value", Value::text(std::move(value))}});
}

/// processPropertyListEntry: an option, the first '.'-token its list (leading dots skipped), what
/// follows the first '.' its name.
void read_option(Context& ctx, const std::string& path, const Event& e, bool overwrite) {
  std::optional<std::string> list, name;
  if (const std::size_t first = path.find_first_not_of('.'); first != std::string::npos) list = path.substr(first, path.find('.', first) - first);
  if (const std::size_t dot = path.find('.'); dot == std::string::npos) {
    name = path;
  } else if (path.size() > dot + 1) {
    name = path.substr(dot + 1);
  }
  if (!list || !name) {
    ctx.log.append("Property NAME attribute must contain both category prefix and property name");
    return;
  }
  if (!overwrite && ctx.sink.has_option(*list, *name)) {
    ctx.log.append("Conflicting PROPERTY ignored: " + path);
    return;
  }
  const std::string* type_text = e.attribute("TYPE");
  const std::string type = type_text != nullptr ? to_lower(*type_text) : std::string();
  const std::string* value = e.attribute("VALUE");
  if (type == "int") {
    set_option(ctx, *list, *name, "int", std::to_string(parse_int(value)));
  } else if (type == "long") {
    set_option(ctx, *list, *name, "long", std::to_string(parse_long(value)));
  } else if (type == "double" || type == "float") {
    const bool single = type == "float";
    set_option(ctx, *list, *name, type, program::java_decimal(java_parse_double(value, single), single));
  } else if (type == "bool") {
    set_option(ctx, *list, *name, "boolean", parse_boolean(value) ? "true" : "false");
  } else if (type == "string") {
    // setString(name, null) keeps no value to store.
    if (value != nullptr) set_option(ctx, *list, *name, "string", *value);
  } else if (type == "date") {
    set_option(ctx, *list, *name, "date", std::to_string(parse_long(value)));
  } else if (type == "color") {
    // new Color(argb, true).getRGB(): the int as it was.
    set_option(ctx, *list, *name, "color", std::to_string(parse_int(value)));
  } else if (type == "file") {
    set_option(ctx, *list, *name, "file", absolute_file(value));
  } else if (type == "enum" || type == "font" || type == "custom" || type == "bytes") {
    // The SaveState (or font) text, kept as it reads: Java's object for it isn't built here.
    set_option(ctx, *list, *name, type == "bytes" ? "byte_array" : type, unescape_entities(value));
  } else {
    // void, none, and keyStroke / actionTrigger, which a lowercased type never equals.
    ctx.log.append("Unsupported PROPERTY usage");
  }
}

/// processPropertyMapEntry: an address's value in a user property map.
void read_map_entry(Context& ctx, const XmlAddress& at, const std::string& name, const Event& e, bool overwrite) {
  const std::string* type_text = e.attribute("TYPE");
  const std::optional<std::string> type = type_text != nullptr ? std::optional(to_lower(*type_text)) : std::nullopt;
  const std::string* value = e.attribute("VALUE");
  if (!overwrite && type != "bookmarks" && ctx.sink.has_property(name, {at.space->name, at.offset})) {
    ctx.log.append("Conflicting '" + name + "' PROPERTY ignored at: " + at.str());
    return;
  }
  const auto put = [&](std::string_view kind, std::string_view java_type, std::optional<Value> v) {
    Value::Object fields{{"address", Value::text(at.item())}, {"map", Value::text(name)}, {"kind", Value::text(std::string(kind))}};
    if (v) fields.emplace_back("value", std::move(*v));
    if (auto r = ctx.try_apply("prop_set", std::move(fields)); !r) {
      if (r.error().message.find("holds something else") != std::string::npos) {
        throw JavaError("ghidra.util.map.TypeMismatchException", "Property " + name + " is not " + std::string(java_type) + " type");
      }
      throw JavaError("java.lang.IllegalArgumentException", r.error().message);
    }
  };
  if (!type || *type == "void") {
    if (value != nullptr) ctx.log.append("VALUE attribute ignored for void property");
    put("void", "Void", std::nullopt);
  } else if (*type == "int") {
    put("int", "int", Value::integer(parse_int(value)));
  } else if (*type == "long") {
    put("long", "long", Value::integer(parse_long(value)));
  } else if (*type == "string") {
    // StringPropertyMap.add(addr, null) keeps no value to store.
    if (value != nullptr) put("string", "String", Value::text(*value));
  } else if (*type == "bookmarks") {
    // Version 1's Note bookmarks, kept as properties.
    ctx.apply("bookmark", {{"address", Value::text(at.item())}, {"type", Value::text("Note")}, {"category", Value::text(name)},
                           {"comment", Value::text(value != nullptr ? *value : "")}});
  } else {
    ctx.log.append("Unsupported PROPERTY usage");
  }
}

void read_property(Context& ctx, const Event& e) {
  PullParser& parser = *ctx.parser;
  const bool overwrite = !ctx.options.add_to || ctx.options.overwrite_properties;
  const std::string* name = e.attribute("NAME");
  if (name == nullptr) throw sax("NAME attribute missing for PROPERTY element");
  const std::string* address = e.attribute("ADDRESS");
  try {
    if (address != nullptr) {
      const auto at = ctx.addresses.parse(address);
      if (!at) {
        throw JavaError("ghidra.program.model.address.AddressFormatException",
                        "Incompatible Property [" + *name + "] Address " + *address + " at Line: " + std::to_string(parser.line_number()));
      }
      read_map_entry(ctx, *at, *name, e, overwrite);
    } else {
      read_option(ctx, *name, e, overwrite);
    }
  } catch (const JavaError& ex) {
    ctx.log.append_exception(ex);
    (void)parser.discard_subtree(e);
    return;
  }
  const Event& end = must(parser.next());
  if (end.start || end.name != "PROPERTY") throw sax("Expected PROPERTY end tag");
}

}  // namespace

void read_properties(Context& ctx) {
  PullParser& parser = *ctx.parser;
  const Event* e = &must(parser.next());
  if (!e->start || e->name != "PROPERTIES") throw sax("Expected PROPERTIES start tag");
  e = &must(parser.next());
  while (e->name == "PROPERTY") {
    read_property(ctx, *e);
    e = &must(parser.next());
  }
  if (e->start || e->name != "PROPERTIES") throw sax("Expected PROPERTY element or PROPERTIES end tag");
}

}  // namespace geryon::loaders::xml
