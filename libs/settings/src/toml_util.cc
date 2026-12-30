#include "toml_util.hh"

#include <cmath>
#include <format>

#include "geryon/base/toml.hh"

namespace geryon::settings::detail {

std::string toml_quote(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out += '"';
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\t': out += "\\t"; break;
      case '\n': out += "\\n"; break;
      case '\f': out += "\\f"; break;
      case '\r': out += "\\r"; break;
      default:
        if (c < 0x20 || c == 0x7f) {
          out += std::format("\\u{:04X}", static_cast<unsigned>(c));
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  out += '"';
  return out;
}

namespace {

std::string float_literal(double d) {
  if (std::isnan(d)) return "nan";
  if (std::isinf(d)) return d < 0 ? "-inf" : "inf";
  std::string s = std::format("{}", d);  // shortest round-trip form
  if (s.find_first_of(".eE") == std::string::npos) s += ".0";
  return s;
}

}  // namespace

std::string toml_literal(const Value& value) {
  struct Visitor {
    std::string operator()(bool b) const { return b ? "true" : "false"; }
    std::string operator()(std::int64_t i) const { return std::format("{}", i); }
    std::string operator()(double d) const { return float_literal(d); }
    std::string operator()(const std::string& s) const { return toml_quote(s); }
    std::string operator()(const StringList& l) const {
      std::string out = "[";
      for (std::size_t i = 0; i < l.size(); ++i) {
        if (i != 0) out += ", ";
        out += toml_quote(l[i]);
      }
      return out + "]";
    }
  };
  return std::visit(Visitor{}, value);
}

Result<StringList> parse_toml_string_array(std::string_view text) {
  try {
    std::string doc = "v = ";
    doc += text;
    toml::table t = toml::parse(doc);
    const toml::array* arr = t["v"].as_array();
    if (arr == nullptr) return fail(Errc::Parse, "expected a TOML array");
    StringList out;
    for (const toml::node& n : *arr) {
      const auto* s = n.as_string();
      if (s == nullptr) return fail(Errc::Parse, "array elements must be strings");
      out.push_back(s->get());
    }
    return out;
  } catch (const toml::parse_error& e) {
    return fail(Errc::Parse, std::string(e.description()));
  }
}

}  // namespace geryon::settings::detail
