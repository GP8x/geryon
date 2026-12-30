#include "geryon/settings/spec.hh"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <format>

#include "geryon/base/strings.hh"
#include "toml_util.hh"

namespace geryon::settings {

std::string_view type_name(Type type) {
  switch (type) {
    case Type::Bool: return "bool";
    case Type::Int: return "int";
    case Type::Float: return "float";
    case Type::String: return "string";
    case Type::Enum: return "enum";
    case Type::Path: return "path";
    case Type::List: return "string list";
    case Type::Duration: return "duration";
    case Type::Color: return "color";
    case Type::KeyBinding: return "key binding";
    case Type::Font: return "font";
  }
  return "?";
}

std::string_view scope_name(Scope scope) {
  switch (scope) {
    case Scope::Default: return "default";
    case Scope::System: return "system";
    case Scope::User: return "user";
    case Scope::Project: return "project";
    case Scope::Program: return "program";
    case Scope::Function: return "function";
    case Scope::Window: return "window";
  }
  return "?";
}

std::optional<Scope> parse_scope(std::string_view name) {
  const std::string n = to_lower(trim(name));
  for (Scope s : {Scope::Default, Scope::System, Scope::User, Scope::Project, Scope::Program,
                  Scope::Function, Scope::Window}) {
    if (n == scope_name(s)) return s;
  }
  return std::nullopt;
}

namespace {

std::unexpected<Error> invalid(const Spec& spec, std::string why) {
  return fail(Errc::InvalidArgument, spec.key + ": " + std::move(why));
}

std::optional<std::int64_t> parse_int(std::string_view s) {
  s = trim(s);
  bool neg = false;
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) {
    neg = s.front() == '-';
    s.remove_prefix(1);
  }
  int base = 10;
  if (s.starts_with("0x") || s.starts_with("0X")) {
    base = 16;
    s.remove_prefix(2);
  }
  std::int64_t v = 0;
  auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (ec != std::errc{} || ptr != s.data() + s.size() || s.empty()) return std::nullopt;
  return neg ? -v : v;
}

/// "250", "250ms", "2 s", "1.5m", "2 min", "1h" → milliseconds.
std::optional<std::int64_t> parse_duration_ms(std::string_view s) {
  s = trim(s);
  struct Unit {
    std::string_view suffix;
    double ms;
  };
  static constexpr Unit units[] = {{"ms", 1.0}, {"min", 60'000.0}, {"s", 1000.0}, {"m", 60'000.0}, {"h", 3'600'000.0}};
  double scale = 1.0;
  for (const Unit& u : units) {
    if (s.ends_with(u.suffix)) {
      // "ms" must win over "s"; units[] lists it first.
      s.remove_suffix(u.suffix.size());
      scale = u.ms;
      break;
    }
  }
  s = trim(s);
  double v = 0;
  auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || ptr != s.data() + s.size() || s.empty() || !std::isfinite(v)) {
    return std::nullopt;
  }
  return static_cast<std::int64_t>(std::llround(v * scale));
}

/// #RRGGBB, or with an alpha #RRGGBBAA.
bool valid_hex(std::string_view s) {
  return (s.size() == 7 || s.size() == 9) && s.front() == '#' &&
         std::ranges::all_of(s.substr(1), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); });
}

bool valid_color(std::string_view s) {
  if (s.starts_with('#')) return valid_hex(s);
  // Theme token: lowercase identifier segments separated by dots.
  if (s.empty()) return false;
  return std::ranges::all_of(s, [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
  });
}

/// A limit as the setting's values are written: "10s", "0.5", "100".
std::string limit_text(const Spec& spec, double limit) {
  return spec.type == Type::Duration ? format_display(spec, static_cast<std::int64_t>(limit)) : std::format("{}", limit);
}

Result<Value> check_range(const Spec& spec, double v, Value normalized) {
  if (spec.min && v < *spec.min) return invalid(spec, "at least " + limit_text(spec, *spec.min));
  if (spec.max && v > *spec.max) return invalid(spec, "at most " + limit_text(spec, *spec.max));
  return normalized;
}

}  // namespace

Result<Value> validate(const Spec& spec, const Value& value) {
  switch (spec.type) {
    case Type::Bool:
      if (const bool* b = std::get_if<bool>(&value)) return *b;
      return invalid(spec, "expected true or false");

    case Type::Int:
      if (const auto* i = std::get_if<std::int64_t>(&value)) {
        return check_range(spec, static_cast<double>(*i), *i);
      }
      return invalid(spec, "expected an integer");

    case Type::Float:
      if (const auto* d = std::get_if<double>(&value)) {
        if (!std::isfinite(*d)) return invalid(spec, "expected a finite number");
        return check_range(spec, *d, *d);
      }
      if (const auto* i = std::get_if<std::int64_t>(&value)) {
        const double d = static_cast<double>(*i);
        return check_range(spec, d, d);
      }
      return invalid(spec, "expected a number");

    case Type::Duration:
      if (const auto* i = std::get_if<std::int64_t>(&value)) {
        return check_range(spec, static_cast<double>(*i), *i);
      }
      if (const auto* s = std::get_if<std::string>(&value)) {
        if (auto ms = parse_duration_ms(*s)) return check_range(spec, static_cast<double>(*ms), *ms);
      }
      return invalid(spec, "expected a time such as 250ms, 2s or 1m (a bare number is ms)");

    case Type::List:
      if (const auto* l = std::get_if<StringList>(&value)) return *l;
      return invalid(spec, "expected a list of strings");

    case Type::Enum: {
      const auto* s = std::get_if<std::string>(&value);
      if (s == nullptr) return invalid(spec, "expected one of the listed values");
      for (const auto& [former, current] : spec.former_values) {
        if (*s == former) return current;
      }
      if (std::ranges::find(spec.enum_values, *s) == spec.enum_values.end()) {
        std::string allowed;
        for (const auto& e : spec.enum_values) allowed += (allowed.empty() ? "" : ", ") + e;
        return invalid(spec, "'" + *s + "' is not one of: " + allowed);
      }
      return *s;
    }

    case Type::Color: {
      const auto* s = std::get_if<std::string>(&value);
      if (!spec.enum_values.empty()) {
        // One of its own words, or a color; no theme's token.
        if (s != nullptr && (valid_hex(*s) || std::ranges::find(spec.enum_values, *s) != spec.enum_values.end())) return *s;
        std::string words;
        for (const std::string& w : spec.enum_values) words += w + ", ";
        words.resize(words.size() - 2);
        return invalid(spec, (s != nullptr && !s->empty() ? "'" + *s + "' isn't a color: use " : "expected ") + words + " or #RRGGBB");
      }
      if (s == nullptr || !valid_color(*s)) {
        return invalid(spec, "expected a theme token (e.g. ai.unreviewed) or #RRGGBB[AA]");
      }
      return *s;
    }

    case Type::String:
    case Type::Path:
    case Type::KeyBinding:
    case Type::Font:
      if (const auto* s = std::get_if<std::string>(&value)) return *s;
      return invalid(spec, "expected a string");
  }
  return invalid(spec, "unknown type");
}

Result<Value> parse_text(const Spec& spec, std::string_view text) {
  switch (spec.type) {
    case Type::Bool:
      if (auto b = parse_bool(text)) return validate(spec, *b);
      return invalid(spec, "expected true/false, yes/no, on/off or 1/0");
    case Type::Int:
      if (auto i = parse_int(text)) return validate(spec, *i);
      return invalid(spec, "expected an integer");
    case Type::Float: {
      const std::string_view t = trim(text);
      double d = 0;
      auto [ptr, ec] = std::from_chars(t.data(), t.data() + t.size(), d);
      if (ec == std::errc{} && ptr == t.data() + t.size() && !t.empty()) return validate(spec, d);
      return invalid(spec, "expected a number");
    }
    case Type::Duration:
      return validate(spec, std::string(text));
    case Type::List: {
      const std::string_view t = trim(text);
      if (t.starts_with('[')) {
        auto list = detail::parse_toml_string_array(t);
        if (!list) return invalid(spec, list.error().message);
        return validate(spec, *list);
      }
      StringList items;
      if (!t.empty()) {
        for (std::string_view part : split(t, ',')) items.emplace_back(trim(part));
      }
      return validate(spec, items);
    }
    default:
      return validate(spec, std::string(text));
  }
}

std::string format_display(const Spec& spec, const Value& value) {
  if (spec.type == Type::Duration) {
    if (const auto* ms = std::get_if<std::int64_t>(&value)) {
      if (*ms != 0 && *ms % 3'600'000 == 0) return std::format("{}h", *ms / 3'600'000);
      if (*ms != 0 && *ms % 60'000 == 0) return std::format("{}m", *ms / 60'000);
      if (*ms != 0 && *ms % 1000 == 0) return std::format("{}s", *ms / 1000);
      return std::format("{}ms", *ms);
    }
  }
  return detail::toml_literal(value);
}

}  // namespace geryon::settings
