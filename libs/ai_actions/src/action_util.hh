#pragma once

// What the actions' answers are read with (actions.cc, type_action.cc).

#include <algorithm>
#include <cmath>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/changeset/changeset.hh"

namespace geryon::ai::detail {

inline nlohmann::json object_schema(nlohmann::json properties, std::vector<std::string> required) {
  return {{"type", "object"}, {"properties", std::move(properties)}, {"required", std::move(required)}};
}

inline const nlohmann::json& confidence_schema() {
  static const nlohmann::json schema = {{"type", "number"}, {"minimum", 0}, {"maximum", 1}};
  return schema;
}

inline const nlohmann::json& text_schema() {
  static const nlohmann::json schema = {{"type", "string"}};
  return schema;
}

/// A C identifier, as a name proposed has to be.
inline bool identifier(std::string_view s) {
  if (s.empty() || s.size() > 200) return false;
  if (s.front() >= '0' && s.front() <= '9') return false;
  return std::ranges::all_of(s, [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; });
}

/// A type as written, on one line, with nothing that ends a declaration.
inline bool type_text(std::string_view s) {
  return !s.empty() && s.size() <= 200 && std::ranges::none_of(s, [](char c) { return c == '\n' || c == '\r' || c == ';' || c == '{' || c == '}'; });
}

inline std::string text_of(const nlohmann::json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}

/// An answer's confidence as a percentage (0 to 1, or a percentage given); -1 for none.
inline int confidence_of(const nlohmann::json& j) {
  const auto it = j.find("confidence");
  if (it == j.end() || !it->is_number()) return -1;
  double c = it->get<double>();
  if (!std::isfinite(c)) return -1;
  if (c > 1.0) c /= 100.0;  // a percentage
  return static_cast<int>(std::lround(std::clamp(c, 0.0, 1.0) * 100.0));
}

/// An item the AI proposes: its source the AI's, with the answer's reason and confidence.
inline changeset::Item ai_item(std::string op, changeset::Value::Object fields, const nlohmann::json& from) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  i.source = changeset::Source::Ai;
  i.rationale = text_of(from, "reason");
  if (const int c = confidence_of(from); c >= 0) i.confidence = c / 100.0;
  return i;
}

}  // namespace geryon::ai::detail
