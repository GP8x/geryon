#pragma once

// Reading JSON that someone else wrote: a file in a project's sidecar, an MCP client or server,
// a model's answer. nlohmann's value() and get() throw when a field is there but of another kind,
// or when what's read isn't an object, and an exception nobody expects ends the program (the MCP
// fuzzer found one in a batch kept in the sidecar). json_field gives the default instead, as a
// missing field does. Header-only: include it where nlohmann_json is linked, as toml.hh is.

#include <concepts>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

namespace geryon {

/// Whether `v` holds a T: a string for std::string, a boolean for bool, an integer that fits for
/// an integer type (a fraction doesn't), any number for a floating type, anything for json.
template <class T>
[[nodiscard]] bool json_holds(const nlohmann::json& v) {
  if constexpr (std::same_as<T, nlohmann::json>) {
    return true;
  } else if constexpr (std::same_as<T, std::string>) {
    return v.is_string();
  } else if constexpr (std::same_as<T, bool>) {
    return v.is_boolean();
  } else if constexpr (std::integral<T>) {
    if (v.is_number_unsigned()) return std::in_range<T>(v.get<std::uint64_t>());
    if (v.is_number_integer()) return std::in_range<T>(v.get<std::int64_t>());
    return false;
  } else if constexpr (std::floating_point<T>) {
    return v.is_number();
  } else {
    static_assert(sizeof(T) == 0, "json_holds: a string, bool, number or json");
  }
}

/// j[key] if j is an object and it holds a T there; else `otherwise`.
template <class T>
[[nodiscard]] T json_field(const nlohmann::json& j, std::string_view key, T otherwise) {
  if (!j.is_object()) return otherwise;
  const auto it = j.find(key);
  return it != j.end() && json_holds<T>(*it) ? it->template get<T>() : std::move(otherwise);
}

[[nodiscard]] inline std::string json_field(const nlohmann::json& j, std::string_view key, const char* otherwise) {
  return json_field<std::string>(j, key, otherwise);
}

/// j[key] if j is an object and it holds an object there (an array for json_array); else an empty one.
[[nodiscard]] inline nlohmann::json json_object(const nlohmann::json& j, std::string_view key) {
  nlohmann::json v = json_field<nlohmann::json>(j, key, nlohmann::json::object());
  return v.is_object() ? v : nlohmann::json::object();
}
[[nodiscard]] inline nlohmann::json json_array(const nlohmann::json& j, std::string_view key) {
  nlohmann::json v = json_field<nlohmann::json>(j, key, nlohmann::json::array());
  return v.is_array() ? v : nlohmann::json::array();
}

}  // namespace geryon
