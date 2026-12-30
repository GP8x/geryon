#pragma once

#include <compare>
#include <optional>
#include <string>
#include <string_view>

namespace geryon {

/// Dotted numeric version such as "12.2" or "12.2.1". Missing components compare as 0.
struct Version {
  int major = 0;
  int minor = 0;
  int patch = 0;
  int components = 0;  ///< how many were given (2 for "12.2")

  [[nodiscard]] static std::optional<Version> parse(std::string_view text);
  [[nodiscard]] std::string to_string() const;

  friend std::strong_ordering operator<=>(const Version& a, const Version& b) {
    if (auto c = a.major <=> b.major; c != 0) return c;
    if (auto c = a.minor <=> b.minor; c != 0) return c;
    return a.patch <=> b.patch;
  }
  friend bool operator==(const Version& a, const Version& b) { return (a <=> b) == 0; }
};

/// Version of this Geryon build (from CMake's project version).
[[nodiscard]] std::string_view geryon_version();

}  // namespace geryon
