#include "geryon/base/version.hh"

#include <charconv>
#include <format>

#include "geryon/base/strings.hh"

namespace geryon {

std::optional<Version> Version::parse(std::string_view text) {
  const auto parts = split(trim(text), '.');
  if (parts.empty() || parts.size() > 3) return std::nullopt;
  int values[3] = {0, 0, 0};
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const std::string_view p = parts[i];
    auto [ptr, ec] = std::from_chars(p.data(), p.data() + p.size(), values[i]);
    if (p.empty() || ec != std::errc{} || ptr != p.data() + p.size() || values[i] < 0) {
      return std::nullopt;
    }
  }
  return Version{values[0], values[1], values[2], static_cast<int>(parts.size())};
}

std::string Version::to_string() const {
  if (components >= 3) return std::format("{}.{}.{}", major, minor, patch);
  if (components == 1) return std::format("{}", major);
  return std::format("{}.{}", major, minor);
}

std::string_view geryon_version() { return GERYON_VERSION_STRING; }

}  // namespace geryon
