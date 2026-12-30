#pragma once

// The value parsers the XML loader's sections read attributes with: XmlUtilities' and
// NumericUtilities', with Java's rules and messages.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "xml_document.hh"

namespace geryon::loaders::xml {

/// NumericUtilities.parseLong (`hex` false: decimal unless 0x/0X) and parseHexLong (`hex`): the
/// string trimmed, one sign, the prefix, then digits whose magnitude fits 64 bits unsigned,
/// wrapping to a long. NumberFormatException otherwise.
[[nodiscard]] std::int64_t numeric_parse(std::string_view s, bool hex);

/// XmlUtilities.parseLong: a leading '-' (before any trimming), then a lowercase 0x for hex.
/// A missing value (null) is the NullPointerException Java's would be.
[[nodiscard]] std::int64_t parse_long(const std::string* s);
/// XmlUtilities.parseInt: parseLong truncated to 32 bits, with no range check.
[[nodiscard]] std::int32_t parse_int(const std::string* s);
/// XmlUtilities.parseBoolean: null false; y, n, true, false in any case; else XmlAttributeException.
[[nodiscard]] bool parse_boolean(const std::string* s);
/// XmlUtilities.parseOverlayName: what's before "::", if anything is.
[[nodiscard]] std::optional<std::string> parse_overlay_name(const std::string& s);
/// Integer.parseInt: an optional sign, then decimal digits within 32 bits; no trimming.
[[nodiscard]] std::optional<std::int32_t> java_parse_int(std::string_view s);

/// String.equalsIgnoreCase, for ASCII.
[[nodiscard]] bool equals_ignore_case(std::string_view a, std::string_view b);
/// String.toUpperCase and toLowerCase, for ASCII.
[[nodiscard]] std::string to_upper(std::string_view s);
[[nodiscard]] std::string to_lower(std::string_view s);

}  // namespace geryon::loaders::xml
