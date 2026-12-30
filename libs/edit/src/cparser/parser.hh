#pragma once

#include <expected>
#include <string_view>

#include "model.hh"

namespace geryon::edit::cparser {

/// CParserUtils.parseSignature(null, program, text, false): the function definition the text
/// declares, its name the text's, or why not.
[[nodiscard]] std::expected<Function, Rejected> parse_signature(const Environment& env, std::string_view text);

}  // namespace geryon::edit::cparser
