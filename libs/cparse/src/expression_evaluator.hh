#pragma once

#include <cstdint>
#include <optional>

#include "jlang.hh"

namespace geryon::cparse {

/// ExpressionEvaluator.evaluateToLong(input): the value, or none where Java returns null. A
/// division by zero throws jlang::ArithmeticException, which Java's caller doesn't catch either.
[[nodiscard]] std::optional<std::int64_t> evaluate_to_long(jlang::jview input);

}  // namespace geryon::cparse
