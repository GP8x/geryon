#pragma once

// Java's int arithmetic, which wraps where C++'s int overflow is undefined: Ghidra's lengths
// (ArrayDB.getLength's numElements * getElementLength, …) are worked out this way, so an array
// of 2^28 eight-byte elements is -2^31 long in Ghidra and must be in Geryon too.

#include <cstdint>

namespace geryon::java_int {

/// a * b as Java's int multiplication: the low 32 bits of the product.
[[nodiscard]] constexpr std::int32_t mul(std::int32_t a, std::int32_t b) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b));
}

/// a + b as Java's int addition.
[[nodiscard]] constexpr std::int32_t add(std::int32_t a, std::int32_t b) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
}

static_assert(mul(8, 268435456) == INT32_MIN);
static_assert(mul(-3, 4) == -12);
static_assert(add(INT32_MAX, 1) == INT32_MIN);

}  // namespace geryon::java_int
