#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"

namespace geryon::program {
struct Equate;
class DataTypeManager;
}  // namespace geryon::program

namespace geryon::decomp {

/// DynamicHash.calcConstantHash: the hashes that pick out the copies of a constant in an
/// instruction's p-code, in order, without repeats.
[[nodiscard]] std::vector<std::uint64_t> constant_hashes(const std::vector<lang::PcodeOpData>& ops, program::Address at, std::int64_t value);

/// DynamicHash.getMethodFromHash.
[[nodiscard]] constexpr int hash_method(std::uint64_t hash) { return static_cast<int>((hash >> 44) & 0xf); }

/// EquateSymbol.convertName: the format an equate's name asks for, by its encoded name, or
/// empty for one that's a name.
[[nodiscard]] std::string_view equate_format(std::string_view name);


/// UnionFacetSymbol.extractFieldNumber and extractAddressBased.
[[nodiscard]] int facet_field(std::string_view name);
[[nodiscard]] bool facet_at_address(std::string_view name);

}  // namespace geryon::decomp
