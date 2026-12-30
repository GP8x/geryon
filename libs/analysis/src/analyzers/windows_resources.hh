#pragma once

// The WindowsResourceReference script's arithmetic on resource names and ids, apart from the
// program it reads.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace geryon::analysis::winres {

/// SymbolTable.getSymbolIterator(pattern, true)'s test of a symbol's name: UserSearchUtils' search
/// pattern, '*' any run of characters, against the whole name. Java's '.' takes no line terminator
/// (\n, \r, U+0085, U+2028, U+2029), so no name holding one matches what the script asks for; its
/// patterns have no '?' or backslash.
[[nodiscard]] bool name_matches(std::string_view pattern, std::string_view name);

/// findResource's table number, from a table's symbol name: every "<table>_" taken out, then every
/// copy of the first match of "_+[0-9]+" in what's left (meant to be the language, but a language
/// such as 40c leaves its letters behind), and the rest read by Integer.parseInt(..., 16). None
/// where that throws NumberFormatException, which ends the script.
[[nodiscard]] std::optional<std::int32_t> table_number(std::string_view name, std::string_view table);

/// Which item from a table's start an id is, as findResource has it: the id less the 0x10 ids of
/// each table before, kept from 0 to 0x10 (0x10, one past the table's end, too), in Java's long
/// arithmetic.
[[nodiscard]] std::optional<std::int64_t> table_entry(std::int64_t id, std::int32_t table);

/// Long.toHexString.
[[nodiscard]] std::string java_hex(std::int64_t value);

}  // namespace geryon::analysis::winres
