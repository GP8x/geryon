#pragma once

// DWARF 5 macros (DWARFMacroHeader and its entries, from .debug_macro) and DWARFMacroEnumCreator:
// each unit's object-like macros whose definitions evaluate to a number, as Ghidra's
// generic.expressions.ExpressionEvaluator evaluates them, made one-value enums under
// /DWARF/_DEFINES_.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include "geryon/edit/type_maker.hh"
#include "program.hh"

namespace geryon::analysis::dwarf {

/// ExpressionEvaluator.parseAsLong with symbols looked up by `symbol`: none where it throws an
/// ExpressionException. Numbers are decimal unless 0x, C's integer suffixes dropped.
[[nodiscard]] std::optional<std::int64_t> evaluate_expression(const std::string& text,
                                                              const std::function<std::optional<std::int64_t>(const std::string&)>& symbol);

/// DWARFMacroEnumCreator.createEnumsFromMacroInfo. `include_command_line` takes the defines of
/// line 0 too (MacroEnumSetting.ALL). What Java throws is thrown: a formats::IoError for an opcode
/// it doesn't know, a JavaRuntimeError for a header that isn't version 5.
/// Each enum is made in a step of its own, through `step`.
void create_macro_enums(DwarfProgram& program, edit::TypeMaker& maker, bool include_command_line,
                        const std::function<void(const std::function<Result<void>()>&)>& step);

}  // namespace geryon::analysis::dwarf
