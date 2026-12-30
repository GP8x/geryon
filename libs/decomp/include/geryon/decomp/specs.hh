#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"

namespace geryon::lang {
class SleighDisassembler;
}
namespace geryon::program {
class DataTypeManager;
class Program;
}  // namespace geryon::program

namespace geryon::decomp {

/// The size of a type the decompiler names that isn't one of the core types, which keep one name
/// for each size: PcodeDataTypeManager.findBaseType finds it among the built-ins, sized for no
/// program in particular. Nothing for a core type.
[[nodiscard]] std::optional<int> built_in_length(const compat::DataOrganization& org, std::string_view name);

/// The four documents registerProgram sends (DecompInterface.initializeProcess).
struct Specs {
  std::string pspec, cspec, tspec, core_types;
};
[[nodiscard]] Result<Specs> program_specs(const program::Program& program, const program::DataTypeManager& types,
                                          const lang::SleighDisassembler& sleigh);

/// Whether the program's decompiler output language is Java (ProgramCompilerSpec's option).
[[nodiscard]] bool java_output(const program::Program& program);
/// A built-in's name when that's the language (getDecompilerDisplayName).
[[nodiscard]] std::string_view java_type_name(std::string_view name);

/// The decompiler's id for a built-in type (PcodeDataTypeManager's): the one Ghidra's manager
/// gave it, for those the profile knows; the decompiler sorts alike types by these.
[[nodiscard]] std::uint64_t core_type_id(const compat::Profile& profile, std::string_view name);

}  // namespace geryon::decomp
