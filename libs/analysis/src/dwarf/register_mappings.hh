#pragma once

// DWARFRegisterMappings and DWARFRegisterMappingsManager: a language's DWARF register numbers as
// its <language>'s DWARF.register.mapping.file (an .ldefs external name) maps them.

#include <map>
#include <optional>

#include "geryon/base/error.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::dwarf {

struct RegisterMappings {
  std::map<int, const program::Register*> registers;  ///< by DWARF register number
  std::optional<int> call_frame_cfa;                  ///< <call_frame_cfa value=>, a static CFA
  int stack_pointer = -1;                             ///< the DWARF number marked stackpointer
  const program::Register* stack_frame_register = nullptr;
  int stack_frame_offset = 0;
  bool use_formal_parameter_storage = false;

  [[nodiscard]] const program::Register* ghidra(int dwarf) const;
  /// getStackRegister.
  [[nodiscard]] const program::Register* stack_register() const { return stack_pointer != -1 ? ghidra(stack_pointer) : nullptr; }
};

/// DWARFRegisterMappingsManager.hasDWARFRegisterMapping.
[[nodiscard]] bool has_register_mappings(const program::Program& program);
/// readMappingForLang: the mapping file's registers, with Java's messages for one it can't take.
[[nodiscard]] Result<RegisterMappings> read_register_mappings(const program::Program& program);

}  // namespace geryon::analysis::dwarf
