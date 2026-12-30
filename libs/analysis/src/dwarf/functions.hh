#pragma once

// DWARFFunctionImporter, DWARFFunction, DWARFVariable and the function fixups: the functions,
// their signatures and locals, global variables and labels the DIEs describe, applied to the
// program as Ghidra 12.2 applies them.

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "program.hh"
#include "types.hh"

namespace geryon::analysis {
class Manager;
}

namespace geryon::analysis::dwarf {

/// DWARFVariable: a parameter, the return, a local or a global, with where it's kept.
struct Variable {
  NamePtr name;
  edit::DataTypePtr type;
  std::int64_t lexical_offset = 0;  ///< where in the function it becomes valid
  bool output_parameter = false, external = false, is_this = false;
  std::optional<SourceInfo> source;
  std::vector<Varnode> storage;
  std::optional<Varnode> stack;  ///< any stack storage, kept last
  std::optional<std::string> comment;

  [[nodiscard]] bool stack_storage() const { return storage.empty() && stack.has_value(); }
  [[nodiscard]] bool ram_storage() const { return storage.size() == 1 && storage[0].is_address(); }
  [[nodiscard]] bool missing_storage() const { return storage.empty() && !stack; }
  [[nodiscard]] std::int64_t stack_offset() const { return static_cast<std::int64_t>(stack->offset); }
  void clear_storage() {
    storage.clear();
    stack.reset();
  }
};

/// DWARFFunction.CommitMode.
enum class CommitMode : std::uint8_t { Skip, Formal, Storage, NoParams };

/// DWARFFunction.
struct Function {
  const Aggregate* aggregate = nullptr;
  NamePtr name;
  std::int64_t ns = 0;  ///< the namespace's symbol id
  std::vector<fd::Range> body;
  program::Address address;
  std::optional<std::int64_t> id;  ///< the program's function
  std::optional<fd::Location> frame_base;
  std::optional<Varnode> frame_base_value;
  std::optional<std::string> convention;
  Variable retval;
  std::vector<Variable> params;
  bool varargs = false;
  std::vector<Variable> locals;
  bool local_var_errors = false;
  CommitMode commit = CommitMode::Storage;
  bool noreturn = false;
  std::optional<SourceInfo> source;
  bool external = false;

  [[nodiscard]] std::uint64_t entry_pc() const { return body.front().from; }
};

class FunctionImporter {
 public:
  FunctionImporter(DwarfProgram& program, TypeManager& types, Manager& manager);

  /// importFunctions: every subprogram, global variable and label, a step each.
  [[nodiscard]] Result<void> import();

 private:
  class Impl;
  DwarfProgram& prog_;
  TypeManager& types_;
  Manager& m_;
};

}  // namespace geryon::analysis::dwarf
