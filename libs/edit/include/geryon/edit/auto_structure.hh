#pragma once

// Auto Create and Auto Fill Structure: Ghidra 12.2's FillOutStructureHelper,
// NoisyStructureBuilder, MetaDataType and FillOutStructureCmd. A pointer variable's uses are traced
// through the decompiler's p-code to the offsets it's read and written at, and a structure is made
// (or the one it points to extended) with a field at each, typed as the decompiler typed it.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/edit/types.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {
struct DecodedFunction;
struct HighTree;
}  // namespace geryon::decomp
namespace geryon::program {
class FunctionManager;
struct Function;
}  // namespace geryon::program

namespace geryon::edit {

class Editor;

/// What Ghidra fixes: its values to start with.
struct AutoStructureOptions {
  int call_depth = 1;            ///< FillOutStructureHelper.maxCallDepth
  std::int64_t cut_off = 0x1000; ///< sanityCheck: past this, past the structure's size, no field
  std::string category = "/auto_structs";
  std::string name = "astruct";  ///< the base of getUniqueName
  bool class_for_this = true;    ///< createClassIfNeeded
};

/// The variable traced: a high variable of a decoded function, as splitOutMergeGroup isolates it
/// at the varnode a decompiler token is on.
struct TracedVariable {
  int high = -1;  ///< the variable, by index
  int representative = -1;
  std::vector<int> instances;
};

/// HighFunction.splitOutMergeGroup(var, vn) without the symbols: the instances in `varnode`'s
/// merge group, its representative kept where it's of that group. Fails as Java does for one
/// speculatively merged that isn't a local.
[[nodiscard]] Result<TracedVariable> variable_at_varnode(const decomp::HighTree& tree, int varnode);
/// FillOutStructureHelper.computeHighVariable: the mapped symbol at a storage address (first used
/// before the entry, anywhere, or at the entry; then the same of the local map) and its variable.
[[nodiscard]] std::optional<TracedVariable> variable_at_storage(const decomp::DecodedFunction& high, program::Address storage, program::Address entry);

/// A decompile of another function, to follow the pointer into a call.
using DecompileFor = std::function<Result<decomp::DecodedFunction>(const program::Function&)>;

/// processStructure up to building it: the fields NoisyStructureBuilder settled on.
struct StructurePlan {
  std::int64_t existing = 0;  ///< the structure extended (getStructureForExtending), 0 for a new one
  std::int64_t size = 0;
  struct Field {
    std::int64_t offset = 0;
    TypeSpec type;
  };
  std::vector<Field> fields;  ///< by offset
  struct Access {
    std::int64_t offset = 0;
    std::uint32_t op = 0;  ///< the LOAD's or STORE's uniq, in the root function only
    bool root = true;
  };
  std::vector<Access> loads, stores;  ///< getLoadPcodeOps, getStorePcodeOps
  int decompiled = 0;  ///< callees decompiled
  /// Every load, store and reference traced, in the function and the callees followed, as the
  /// editor's evidence shows them.
  std::vector<TypeAccess> accesses;
};

/// FillOutStructureHelper.processStructure(var, function, false, …): none when it finds nothing
/// (size 0) or a size out of range. `decompile` follows calls (none: not followed).
[[nodiscard]] Result<std::optional<StructurePlan>> plan_structure(Editor& ed, const program::FunctionManager& functions, const program::Function& function,
                                                                  const decomp::DecodedFunction& high, const TracedVariable& var, const DecompileFor& decompile,
                                                                  const AutoStructureOptions& options);

/// processStructure(var, function, createNewStructure, …) traced whatever comes of it, as the class
/// recovery reads it: the loads and stores getLoadPcodeOps and getStorePcodeOps give
/// afterwards even where no structure would be made (`size` 0 or out of range, `fields` empty),
/// and with `create_new` an existing structure the variable points to isn't extended
/// (createNewStructure true).
[[nodiscard]] Result<StructurePlan> trace_structure(Editor& ed, const program::FunctionManager& functions, const program::Function& function,
                                                   const decomp::DecodedFunction& high, const TracedVariable& var, const DecompileFor& decompile,
                                                   const AutoStructureOptions& options, bool create_new);

/// FillOutStructureCmd's rest, inside the caller's step: a `void *this` given a class
/// (createUniqueClassNamespaceAndStructure) when the options say, else a new structure of a
/// unique name, or the existing one grown; the fields placed (replaceAtOffset, keeping a field's
/// name and comment); its pointer resolved; and the variable retyped to it unless it's `this`
/// (updateDBVariable at `varnode`, the token's use, -1 for none).
struct AppliedStructure {
  std::int64_t structure = 0;
  std::int64_t pointer = 0;
  bool retyped = false;
  std::string commit_error;  ///< why the variable wasn't retyped (Ghidra logs it and goes on)
  bool made_class = false;
};
/// `function_name` is Function.getName (FUN_… for a default name), which RenameLabelCmd keeps.
[[nodiscard]] Result<AppliedStructure> apply_structure(Editor& ed, const program::Function& function, const std::string& function_name,
                                                       const decomp::DecodedFunction& high, const TracedVariable& var, int varnode, const StructurePlan& plan,
                                                       const AutoStructureOptions& options);

/// DecompilerUtils.isThisParameter: a parameter whose slot is the function's auto `this`.
[[nodiscard]] bool is_this_parameter(const decomp::DecodedFunction& high, const TracedVariable& var);
/// CreateStructureVariableAction.adjustCreateStructureMenuText for a variable of `type`.
[[nodiscard]] std::string auto_structure_title(Editor& ed, const TypeSpec& type, bool is_this);
/// FillOutStructureHelper.getStructureForExtending: the structure a pointer (to a typedef of one,
/// through a typedef of a pointer) points to; 0 for another type.
[[nodiscard]] std::int64_t structure_for_extending(Editor& ed, const TypeSpec& type);

}  // namespace geryon::edit
