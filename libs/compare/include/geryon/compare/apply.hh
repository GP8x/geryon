#pragma once

// Comparison: what Apply writes, from one side of a comparison to the other, as
// ChangeSet items for the side applied to. Ghidra's own applies: the function's name, its
// signature with skeleton types or with its types whole (FunctionUtility), a matched variable's
// name or type (HighFunctionDBUtil.updateDBVariable), a global's name (RenameLabelCmd), and the
// name or signature of the functions a matched call calls. Geryon's besides: the comments at
// matched instructions, the labels inside the function at matched instructions, the tags, and
// every matched variable's name and type at once.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {
struct DecodedFunction;
struct CToken;
struct HighType;
}  // namespace geryon::decomp
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct AddressSpace;
struct Function;
}

namespace geryon::compare {

/// One side of an apply: a function of a program, and its decompile for the variable applies.
struct ApplySide {
  const listing::ListingModel* model = nullptr;
  const program::Function* function = nullptr;
  const decomp::DecodedFunction* decoded = nullptr;
  /// What the host calls the program, for the items' `from`; empty where both sides are of the
  /// program applied to.
  std::string name;
};

/// function_apply of the other function's name (applyNameAndNamespace).
[[nodiscard]] changeset::Item apply_name(const ApplySide& to, const ApplySide& from);
/// function_apply of its signature: with skeleton types (Apply Signature) or with its types whole
/// (Apply Signature and Data Types).
[[nodiscard]] changeset::Item apply_signature(const ApplySide& to, const ApplySide& from, bool skeleton);

/// What a variable token of the C stands for (ClangVariableToken.getHighSymbol): a local or
/// parameter by its symbol, or a global by its address.
struct VariableRef {
  std::uint64_t symbol = 0;
  std::optional<program::Address> global;
  std::string name;
  const decomp::HighType* type = nullptr;
  /// A global where a function is (HighFunctionShellSymbol, not a HighCodeSymbol).
  bool function_shell = false;
  /// A global of the program's own symbol: the type HighCodeSymbol gives it (CodeSymbol.getObject's
  /// data there, whole at its start or the primitive inside it, else undefined), as a path; empty
  /// where it's the decompile's type (`type`).
  std::string data_type;
  [[nodiscard]] bool is_global() const { return global.has_value(); }
};
/// None for a token that isn't a variable's, or one the decompile has no symbol for. A global's
/// address is where its variable is in memory (the token's own varnode may be a register it was
/// read into), or a PTRSUB's offset (getSpacebaseReferenceAddress) where the decompile maps a
/// global there; its name is the HighSymbol's, as GlobalSymbolMap makes it: the program's symbol
/// the decompile refers to (`model`'s), or for an id of the decompiler's own making (an external
/// reference's) the address's dynamic name, whatever its label.
[[nodiscard]] std::optional<VariableRef> variable_at(const decomp::DecodedFunction& decoded, const decomp::CToken& token, const listing::ListingModel& model);

enum class VariableApply { Name, Type, SkeletonType };
/// Whether Ghidra offers the apply for the pair: a name between two locals or two globals, a type
/// between any two.
[[nodiscard]] bool can_apply(const VariableRef& to, const VariableRef& from, VariableApply what);
/// high_apply of the other variable's name or type to this one.
[[nodiscard]] Result<changeset::Item> apply_variable(const ApplySide& to, const ApplySide& from, const VariableRef& at, const VariableRef& other, VariableApply what);

/// The function a call token calls (AbstractMatchedCalleeTokensAction.getFuncFromToken): its
/// target, a thunk followed to what it thunks; none for no function or an external one.
[[nodiscard]] const program::Function* callee_at(const listing::ListingModel& model, const decomp::DecodedFunction& decoded, const decomp::CToken& token);

/// Geryon's own. The comments of these kinds (0 EOL, 1 PRE, 2 POST, 3 PLATE, 4 REPEATABLE) at the
/// other side's matched instructions, where they differ; with `keep_existing`, none over one this
/// side has.
/// `from_to` maps the other side's instructions to this side's (a correlation's a_to_b or b_to_a).
[[nodiscard]] std::vector<changeset::Item> apply_comments(const ApplySide& to, const ApplySide& from, const std::map<program::Address, program::Address>& from_to,
                                                          const std::vector<int>& kinds, bool keep_existing);
/// The other side's labels at its matched instructions inside the function (not the function's
/// own name), each to the same place here and the same namespace (the function's for one of the
/// function's), where there's none of that name.
[[nodiscard]] std::vector<changeset::Item> apply_labels(const ApplySide& to, const ApplySide& from, const std::map<program::Address, program::Address>& from_to);
/// The other function's tags this one hasn't.
[[nodiscard]] std::vector<changeset::Item> apply_tags(const ApplySide& to, const ApplySide& from);
/// Every variable Pinning matched, local or parameter on both sides, whose name or type differs:
/// each a high_apply of both (`skeleton`: the types as skeletons). `from_to` maps the other
/// side's varnodes to this side's, by the trees' indices. `locked_only` takes just the other
/// side's names and types its database holds (the decompile's name and type locks), as Port
/// does, not the decompiler's own (uVar1, undefined8) nor one of the made-up forms (local_10,
/// param_1), and each name for one variable alone.
[[nodiscard]] std::vector<changeset::Item> apply_all_variables(const ApplySide& to, const ApplySide& from, const std::map<int, int>& from_to, bool skeleton,
                                                               bool locked_only = false);

}  // namespace geryon::compare
