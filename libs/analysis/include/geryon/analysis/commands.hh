#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/program/context_flow.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/functions.hh"

namespace geryon::analysis {

/// Disassembler.disassemble(set, restricted, follow): each undefined start in turn. What it made.
/// `options.future`, if given, is the context a Disassembler kept between calls carries.
[[nodiscard]] Result<program::AddressSet> disassemble(Manager& manager, const program::AddressSet& starts, const edit::DisassembleOptions& options = {});

/// DisassembleCommand: what the manager's disassemble() schedules.
class DisassembleCommand final : public Command {
 public:
  DisassembleCommand(program::AddressSet starts, std::optional<program::AddressSet> restricted, bool follow, bool default_repeats = false);
  [[nodiscard]] std::string_view name() const override { return "Disassemble"; }
  [[nodiscard]] Result<void> apply(Manager& manager) override;
  /// setInitialContext(getTargetContextRegisterValueForDisassembly(start)): the mode of an odd start.
  void set_low_bit_mode(bool on) { low_bit_mode_ = on; }
  /// getDisassembledAddressSet.
  [[nodiscard]] const program::AddressSet& disassembled() const { return disassembled_; }
  /// setSeedContext: each start begins with what this context flows to it
  /// (getFlowContextValue), over what's stored there. It must outlive apply().
  void set_seed(const program::ContextFlow* seed) { seed_ = seed; }

 private:
  [[nodiscard]] Result<program::AddressSet> seeds(Manager& manager, const program::AddressSet& set);

  const program::ContextFlow* seed_ = nullptr;
  program::AddressSet starts_;
  std::optional<program::AddressSet> restricted_;
  bool follow_ = true, default_repeats_ = false, low_bit_mode_ = false;
  program::AddressSet disassembled_;
};

/// CreateFunctionCmd, for what's called or found: functions at `entries`, named by what's there.
class CreateFunctionCommand final : public Command {
 public:
  explicit CreateFunctionCommand(program::AddressSet entries, bool find_entry = false, bool recreate = false)
      : entries_(std::move(entries)), find_entry_(find_entry), recreate_(recreate) {}
  [[nodiscard]] std::string_view name() const override { return "Create Function"; }
  [[nodiscard]] Result<void> apply(Manager& manager) override;

 private:
  program::AddressSet entries_;
  bool find_entry_ = false, recreate_ = false;
};

/// One function, as CreateFunctionCmd.createFunction makes it. False if it couldn't.
[[nodiscard]] Result<bool> create_function(Manager& manager, program::Address entry, bool find_entry = false, bool recreate = false);
/// CreateThunkFunctionCmd(entry, false): the function there becomes a thunk of where it ends up,
/// whatever it does on the way.
[[nodiscard]] Result<void> create_thunk(Manager& manager, program::Address entry);
/// A person's Create Function, as a part of the step they're in. A thunk of something computed
/// gets its reference in the same step. The model has to show what's there before the step.
[[nodiscard]] Result<std::int64_t> create_function_in_step(edit::Editor& editor, listing::ListingModel& model, program::Address entry);
/// CreateFunctionCmd.fixupFunctionBody of the function at `entry`, inside the caller's step.
[[nodiscard]] Result<bool> fixup_function_body_in_step(edit::Editor& editor, listing::ListingModel& model, program::Address entry);
/// CreateFunctionCmd.resolveThunk's first look, as a part of the step it's in: a thunk target
/// only a flow of constants gives is worked out, and what that flow references placed, before a
/// function with its body given is made there.
[[nodiscard]] Result<void> prepare_thunk_in_step(edit::Editor& editor, listing::ListingModel& model, program::Address entry);
/// FunctionPurgeAnalysisCmd over the functions at these entries (x86 of 32 bits or less only), and
/// NewFunctionStackAnalysisCmd (local stack variables and stack references; `force` analyzes again a
/// function whose stack variables have references).
[[nodiscard]] Result<void> function_purge_command(Manager& manager, const program::AddressSet& entries);
[[nodiscard]] Result<void> function_stack_command(Manager& manager, const program::AddressSet& entries, bool force);
/// CreateFunctionCmd.getFunctionBody: the code it flows through, stopping at other functions
/// (getFunctionBody(program, entry, monitor)) or, with `include_other_functions`, into them too
/// (getFunctionBody(program, entry) and getFunctionBody(monitor, program, entry)).
[[nodiscard]] program::AddressSet function_body(Manager& manager, program::Address entry, bool include_other_functions = false);
/// CreateFunctionCmd.fixupFunctionBody. True if the body changed, or it became a thunk.
[[nodiscard]] Result<bool> fixup_function_body(Manager& manager, const program::Function* function);

/// ClearFlowAndRepairCmd: what flows from `starts` goes, unless it's in `protect`, and the flows
/// into what's gone are followed again.
[[nodiscard]] Result<void> clear_flow_and_repair(Manager& manager, program::AddressSet starts, program::AddressSet protect, bool clear_data, bool clear_labels, bool repair);
/// ClearFlowAndRepairCmd.clearBadBookmarks.
[[nodiscard]] Result<void> clear_bad_bookmarks(Manager& manager, const program::AddressSet& set);

/// DemanglerCmd.applyTo with new DemanglerOptions(): `name` less an "@address" suffix offered to the
/// demanglers in ClassSearcher's order (GNU, Microsoft, Rust; Swift's isn't native), each that can
/// demangle the program; the first that makes something of it applies it at `at`, as one step.
struct DemangleOutcome {
  bool ok = true;                     ///< applyTo's result: false where a demangler failed
  std::optional<std::string> result;  ///< getResult: the demangled signature, where applied
  std::string status;                 ///< getStatusMsg: what went wrong, or "Invalid mangled name"
};
[[nodiscard]] Result<DemangleOutcome> demangle_at(Manager& manager, program::Address at, std::string_view name);

/// CallDepthChangeInfo: how far the stack pointer's moved at each instruction of a function that
/// it's been followed to. Changes nothing.
[[nodiscard]] std::map<program::Address, int> stack_depths(listing::ListingModel& model, const program::Function& function, const std::filesystem::path& install);

/// What the overwrite policy protects from a run it can't watch, Ghidra's: names and
/// signatures as they stood.
struct ProtectedItems {
  struct Name {
    program::Address address;
    std::string path;
    int source = 0;
  };
  struct Signature {
    program::Address entry;
    std::string text;
    int source = 0;
  };
  std::vector<Name> names;
  std::vector<Signature> signatures;
};
[[nodiscard]] ProtectedItems protected_items(listing::ListingModel& model, edit::Editor& editor, const edit::OverwriteRow& row);
/// Puts back what's changed since, and says what it put back. For inside a step.
[[nodiscard]] Result<std::vector<edit::Overwritten>> restore_protected(listing::ListingModel& model, edit::Editor& editor, const ProtectedItems& items);

/// DataUtilities.createData of an undefined `size` bytes, over nothing that's more than that.
[[nodiscard]] Result<void> create_undefined_data(Manager& manager, program::Address at, int size, bool plain = false);

/// AutoAnalysisManager.disassemble and createFunction, at the priority things stand at.
/// PseudoDisassembler.setTargetContextForDisassembly(program, at): an odd address where the low
/// bit says the mode goes in as context. Where the code starts.
[[nodiscard]] Result<program::Address> set_target_context(Manager& manager, program::Address at);

void schedule_disassembly(Manager& manager, const program::AddressSet& starts);
void schedule_disassembly(Manager& manager, const program::AddressSet& starts, int priority);
void schedule_function(Manager& manager, const program::AddressSet& entries, bool find_starts);
void schedule_function(Manager& manager, const program::AddressSet& entries, bool find_starts, int priority);

/// Where ApplyFunctionDataTypesCmd finds function definitions: a manager's category, those below
/// it too ("/" for all of it).
struct DefinitionSource {
  const program::DataTypeManager* types = nullptr;
  std::string category = "/";
};
/// ApplyFunctionDataTypesCmd's settings: the Data Types panel's Apply Function Data Types by
/// default (every symbol, USER_DEFINED, always replacing, with bookmarks).
struct ApplyFunctionTypes {
  /// The addresses whose functions and labels take definitions; none: every symbol, the external
  /// ones twice (getSymbolIterator, then getExternalSymbols).
  std::optional<program::AddressSet> set;
  int source = -1;             ///< a SourceType storage id; -1: USER_DEFINED
  bool always_replace = true;  ///< false: only where every part of the signature is less trusted
  bool bookmarks = true;       ///< "Multiple Function Signatures" where a name has more than one
  std::string step = "Apply Function Data Types";  ///< what each change is named
};
/// ApplyFunctionDataTypesCmd: each function definition (by name; one defined differently in
/// different places is none) applied to the functions and labels of its name, or "thunk" and it,
/// or either with an underscore before; a label where code could start becomes a function first.
[[nodiscard]] Result<void> apply_function_data_types(Manager& manager, const std::vector<DefinitionSource>& from, const ApplyFunctionTypes& options);

}  // namespace geryon::analysis
