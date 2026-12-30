#pragma once

#include <memory>
#include <vector>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/functions.hh"

namespace geryon::analysis {

class ConstantAnalyzer;

/// ConstantPropagationContextEvaluator.
class ConstantEvaluator : public ContextEvaluator {
 public:
  struct Settings {
    bool trust_writable = true;
    std::int64_t min_store_load = 4, min_speculative = 1024, max_speculative = 256;
    bool create_data = false;  ///< "Create Data from pointer"
  };
  ConstantEvaluator(Manager& manager, Settings settings) : manager_(manager), settings_(settings) {}
  void attach(SymbolicPropagator& propagator) { propagator_ = &propagator; }
  [[nodiscard]] static Settings settings_of(const ConstantAnalyzer& analyzer);

  [[nodiscard]] Constant evaluate_constant(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, std::uint64_t constant, int size, const program::AddressSpace* space, const std::string& ref_type) override;
  /// The flow-type check most evaluators make of an unknown jump.
  bool evaluate_destination(VarnodeContext& context, const FlowInstruction& instruction) override;
  [[nodiscard]] bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, program::Address address, int size, const std::string& ref_type) override;
  [[nodiscard]] bool allow_access(VarnodeContext&, program::Address) override { return settings_.trust_writable; }
  [[nodiscard]] const program::AddressSet& destinations() const { return destinations_; }

 protected:
  Manager& manager_;
  Settings settings_;
  SymbolicPropagator* propagator_ = nullptr;
  program::AddressSet destinations_;  ///< destSet

 private:
  /// createFunctionApplySignature: what a function pointer points to disassembled, a function made
  /// there, and with the option, the pointer's signature applied.
  void create_function_apply_signature(program::Address address, std::int64_t definition);
};

/// ConstantPropagationAnalyzer.
class ConstantAnalyzer : public Analyzer {
 public:
  explicit ConstantAnalyzer(std::string processor);
  [[nodiscard]] bool can_analyze(const program::Program& program) const override;
  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet& set) override;
  void prepare(Manager& manager) override;
  [[nodiscard]] ConstantEvaluator::Settings evaluator_settings() const;

 protected:
  [[nodiscard]] virtual std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager);
  [[nodiscard]] virtual Result<program::AddressSet> flow_constants(Manager& manager, program::Address start, const program::AddressSet* flow_set, SymbolicPropagator& propagator, ConstantEvaluator& evaluator);
  /// RegisterValue set at `to`, if there's none there at `at`.
  [[nodiscard]] static Result<void> assume_register(Manager& manager, const program::Register& reg, program::Address at, program::Address to, std::uint64_t value);
  /// ConstantPropagationAnalyzer.canAnalyze's option defaults for the program, which Basic and
  /// the subclasses that call it take.
  void program_defaults(Manager& manager);

 private:
  void find_locations(Manager& manager, program::AddressSet& set, std::vector<program::Address>& locations);
  [[nodiscard]] Result<program::AddressSet> analyze_location(Manager& manager, program::Address start, const program::AddressSet* set);
  std::string processor_;
};

/// A Subroutine References to run the once.
[[nodiscard]] std::shared_ptr<Analyzer> subroutine_references();
void add_entry_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_no_return_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_function_start_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_constant_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_processor_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_mips_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_arm_ppc_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_hexagon_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_pic_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_device_tree_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
/// SymbolUtilities.getLabelOrFunctionSymbol: where the one global symbol of that name is.
[[nodiscard]] std::optional<program::Address> global_symbol(listing::ListingModel& model, std::string_view name);
void add_reference_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_stack_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_string_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_shared_return_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_x86_function_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_media_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_filler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_header_annotation_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_demangler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_decompiler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
/// What the analyzers that decompile open a pool with: the manager's options, no syntax tree unless
/// a function's setup asks for it, and nothing cached.
[[nodiscard]] decomp::DecompilerPool::Options analysis_pool_options(Manager& manager);
/// new UndefinedFunction(program, entry), as the decompiler's given it: its entry alone for a body,
/// with no stack purge or signature known.
[[nodiscard]] program::Function undefined_function(const listing::ListingModel& model, program::Address entry);
void add_windows_resource_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_call_fixup_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_dwarf_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_pdb_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_source_language_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_gcc_exception_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_rtti_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_teb_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_pe_exception_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_ebpf_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_jni_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_class_recovery_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_macho_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_apply_data_archives(std::vector<std::unique_ptr<Analyzer>>& out);
void add_mingw_relocation_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_propagate_external_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_variadic_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_external_symbol_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_aggressive_finder_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_function_id_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_golang_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_objc_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);
void add_rust_analyzers(std::vector<std::unique_ptr<Analyzer>>& out);

}  // namespace geryon::analysis
