#pragma once

#include <functional>
#include <optional>
#include <vector>

#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/pseudo_disassembler.hh"

namespace geryon::analysis {

/// The context a look at some code starts in (PseudoDisassemblerContext).
class PseudoContext {
 public:
  explicit PseudoContext(const listing::ListingModel& model);
  /// setValue, for the register's bits at `at`.
  void set_value(const program::Register& reg, program::Address at, std::uint64_t value);
  void set_future(program::Address at, const program::ContextValue& value) { flow_.set_future(at, value, true); }
  [[nodiscard]] program::ContextFlow& flow() { return flow_; }

 private:
  program::ContextFlow flow_;
};

/// PseudoDisassembler: what the bytes would be as instructions, without laying any down.
class PseudoDisassembler {
 public:
  using Instruction = program::PseudoDisassembler::Entry;
  /// What's asked along the way through followSubFlows (PseudoFlowProcessor). `process` is given
  /// none where there's no instruction; false stops it.
  struct FlowProcessor {
    std::function<bool(const Instruction*)> process;
    std::function<bool(const Instruction&)> follow_flows;
  };

  explicit PseudoDisassembler(listing::ListingModel& model);

  void set_max_instructions(int count) { max_instructions_ = count; }
  void set_respect_execute(bool respect) { respect_execute_ = respect; }
  [[nodiscard]] int last_check_count() const { return last_check_count_; }

  /// One instruction, read afresh, or none where the bytes aren't one.
  [[nodiscard]] const Instruction* disassemble(program::Address at);
  [[nodiscard]] const Instruction* disassemble(program::Address at, PseudoContext& context);
  [[nodiscard]] bool is_valid_subroutine(program::Address entry, bool allow_existing = false, bool must_terminate = true);
  [[nodiscard]] bool is_valid_code(program::Address entry) { return is_valid_subroutine(entry, true, false); }
  [[nodiscard]] bool check_valid_subroutine(program::Address entry, PseudoContext& context, bool allow_existing, bool must_terminate,
                                            bool contiguous = false);
  [[nodiscard]] program::AddressSet follow_sub_flows(program::Address entry, int max_instructions, const FlowProcessor& processor);
  [[nodiscard]] program::AddressSet follow_sub_flows(program::Address entry, PseudoContext& context, int max_instructions,
                                                     const FlowProcessor& processor);

  /// What a low bit of an address says of the code there, where a language has that: the address
  /// without it (getNormalizedDisassemblyAddress).
  [[nodiscard]] static program::Address normalized(const program::Program& program, program::Address at);
  [[nodiscard]] static bool has_low_bit_mode(const program::Program& program);
  /// setTargetContextForDisassembly: `context` takes the mode, and the address loses the bit.
  [[nodiscard]] static program::Address set_target_context(const program::Program& program, PseudoContext& context, program::Address at);

 private:
  /// pseudoDisassemble, which throws where this gives none.
  [[nodiscard]] const Instruction* read(program::Address at, const std::optional<program::ContextValue>& entry, int limit, bool force);
  [[nodiscard]] std::optional<program::ContextValue> start_context(program::Address at, PseudoContext& context);
  [[nodiscard]] bool non_returning(const Instruction& instruction, const program::FlowTypeInfo& flow);
  [[nodiscard]] bool really_returns(const Instruction& instruction);
  [[nodiscard]] bool check_body(program::Address entry, const program::AddressSet& body, const program::AddressSet& starts, bool allow_existing,
                                bool called_valid);
  [[nodiscard]] bool any_referenced(const program::AddressSet& set, program::Address entry, bool only_entry_allowed) const;

  listing::ListingModel& model_;
  const program::Program& program_;
  program::InstructionReader& reader_;
  program::PseudoDisassembler dis_;
  program::AddressSet execute_;
  int max_instructions_ = 4000;
  bool respect_execute_ = false;
  bool have_block_ = false;
  int last_check_count_ = 0;
  int pointer_size_ = 4;
};

/// Memory.getExecuteSet and getLoadedAndInitializedAddressSet.
[[nodiscard]] program::AddressSet execute_set(const program::Program& program);

}  // namespace geryon::analysis
