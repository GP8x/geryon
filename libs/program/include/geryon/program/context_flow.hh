#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <vector>

#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"

namespace geryon::program {

class Program;
class ProgramContext;
struct Register;

/// A context value: which bits are set and to what, over the context register's bytes.
struct ContextValue {
  std::vector<std::uint8_t> mask, value;

  [[nodiscard]] bool has_any() const;
  /// combineValues: `over`'s bits replace these.
  [[nodiscard]] ContextValue under(const ContextValue& over) const;
  friend bool operator==(const ContextValue&, const ContextValue&) = default;
};

/// A value for one register inside the context register `base`.
[[nodiscard]] ContextValue context_value(const Register& reg, const Register& base, std::uint64_t value);

/// Context bytes, as the translator takes them.
[[nodiscard]] std::vector<std::uint32_t> context_words(const std::vector<std::uint8_t>& be);

/// DisassemblerContextImpl: the context register as it's carried along a flow, with what
/// instructions have set for the addresses ahead of it.
class ContextFlow {
 public:
  /// `reg` is the context register, or null for a language with none. `context` must outlive this.
  ContextFlow(const Program& program, const Register* reg, const ProgramContext& context);

  [[nodiscard]] ContextValue default_value(Address a) const;
  [[nodiscard]] std::optional<ContextValue> stored_value(Address a) const;
  /// getRegisterValue: the stored value when it sets every bit, else the default with it over.
  [[nodiscard]] std::optional<ContextValue> value(Address a) const;
  [[nodiscard]] ContextValue flow_part(const ContextValue& value) const;
  [[nodiscard]] ContextValue non_flow_part(const ContextValue& value) const;
  [[nodiscard]] const std::vector<std::uint8_t>& flow_mask() const { return flow_mask_; }

  /// getNextContextInFlow: what goes on into an address, with what's waiting for it, what's
  /// stored there and the defaults underneath.
  void flow_to(Address a, bool start);
  /// getFlowContextValue: what the context would be at `dest`, flowed from where it is now, without
  /// going there: what's waiting for it over this context's flowing part, over what's stored there
  /// (its non-flowing part alone for a fall-through), over the defaults.
  [[nodiscard]] ContextValue flow_value(Address dest, bool fall_through) const;
  /// copyToFutureFlowState: a flow takes the context with it. The first to get there wins over
  /// what's stored, and those after it lose to it.
  void copy_to_future(Address to);
  void set_future(Address to, const ContextValue& value, bool wins);
  /// applyCommits: the context an instruction sets, at where it says.
  void apply_commits(std::span<const lang::DecodedInstruction::ContextCommit> commits, Address at);

  [[nodiscard]] const ContextValue& current() const { return current_; }
  /// The context register, if there's one.
  [[nodiscard]] const Register* context_register() const { return reg_; }
  void set_current(ContextValue value) { current_ = std::move(value); }
  [[nodiscard]] std::vector<std::uint32_t> words() const;
  /// What's waiting for an address.
  [[nodiscard]] const ContextValue* future(Address a) const;
  /// All that's waiting, for a Disassembler that goes on from one start to another.
  [[nodiscard]] std::map<Address, ContextValue>& futures() { return future_; }
  /// DisassemblerProgramContext's temporary map: what an instruction was parsed with, which stands
  /// as stored for any other flow to it until the instructions go in.
  void hold(Address first, Address last, const ContextValue& value);
  void clear_held() { held_.clear(); }
  /// resetDisassemblerContext.
  void reset();

 private:
  [[nodiscard]] ContextValue empty() const;
  [[nodiscard]] const ContextValue* held(Address a) const;
  /// getDisassemblyContext: the specs' defaults, Processor Options' over them, what's stored over both.
  [[nodiscard]] ContextValue disassembly_context(Address a, const ContextValue& defaults) const;

  const Program* program_;
  const Register* reg_;
  const ProgramContext* context_;
  std::vector<std::uint8_t> flow_mask_;     ///< getFlowValue keeps these: all but the non-flowing bits
  std::vector<std::uint8_t> flowing_mask_;  ///< getNonFlowValue clears these
  ContextValue current_;
  std::map<Address, ContextValue> future_;
  struct Held {
    std::uint64_t last = 0;
    ContextValue value;
  };
  std::map<Address, Held> held_;
};

/// isBlockTerminationOK: whether a block of instructions can end after this one. Languages with
/// packets (ParallelInstructionLanguageHelper, of which Hexagon's is the only one) go on to the
/// packet's end.
[[nodiscard]] bool block_can_end(const Program& program, std::span<const std::byte> instruction);

/// RepeatInstructionByteTracker: runs of instructions made of one byte value are data.
class RepeatedBytes {
 public:
  void reset() { count_ = 0; }
  /// setRepeatPatternLimit: 0 or less for none.
  void set_limit(int limit) { limit_ = limit; }
  /// exceedsRepeatBytePattern.
  [[nodiscard]] bool exceeded(std::span<const std::byte> instruction);

 private:
  int limit_ = 16;  // Disassembler.MAX_REPEAT_PATTERN_LENGTH
  int count_ = 0;
  std::byte value_{};
};

}  // namespace geryon::program
