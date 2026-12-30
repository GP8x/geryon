#pragma once

#include <map>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/instructions.hh"

namespace geryon::program {

class Program;
class ProgramContext;

/// What the bytes are as instructions where none is stored, for the decompiler
/// (DecompileCallback.pseudoDisassemble): a block at a time, so that context carries from each
/// instruction to the next, and what one block leaves waiting reaches the next.
class PseudoDisassembler {
 public:
  PseudoDisassembler(const Program& program, InstructionReader& reader, const ProgramContext& context);

  struct Instruction {
    std::vector<lang::PcodeOpData> ops;
    int fall_offset = 0;
    int length = 0;
  };
  /// The instruction at `a`, in a function starting at `entry`.
  [[nodiscard]] Result<Instruction> at(Address a, Address entry);
  /// resetDecompiler: the next function starts afresh.
  void reset();

  /// One instruction of a block, as analysis wants it.
  struct Entry {
    std::vector<std::uint32_t> context;
    int fall_offset = 0;
    int length = 0;
    std::optional<InstructionReader::Parsed> parsed;  ///< with disassemble_block
    int delay_depth = 0;                              ///< getDelaySlotDepth
  };
  /// pseudoDisassembleBlock(addr, entryContext, limit): up to `limit` instructions from `start`,
  /// what's left at its default reading as `entry` says.
  void disassemble_block(Address start, const std::optional<ContextValue>& entry, int limit);
  /// What the last block holds at `a`.
  [[nodiscard]] const Entry* instruction_at(Address a) const;
  /// getInstructionConflict: where the last block ran into trouble.
  [[nodiscard]] const std::optional<Address>& conflict() const { return conflict_; }
  void set_repeat_limit(int limit) { repeats_.set_limit(limit); }
  [[nodiscard]] ContextFlow& flow() { return flow_; }

 private:
  void seed_with(Address start, const std::optional<ContextValue>& at_entry);
  void seed(Address start, Address entry);
  void block(Address start);

  const Program& program_;
  InstructionReader& reader_;
  ContextFlow flow_;
  const bool has_context_;
  std::map<Address, Entry> block_;                 ///< lastPseudoInstructionBlock
  /// DisassemblerProgramContext's temporary map: what each instruction read was read with, over
  /// its bytes (from its first, to its last), a later one's over an earlier's.
  struct Held {
    Address last;
    ContextValue value;
  };
  std::map<Address, Held> temporary_;
  void hold(Address first, Address last, const ContextValue& value);
  [[nodiscard]] const ContextValue* held(Address a) const;
  int limit_ = 64;
  bool keep_ = false;  ///< keep what's parsed, for what looks at it
  std::optional<Address> conflict_;
  RepeatedBytes repeats_;
};

}  // namespace geryon::program
