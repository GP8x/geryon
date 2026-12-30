#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/pending_bytes.hh"

namespace geryon::db {
struct Changes;
struct Record;
}

namespace geryon::lang {
class SleighDisassembler;
struct PcodeOpData;
}

namespace geryon::program {

class Program;
struct Register;

/// Scalar: a value of some bit width, signed or not.
struct Scalar {
  int bits = 0;
  std::uint64_t value = 0;  ///< masked to `bits`
  bool is_signed = false;

  Scalar() = default;
  Scalar(int bit_length, std::uint64_t v, bool sign);
  [[nodiscard]] std::int64_t signed_value() const;
  [[nodiscard]] std::int64_t get() const { return is_signed ? signed_value() : static_cast<std::int64_t>(value); }
  /// Scalar.toString(): hex with "0x", negative signed values with "-0x".
  [[nodiscard]] std::string str() const;
};

/// One element of an operand's representation (Instruction.getDefaultOperandRepresentationList):
/// a character, a register, a scalar, an address, or text for a register Ghidra can't name.
struct OpObject {
  enum class Kind { Char, Register, Scalar, Address, Text };
  Kind kind = Kind::Char;
  char ch = 0;
  const Register* reg = nullptr;
  Scalar scalar;
  Address address;
  std::string text;

  [[nodiscard]] static OpObject of(char c);
  [[nodiscard]] static OpObject of(const Register* r);
  [[nodiscard]] static OpObject of(Scalar s);
  [[nodiscard]] static OpObject of(Address a);
  [[nodiscard]] static OpObject of(std::string t);
};

/// An instruction as the listing has it (InstructionDB over its SleighInstructionPrototype).
struct Instruction {
  Address address;
  int length = 0;        ///< getLength: the prototype's, or a length override
  int proto_length = 0;  ///< getParsedLength
  std::uint64_t shape = 0;  ///< which constructors it's made of: same prototype, same shape
  int flags = 0;
  std::string mnemonic;
  std::vector<std::vector<OpObject>> operands;
  std::vector<std::optional<std::string>> separators;  ///< operands.size() + 1
  /// The operands' own values (getRegister, getScalar, getAddress).
  std::vector<const Register*> op_register;
  std::vector<std::optional<Scalar>> op_scalar;
  std::vector<std::optional<Address>> op_address;
  /// INT_ADD inputs in each operand's own p-code: (space, offset, size) pairs.
  struct PcodeInput {
    const AddressSpace* space = nullptr;
    std::uint64_t offset = 0;
    int size = 0;
  };
  std::vector<std::vector<std::pair<PcodeInput, PcodeInput>>> op_adds;
  /// The unique varnodes each operand's own p-code writes: offset and size.
  std::vector<std::vector<std::pair<std::uint64_t, int>>> op_outputs;
  std::vector<bool> op_dynamic;  ///< OperandType.DYNAMIC: it's worked out from registers
  /// The INT_ADD and INT_SUB ops of each operand's own p-code, with where they put it.
  struct PcodeSum {
    bool subtract = false;
    PcodeInput in[2], out;
  };
  std::vector<std::vector<PcodeSum>> op_sums;

  std::string proto_flow = "FALL_THROUGH";  ///< the prototype's flow type
  bool proto_falls = true;  ///< InstructionPrototype.getFallThrough's test, which no crossbuild changes
  int delay_slot_bytes = 0;  ///< what the delay slot directive asks for (none: 0)
  bool in_delay_slot = false;

  [[nodiscard]] bool fallthrough_overridden() const { return (flags & 0x01) != 0; }
  /// getFlowType: the prototype's flow type, as the flow override modifies it.
  [[nodiscard]] std::string flow_type() const;
  /// FlowOverride ordinal: NONE, BRANCH, CALL, CALL_RETURN, RETURN.
  [[nodiscard]] int flow_override() const { return (flags & 0x0e) >> 1; }
  /// getDefaultOperandRepresentation.
  [[nodiscard]] std::string default_operand(std::size_t i) const;
  /// toString(): the mnemonic and the default operands with their separators.
  [[nodiscard]] std::string text() const;
};

/// FlowType's properties by name (RefType's flow types).
struct FlowTypeInfo {
  bool fall = false, jump = false, call = false, terminal = false, conditional = false, computed = false;
};
[[nodiscard]] FlowTypeInfo flow_type_info(std::string_view name);
/// RefType.isData, isRead and isWrite, by the type's name.
[[nodiscard]] bool is_data_ref_type(std::string_view name);
[[nodiscard]] bool is_read_ref_type(std::string_view name);
[[nodiscard]] bool is_write_ref_type(std::string_view name);
/// RefType.isFlow and isIndirect.
[[nodiscard]] bool is_flow_ref_type(std::string_view name);
[[nodiscard]] bool is_indirect_ref_type(std::string_view name);
/// FlowOverride.getModifiedFlowType; `flow_override` is the FlowOverride ordinal.
[[nodiscard]] std::string modified_flow_type(const std::string& flow, int flow_override);
/// FlowOverride's names, by ordinal: NONE, BRANCH, CALL, CALL_RETURN, RETURN.
[[nodiscard]] std::string_view flow_override_name(int flow_override);

/// The program's instructions (CodeManager's Instructions, Prototypes and ContextTable),
/// each re-parsed by Sleigh as Ghidra does.
class InstructionReader {
 public:
  ~InstructionReader();
  InstructionReader(InstructionReader&&) noexcept;
  InstructionReader& operator=(InstructionReader&&) noexcept;

  [[nodiscard]] static Result<InstructionReader> open(const Program& program);
  /// A reader of `owner`'s instructions: their tables are `owner`'s, which only it changes (its
  /// apply()), and this one keeps its own translator and what it parses. Its apply() forgets what
  /// the changes touch; `owner` must have taken them in first. For readers on other threads (the
  /// decompiler's), which would otherwise each read the whole program again.
  [[nodiscard]] static Result<InstructionReader> sharing(const InstructionReader& owner);

  struct Stored {
    Address address;
    int prototype = 0;
    int flags = 0;
  };
  /// By address. What's here stays where it is as others come and go.
  [[nodiscard]] const std::map<Address, Stored>& all() const { return tables_->stored; }
  /// The instruction starting at `a`, if there's one.
  [[nodiscard]] const Stored* find(Address a) const;
  /// The program's database changed by these records: takes in what's new.
  void apply(const db::Changes& changes);
  /// The language's instruction alignment.
  [[nodiscard]] int alignment() const;
  /// The instruction, or an error naming why its prototype doesn't parse.
  [[nodiscard]] Result<Instruction> get(const Stored& s);
  /// The same without the copy.
  [[nodiscard]] Result<std::shared_ptr<const Instruction>> view(const Stored& s);
  /// What the disassembler has just parsed, for when it's stored with this prototype: it'd
  /// only be parsed again.
  void remember(Instruction instruction, int prototype);
  /// The p-code of what was last remembered there, which would be the same to work out again.
  void remember_pcode(Address at, std::vector<lang::PcodeOpData> ops);
  /// How many instructions it keeps parsed (for tests: it's bounded).
  [[nodiscard]] std::size_t parsed_kept() const { return read_.size(); }
  /// What the bytes at `a` are as an instruction under `context` (Language.parse, for the
  /// disassembler): the instruction, where it flows, and the context it changes.
  struct Parsed {
    Instruction instruction;
    std::vector<Address> flows;  ///< getFlows
    std::vector<lang::DecodedInstruction::ContextCommit> commits;
    std::vector<std::byte> bytes;
  };
  [[nodiscard]] Result<Parsed> parse(Address a, std::span<const std::uint32_t> context, bool in_delay_slot);
  /// While instructions are being laid out, a crossbuild reads what's been parsed of the block so
  /// far, as PseudoInstruction.getParserContext does, and not what's stored.
  void start_block();
  void end_block();
  /// That instruction's pure-Sleigh p-code.
  [[nodiscard]] Result<std::vector<lang::PcodeOpData>> parsed_pcode(Address a, std::span<const std::uint32_t> context);
  /// The context at an address, as context words.
  [[nodiscard]] std::vector<std::uint32_t> context_at(Address a) const;
  /// The language's context register, if it has one.
  [[nodiscard]] const Register* context_register() const { return context_reg_; }
  /// getLength without parsing: a length override, else the prototype's.
  [[nodiscard]] int length(const Stored& s) const;
  /// While a block's being moved, what's read at `to` still lies at `from`.
  struct Moved {
    Address from, to;
    std::uint64_t length = 0;
  };
  void set_moved(std::optional<Moved> moved) {
    moved_ = moved;
    read_.clear();
    chosen_contexts_.clear();
  }
  /// Bytes a step has written and the program doesn't show yet, read over memory while set (the
  /// Editor's, during its disassembly); none to read memory alone.
  void set_pending(const PendingBytes* pending) {
    pending_ = pending;
    read_.clear();
    chosen_contexts_.clear();
  }
  /// Where to read what's at an address.
  [[nodiscard]] Address read_from(Address a) const;
  /// getParsedLength: the prototype's, whatever overrides its length.
  [[nodiscard]] int parsed_length(const Stored& s) const;
  /// Whether `s` and another reader's `t` have prototype records alike: the same bytes, context
  /// and delay slot, so that they parse alike (Program Diff's quick test).
  [[nodiscard]] bool same_prototype(const Stored& s, const InstructionReader& other, const Stored& t) const;
  /// InstructionPrototype.getFallThroughOffset: past the instructions in its delay slots too.
  [[nodiscard]] int fall_offset(const Stored& s);
  /// getPcode(false): the instruction's pure-Sleigh p-code; getPcode(true) with the listing's
  /// overrides (so far its flow override).
  [[nodiscard]] Result<std::vector<lang::PcodeOpData>> pcode(const Stored& s, bool overrides = false);
  /// With `hold`, pcode() keeps what it makes for the next ask (of fewer addresses than view()
  /// otherwise keeps); without, only beside an instruction view() read.
  void hold_pcode(bool hold);
  /// The language's translator, for what only it knows.
  [[nodiscard]] const lang::SleighDisassembler& sleigh() const { return *sleigh_; }
  /// getInstructionMask and getOperandValueMask.
  [[nodiscard]] Result<lang::InstructionMasks> masks(const Stored& s);
  /// SleighDebugLogger(MASKS_ONLY) over memory at `a` with a context of one's own: the masks of
  /// what the bytes there parse as, and how long it is.
  [[nodiscard]] Result<lang::InstructionMasks> masks_at(Address a, std::span<const std::uint32_t> context);
  /// The constructors SLEIGH chooses at `a` under `context`, each with its table and where it's
  /// written (for the Instruction panel).
  [[nodiscard]] Result<lang::ConstructorNode> constructors_at(Address a, std::span<const std::uint32_t> context);
  /// The language as the reader has it: its .sla's folder holds the sources it names.
  [[nodiscard]] const lang::LanguageDescription& language_description() const;
  /// What following flow needs of an instruction, without parsing its operands. Instructions
  /// sharing a prototype share these (crossbuilds aside).
  struct FlowFacts {
    std::string flow_type = "FALL_THROUGH";  ///< the prototype's, before any flow override
    int delay_slot_bytes = 0;
    bool in_delay_slot = false;
    int length = 0;  ///< getParsedLength
  };
  [[nodiscard]] Result<const FlowFacts*> flow_facts(const Stored& s);
  /// SleighInstructionPrototype.getDelaySlotDepth: how many instructions its delay slot's bytes
  /// hold, parsed with its context whatever's laid down there; a bad one ends the count.
  [[nodiscard]] int delay_slot_depth(const Stored& s);
  /// The language's user-defined p-code ops' names, by CALLOTHER index.
  [[nodiscard]] const std::vector<std::string>& user_op_names() const { return user_ops_; }

 private:
  InstructionReader() = default;
  std::optional<Moved> moved_;
  const PendingBytes* pending_ = nullptr;
  struct Prototype {
    std::vector<std::byte> bytes;
    bool delay_slot = false;
    std::vector<std::uint32_t> context;
    Address address;
  };
  [[nodiscard]] std::vector<std::byte> memory_window(const Stored& s, const Prototype& proto) const;
  /// MemoryMapDB.getBytes, as an instruction's MemBuffer reads: from `at` on through the blocks
  /// that touch while they're initialized; how many bytes that was. The rest stay zero, as
  /// SleighParserContext leaves what isn't there.
  std::size_t read_window(Address at, std::span<std::byte> window) const;
  [[nodiscard]] Instruction from_decoded(Address address, int flags, bool in_delay_slot, lang::DecodedInstruction&& decoded);
  /// gatherFlags: flow flags accumulated through crossbuilt instructions; none where Ghidra's
  /// flow type is INVALID (an address or instruction that can't be found).
  [[nodiscard]] std::optional<int> gather_flows(const std::vector<lang::DecodedInstruction::FlowRecord>& records, int flags,
                                                int depth);
  [[nodiscard]] bool gather_targets(const std::vector<lang::DecodedInstruction::FlowRecord>& records, const AddressSpace* space, std::vector<Address>& out, int depth);
  /// What a crossbuild finds at an address.
  [[nodiscard]] std::optional<lang::DecodedInstruction> crossbuilt(Address at);

  const Program* program_ = nullptr;
  const Register* context_reg_ = nullptr;
  struct ContextRange {
    Address first, last;
    std::vector<std::uint32_t> words;
  };
  /// A prototype's record, and the base context value the ContextTable gives it, if any.
  [[nodiscard]] Prototype read_prototype(const db::Record& record, const std::string* context) const;
  /// A "Range Map - Register_" record of the context register, if it says anything.
  [[nodiscard]] std::optional<ContextRange> read_context_range(const db::Record& record) const;
  std::unique_ptr<lang::SleighDisassembler> sleigh_;
  std::vector<std::string> user_ops_;
  std::map<int, FlowFacts> flow_facts_;  ///< by prototype
  FlowFacts crossbuilt_facts_;           ///< the last, which aren't the prototype's
  /// What's been parsed, as a program's instructions get read over and over. An instruction that
  /// changes takes a new prototype or new flags; memory and context under one take the lot.
  struct Read {
    int prototype = 0, flags = 0;
    std::shared_ptr<const Instruction> instruction;
    std::optional<std::vector<lang::PcodeOpData>> plain, with_flow;  ///< its p-code, without and with a flow override
  };
  struct AddressHash {
    [[nodiscard]] std::size_t operator()(const Address& a) const noexcept {
      return std::hash<std::uint64_t>{}(a.offset * 0x9e3779b97f4a7c15ULL) ^ std::hash<const void*>{}(a.space);
    }
  };
  std::unordered_map<Address, Read, AddressHash> read_;
  std::size_t most_read_ = std::size_t{1} << 18;  ///< read_ starts again past this many
  static constexpr std::size_t kMostWithPcode = std::size_t{1} << 16;  ///< when they hold their p-code
  bool hold_pcode_ = false;
  /// The address's entry for this prototype and flags, made (empty) if there's none.
  Read& held_for(const Stored& st);
  struct OwnParse {
    std::vector<std::uint8_t> pattern;  ///< what its constructors looked at
    std::string mnemonic;
    int length = 0;
  };
  mutable std::map<int, OwnParse> own_parses_;  ///< by prototype, from its stored bytes
  /// The context a stored instruction is parsed with: the program's at its address, unless it
  /// makes other constructors of the instruction's bytes than its prototype's context does.
  [[nodiscard]] std::vector<std::uint32_t> parse_context(const Stored& st, const Prototype& proto, std::span<const std::byte> window) const;
  struct ChosenContext {
    int prototype = 0;
    std::vector<std::uint32_t> stored, chosen;
  };
  mutable std::unordered_map<Address, ChosenContext, AddressHash> chosen_contexts_;  ///< where the two differ
  struct Parsing {
    std::vector<std::uint32_t> context;
    bool in_delay_slot = false;
  };
  std::optional<std::map<Address, Parsing>> block_;  ///< what's been parsed of a block being laid out
  /// The program's instructions, prototypes and context: this reader's own, or another's it reads
  /// (sharing()), which only that one changes.
  struct Tables {
    std::map<Address, Stored> stored;
    std::map<int, Prototype> prototypes;
    std::map<Address, ContextRange> context_ranges;  ///< by first address
  };
  std::shared_ptr<Tables> tables_ = std::make_shared<Tables>();
  bool owns_tables_ = true;
};

}  // namespace geryon::program
