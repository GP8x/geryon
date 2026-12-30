#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/references.hh"

namespace geryon::program {
struct Function;
struct VariableStorage;
}  // namespace geryon::program

namespace geryon::analysis {

/// A value as VarnodeContext has it: a place or a constant, in one of the spaces it keeps. Two
/// made apart aren't one object even when equal, which counts when bytes are put back together,
/// so `serial` says which it is.
struct Vn {
  int space = 0;
  std::uint64_t offset = 0;
  int size = 0;
  std::uint32_t serial = 0;
  /// Varnode.equals.
  [[nodiscard]] bool equals(const Vn& o) const { return space == o.space && offset == o.offset && size == o.size; }
};
using OptVn = std::optional<Vn>;

/// A p-code op, with its varnodes in VarnodeContext's spaces.
struct Op {
  int code = 0;
  OptVn out;
  std::vector<Vn> in;
};

/// An instruction, with what following it needs at hand.
struct FlowInstruction {
  std::shared_ptr<const program::Instruction> in;
  const program::InstructionReader::Stored* stored = nullptr;
  program::Address address;
  program::Address max;  ///< its last byte
  program::FlowTypeInfo info;
  std::optional<program::Address> fall;
  int fall_offset = 0;
  std::vector<Op> ops;
  std::vector<std::byte> bytes;
};

class VarnodeContext;

/// ContextEvaluator: what's told of each step of a flow, and has its say. Returning true from the
/// instruction hooks stops the flow.
class ContextEvaluator {
 public:
  virtual ~ContextEvaluator() = default;
  /// The data type the reference being evaluated has, where it's known (a call's parameter's):
  /// what Java passes evaluateReference as its dataType, set around each call of it.
  const program::VarType* reference_type = nullptr;
  [[nodiscard]] virtual bool evaluate_context_before(VarnodeContext&, const FlowInstruction&) { return false; }
  [[nodiscard]] virtual bool evaluate_context(VarnodeContext&, const FlowInstruction&) { return false; }
  /// Whether a reference should be made to `address`. `pcodeop` is what's making it.
  [[nodiscard]] virtual bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int pcodeop, program::Address address, int size, const std::string& ref_type) = 0;
  /// A possible reference to the number `constant`: what it should go to, if anywhere. `same`
  /// says to go on with the address it would have been.
  struct Constant {
    bool allow = false;
    std::optional<program::Address> target;
  };
  /// `space` is the address's space where it's known; none for a bare constant.
  [[nodiscard]] virtual Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int pcodeop, std::uint64_t constant, int size, const program::AddressSpace* space, const std::string& ref_type) = 0;
  [[nodiscard]] virtual bool evaluate_destination(VarnodeContext&, const FlowInstruction&) { return false; }
  [[nodiscard]] virtual bool evaluate_return(const Vn&, VarnodeContext&, const FlowInstruction&) { return false; }
  [[nodiscard]] virtual std::optional<std::int64_t> unknown_value(VarnodeContext&, const FlowInstruction*, const Vn&) { return std::nullopt; }
  [[nodiscard]] virtual bool follow_false_conditional_branches() { return true; }
  virtual void evaluate_symbolic_reference(VarnodeContext&, const FlowInstruction&, const Vn&) {}
  [[nodiscard]] virtual bool allow_access(VarnodeContext&, program::Address) { return false; }
};

/// A byte-by-byte map of values, as VarnodeContext's HashMaps are.
class ValueMap {
 public:
  [[nodiscard]] const Vn* find(int space, std::uint64_t offset) const;
  void put(int space, std::uint64_t offset, const Vn& value);
  void put_all(const ValueMap& other);
  [[nodiscard]] bool empty() const { return count_ == 0; }

 private:
  struct Entry {
    std::uint64_t offset = 0;
    int space = -1;
    Vn value;
  };
  void grow();
  std::vector<Entry> entries_;
  std::size_t count_ = 0;
};

/// VarnodeContext: what's known of registers and memory along a flow.
class VarnodeContext {
 public:
  static constexpr int kConstantSpace = 0;
  enum class Kind : std::uint8_t { Constant, Memory, Register, Unique, Suspect, Symbol, External, Other };
  struct Space {
    Kind kind = Kind::Other;
    const program::AddressSpace* real = nullptr;
    std::uint64_t mask = ~std::uint64_t{0};
    const program::Register* reg = nullptr;  ///< a symbolic space: the register it's relative to
    bool plain = false;                      ///< a symbolic space named after the register alone
    int word_size = 1;
  };

  VarnodeContext(Manager& manager, ContextEvaluator* evaluator);

  [[nodiscard]] const program::Program& program() const { return program_; }
  [[nodiscard]] listing::ListingModel& model() { return model_; }
  void set_current(const FlowInstruction* instruction) { current_instruction_ = instruction; }
  [[nodiscard]] const FlowInstruction* current_instruction();
  [[nodiscard]] program::Address current_address() const { return current_address_; }

  void flow_to_address(program::Address from, program::Address to);
  /// flowStart: with start states recorded at `to`, what the instruction starts with is kept and
  /// a fresh register layer begun after it.
  void flow_start(program::Address to);
  /// recordStartEndState, for the addresses that will be asked about: Java pushes a layer at
  /// every instruction and keeps (the stack, its depth) as the instruction's start state, which a
  /// later write into a layer the stack shares still shows through; this keeps the layers as they
  /// stand at those addresses only.
  void record_start_states(std::set<program::Address> at) { record_at_ = std::move(at); }
  /// getRegisterVarnodeValue(reg, NO_ADDRESS, to, signed): the register as `to` last started
  /// with, or, for an address not flowed through (none recorded), as it is now.
  [[nodiscard]] OptVn start_register_varnode_value(const program::Register& reg, program::Address to, bool is_signed);
  void flow_end(program::Address) { current_address_ = program::Address{}; }
  [[nodiscard]] const std::vector<program::Address>* known_flow_to(program::Address to) const;

  [[nodiscard]] std::vector<Vn> return_varnodes(const program::Function* target);
  [[nodiscard]] std::vector<Vn> killed_varnodes(const program::Function* target);
  [[nodiscard]] const program::Register* stack_register() const { return stack_reg_; }
  [[nodiscard]] OptVn stack_varnode();

  [[nodiscard]] OptVn value(const OptVn& varnode, bool is_signed, bool use_evaluator);
  [[nodiscard]] OptVn value(const OptVn& varnode, bool use_evaluator) { return value(varnode, false, use_evaluator); }
  void put_value(const std::optional<Vn>& out, OptVn result, bool must_clear);
  void propagate_results(bool clear_context);
  void copy(const Vn& out, const Vn& in, bool must_clear);

  [[nodiscard]] OptVn add(const OptVn& a, const OptVn& b);
  [[nodiscard]] OptVn subtract(const OptVn& a, const OptVn& b);
  [[nodiscard]] OptVn and_(const OptVn& a, const OptVn& b);
  [[nodiscard]] OptVn or_(const OptVn& a, const OptVn& b);
  [[nodiscard]] OptVn left(const OptVn& a, const OptVn& b);
  [[nodiscard]] OptVn extend_value(const Vn& out, const std::vector<Vn>& in, bool sign_extend);

  [[nodiscard]] std::optional<std::int64_t> constant(const OptVn& varnode, bool use_evaluator);
  [[nodiscard]] OptVn varnode(const Vn& space, const OptVn& offset, int size);
  [[nodiscard]] Vn varnode(int space, std::uint64_t offset, int size);

  [[nodiscard]] Vn create_varnode(std::uint64_t value, int space, int size);
  [[nodiscard]] Vn create_constant(std::uint64_t value, int size);
  [[nodiscard]] Vn create_bad() const { return bad_; }

  [[nodiscard]] Vn register_varnode(const program::Register& reg);
  [[nodiscard]] const program::Register* register_at(const Vn& varnode) const;
  /// getRegisterValue(register): its constant, if it holds one.
  [[nodiscard]] std::optional<std::uint64_t> register_value(const program::Register& reg);
  [[nodiscard]] std::optional<std::int64_t> register_value(const program::Register& reg, bool is_signed);
  [[nodiscard]] OptVn register_varnode_value(const program::Register& reg, program::Address to, bool is_signed);
  void clear_register(const program::Register& reg);
  void set_register(const program::Register& reg, std::uint64_t value);

  [[nodiscard]] bool is_symbol(const Vn& v) const { return is_symbolic(v.space); }
  [[nodiscard]] bool is_symbolic(int space) const { return spaces_[static_cast<std::size_t>(space)].kind == Kind::Symbol; }
  [[nodiscard]] bool is_constant(const Vn& v) const {
    const Kind k = kind(v);
    return k == Kind::Constant || k == Kind::Suspect;
  }
  [[nodiscard]] bool is_plain_constant(const Vn& v) const { return kind(v) == Kind::Constant; }
  [[nodiscard]] bool is_suspect(const Vn& v) const { return kind(v) == Kind::Suspect; }
  [[nodiscard]] bool is_memory(const Vn& v) const { return kind(v) == Kind::Memory; }
  [[nodiscard]] bool is_register_kind(const Vn& v) const { return kind(v) == Kind::Register; }
  [[nodiscard]] bool is_unique(const Vn& v) const { return kind(v) == Kind::Unique; }
  [[nodiscard]] bool is_register(const Vn& v) const { return is_register_kind(v) || register_at(v) != nullptr; }
  [[nodiscard]] bool is_external(int space) const { return spaces_[static_cast<std::size_t>(space)].kind == Kind::External; }
  [[nodiscard]] bool is_bad_address(const Vn& v) const { return v.space == bad_space_ || v.space == bad_offset_space_; }
  [[nodiscard]] bool is_stack_symbolic(const Vn& v) const;
  [[nodiscard]] Kind kind(const Vn& v) const { return spaces_[static_cast<std::size_t>(v.space)].kind; }
  [[nodiscard]] const Space& space(int id) const { return spaces_[static_cast<std::size_t>(id)]; }
  [[nodiscard]] int space_of(const program::AddressSpace* space);
  [[nodiscard]] int space_named(const std::string& name);
  [[nodiscard]] program::Address address_of(const Vn& v) const;
  /// The word offset a varnode holds (Varnode.getWordOffset).
  [[nodiscard]] std::uint64_t word_offset(const Vn& v) const;
  /// getAddressSpace(reg.getName() [+ "-" + at]).
  [[nodiscard]] int register_space(const program::Register& reg, std::optional<program::Address> at = std::nullopt);

  void push_mem_state(bool save_temp_uniques);
  void pop_mem_state();

  [[nodiscard]] std::optional<program::Address> last_set(const Vn& varnode) const;
  [[nodiscard]] std::optional<program::Address> last_set(const program::Register& reg, std::optional<std::uint64_t> value);
  [[nodiscard]] std::optional<std::uint64_t> register_value_at(const program::Register& reg, program::Address to);
  [[nodiscard]] bool read_executable_code() const { return hit_dest_; }

 private:
  using Layer = std::shared_ptr<ValueMap>;
  using Layers = std::vector<Layer>;
  struct VnKey {
    int space = 0;
    std::uint64_t offset = 0;
    int size = 0;
    friend bool operator==(const VnKey&, const VnKey&) = default;
  };
  struct VnHash {
    std::size_t operator()(const VnKey& k) const { return std::hash<std::uint64_t>()(k.offset * 0x9E3779B97F4A7C15ULL ^ (static_cast<std::uint64_t>(k.space) << 32) ^ static_cast<std::uint64_t>(k.size)); }
  };
  [[nodiscard]] int make_space(Kind kind, const program::AddressSpace* real, int bits);
  [[nodiscard]] std::uint64_t next_offset(const Space& space, std::uint64_t offset, int i) const;
  [[nodiscard]] OptVn memory_value(const ValueMap& store, const Vn& varnode, bool is_signed);
  [[nodiscard]] OptVn memory_value(const Layers& store, std::size_t backup, const Vn& varnode, bool is_signed);
  [[nodiscard]] OptVn assemble(const Vn* split, int size, bool is_signed);
  void put_memory_value(ValueMap& top, const Vn& out, const Vn& value);
  void note_set(const Vn& node, program::Address at);
  [[nodiscard]] bool read_only(program::Address a);
  [[nodiscard]] std::optional<std::int64_t> unknown(const Vn& v);
  [[nodiscard]] Vn make(int space, std::uint64_t offset, int size) { return Vn{space, offset, size, ++serial_}; }
  [[nodiscard]] std::vector<Vn> vns(const program::VariableStorage& storage);

  Manager& manager_;
  listing::ListingModel& model_;
  const program::Program& program_;
  ContextEvaluator* evaluator_;
  std::vector<Space> spaces_;
  std::unordered_map<const program::AddressSpace*, int> real_spaces_;
  std::unordered_map<std::string, int> named_spaces_;
  std::map<std::pair<const program::Register*, std::optional<program::Address>>, int> register_spaces_;
  std::unordered_map<std::uint64_t, const program::Register*> registers_by_place_;

  int bad_space_ = 0, bad_offset_space_ = 0, suspect_space_ = 0, external_space_ = -1;
  Vn bad_;
  std::uint32_t serial_ = 0;
  int pointer_bits_ = 0;
  bool big_endian_ = false, keep_temp_uniques_ = false, hit_dest_ = false;
  const program::Register* stack_reg_ = nullptr;
  std::set<std::string> stack_names_;

  Layers memory_vals_, reg_vals_;
  std::vector<Layers> mem_traces_, reg_traces_;
  std::vector<std::shared_ptr<ValueMap>> unique_traces_;
  std::vector<std::unordered_map<VnKey, program::Address, VnHash>> last_set_saves_;
  ValueMap temp_vals_;
  std::shared_ptr<ValueMap> temp_unique_vals_;
  std::vector<Vn> clear_vals_;
  std::unordered_map<VnKey, program::Address, VnHash> last_set_;
  std::unordered_map<VnKey, program::AddressSet, VnHash> all_last_set_;
  std::map<program::Address, std::vector<program::Address>> flow_to_from_;

  program::Address current_address_;
  const FlowInstruction* current_instruction_ = nullptr;
  std::optional<std::vector<Vn>> ret_varnodes_, killed_varnodes_;
  std::set<program::Address> record_at_;
  std::map<program::Address, Layers> start_states_;
};

/// SymbolicPropogator: follows the flow of a function, keeping track of the values in registers
/// and memory, and lays down references for what it works out.
class SymbolicPropagator {
 public:
  SymbolicPropagator(Manager& manager, ContextEvaluator* evaluator);
  ~SymbolicPropagator();

  void set_param_ref_check(bool on) { check_param_refs_ = on; }
  void set_param_pointer_ref_check(bool on) { check_param_pointer_refs_ = on; }
  void set_return_ref_check(bool on) { check_return_refs_ = on; }
  void set_stored_ref_check(bool on) { check_stored_refs_ = on; }
  /// What's set with those, as another has it.
  void copy_checks(const SymbolicPropagator& other) {
    check_param_refs_ = other.check_param_refs_;
    check_param_pointer_refs_ = other.check_param_pointer_refs_;
    check_return_refs_ = other.check_return_refs_;
    check_stored_refs_ = other.check_stored_refs_;
  }

  /// setRegister: from `at`, the register is what's tracked, as an offset from itself.
  void set_register(program::Address at, const program::Register& reg);
  /// flowConstants: what was gone through.
  [[nodiscard]] Result<program::AddressSet> flow_constants(program::Address start, const program::AddressSet* restrict);
  /// Writes what's waiting.
  [[nodiscard]] Result<void> flush();
  [[nodiscard]] VarnodeContext& context() { return context_; }
  [[nodiscard]] const FlowInstruction* instruction_at(program::Address a);
  /// Data of `size` undefined bytes where something reads, once what's waiting has gone in.
  void defer_data(program::Address at, int size, bool plain = false);
  /// makeReference, for evaluators.
  void add_operand_reference(const FlowInstruction& instruction, int op, program::Address to, const std::string& type);
  /// makeReference(context, instruction, op, space, value, size, null, type, pcodeop, known, false).
  void make_reference(const FlowInstruction& instruction, int op, const program::AddressSpace* space, std::uint64_t value, int size, const std::string& type, int pcode, bool known);
  /// Instruction.setFlowOverride, from an evaluator: at once, or where p-code's being applied as
  /// soon as that's done with, and what's flowing takes it in.
  void override_flow(const FlowInstruction& instruction, int flow_override);
  /// What's changed the code behind an evaluator's back: instructions are read again.
  void code_changed(const FlowInstruction& instruction);
  /// encounteredBranch: anything but straight code so far.
  [[nodiscard]] bool encountered_branch() const { return hit_code_flow_; }
  /// The references from an instruction, as they stand with what's waiting.
  [[nodiscard]] std::vector<program::Reference> references_from(program::Address a);
  [[nodiscard]] Result<void> status() const { return status_; }

 private:
  struct SavedFlow {
    std::optional<std::string> flow_type;
    program::Address source, destination;
    int pcode_index = 0, continue_after = -1;
  };
  struct Pending {
    enum class Kind : std::uint8_t { Add, Remove, Data, PlainData };
    Kind kind = Kind::Add;
    program::Address from, to;
    int type = 0, op = 0;  ///< for Data, op is its size
  };
  [[nodiscard]] std::vector<Op> converted(const std::vector<lang::PcodeOpData>& ops);
  void read_instruction(FlowInstruction& made, program::Address a);
  void settle_overrides();
  [[nodiscard]] std::optional<std::vector<Op>> injected_pcode(decomp::Queries::Inject kind, const std::string& name, const FlowInstruction& instruction, std::optional<program::Address> call, const std::vector<lang::PcodeVarnode>& inputs, const std::vector<lang::PcodeVarnode>& outputs);
  /// checkForCallFixup, checkForUponReturnCallMechanismInjection and doCallOtherPcodeInjection.
  [[nodiscard]] std::optional<std::vector<Op>> call_fixup_pcode(const program::Function* function, const FlowInstruction& instruction);
  [[nodiscard]] std::optional<std::vector<Op>> upon_return_pcode(const program::Function* function, std::optional<program::Address> target, const FlowInstruction& instruction);
  [[nodiscard]] std::optional<std::vector<Op>> call_other_pcode(const FlowInstruction& instruction, const std::vector<Vn>& in, const OptVn& out);
  void push_flow(std::vector<SavedFlow>& stack, std::optional<std::string> flow, program::Address source, program::Address destination, int pcode_index, int continue_after);
  [[nodiscard]] program::AddressSet flow(program::Address from, program::Address start, const program::AddressSet* restrict);
  [[nodiscard]] bool apply_pcode(std::vector<SavedFlow>& stack, const FlowInstruction& instruction, int start_index, int continue_after);
  [[nodiscard]] bool same_instruction_run(const FlowInstruction& instruction);
  [[nodiscard]] const program::Function* function_at(program::Address a);
  void function_side_effects(const FlowInstruction& instruction, std::optional<program::Address> target);
  [[nodiscard]] std::optional<program::Address> resolve_function_reference(program::Address a);
  [[nodiscard]] OptVn constant_or_external(program::Address at, const Vn& value);
  [[nodiscard]] int purge_of(const program::Function* function) const;
  [[nodiscard]] int stack_override(program::Address at, int purge) const;
  void add_param_references(const program::Function* function, std::optional<program::Address> target, const FlowInstruction& instruction);
  void add_return_references(const FlowInstruction& instruction);
  void add_load_store_reference(const FlowInstruction& instruction, int pcode, const OptVn& location, const Vn& space, const Vn& assigning, const char* type, bool known);
  [[nodiscard]] int operand_assigning(const FlowInstruction& instruction, const Vn& assigning) const;
  void add_stored_references(const FlowInstruction& instruction, const OptVn& storage, const Vn& value);
  void storage_reference(const FlowInstruction& instruction, bool with_convention, const program::VariableStorage& storage, std::int64_t call_offset,
                         const program::VarType* data_type = nullptr);
  void make_storage_reference(const FlowInstruction& instruction, std::int64_t call_offset, std::optional<program::Address> last_set, std::uint64_t value,
                              const program::VarType* data_type);
  [[nodiscard]] int reference_space(const FlowInstruction& instruction, std::uint64_t offset);
  std::optional<program::Address> make_reference(const FlowInstruction& instruction, int op, const Vn& target, const std::string& type, int pcode, bool known);
  std::optional<program::Address> make_reference(const FlowInstruction& instruction, int op, int known_space, std::uint64_t word_offset, int size, const std::string& type, int pcode, bool known, bool pre_existing,
                                                 const program::VarType* data_type = nullptr);
  [[nodiscard]] bool pure_data_ref(const FlowInstruction& instruction, std::uint64_t word_offset, const std::string& type, program::Address target);
  [[nodiscard]] int op_index_for_ref(const FlowInstruction& instruction, int op, std::uint64_t word_offset, const std::string& type);
  [[nodiscard]] bool off_by_one(const program::Register* reg, std::uint64_t word_offset);
  [[nodiscard]] const std::vector<program::Address>& instruction_flows(const FlowInstruction& instruction);
  [[nodiscard]] const FlowInstruction* instruction_containing(program::Address a);
  void init_memory_spaces();

  Manager& manager_;
  listing::ListingModel& model_;
  const program::Program& program_;
  ContextEvaluator* evaluator_;
  VarnodeContext context_;
  std::unordered_map<std::uint64_t, std::shared_ptr<FlowInstruction>> instructions_;
  std::unordered_map<std::uint64_t, std::vector<program::Address>> flows_cache_;
  std::map<program::Address, std::uint64_t> empty_;
  std::vector<const program::AddressSpace*> memory_spaces_;
  bool default_spaces_same_ = true;
  program::AddressSet visited_;
  std::uint64_t pointer_mask_ = 0;
  int pointer_size_ = 0;
  bool canceled_ = false, hit_code_flow_ = false;
  int last_instr_code_ = -1, same_instr_count_ = 0;
  std::size_t last_full_hash_ = 0;
  bool check_param_refs_ = true, check_param_pointer_refs_ = true, check_return_refs_ = true, check_stored_refs_ = true;
  std::vector<Pending> pending_;
  std::vector<std::pair<program::Address, int>> overrides_;
  std::vector<std::shared_ptr<FlowInstruction>> retired_;  ///< still in someone's hands
  bool in_pcode_ = false;
  std::set<program::Address> pending_from_;
  Result<void> status_{};
};

}  // namespace geryon::analysis
