// The PIC processor module's analyzers: PIC-16 Constant Reference (Pic16Analyzer),
// PIC Switch Tables (PicSwitchAnalyzer, with CreatePICSwitch as a command), the DInit Analyzer
// (Pic24DInitAnalyzer), PIC-18 (Pic18Analyzer) and PIC-12C5xx or PIC-16C5x (Pic12Analyzer), with
// RegisterContextBuilder, which the last two keep a register's value in as they go.

#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <string>

#include "analyzers.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pic.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/decomp/high.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;
using program::Register;

namespace {

constexpr int kMnemonic = -1;  // Reference.MNEMONIC

[[nodiscard]] bool pic_processor(const program::Program& p) {
  const std::string& name = p.language().processor;
  return name == "PIC-12" || name == "PIC-16" || name == "PIC-17" || name == "PIC-18";
}

/// An instruction as the analyzers look at it: the decoded one, where it ends and what it falls to.
struct Instr {
  program::Instruction in;
  Address address, max;
  std::optional<Address> fall;  ///< getFallThrough
  program::FlowTypeInfo flow;   ///< getFlowType
};

[[nodiscard]] std::optional<Instr> instruction_at(listing::ListingModel& model, Address at) {
  const program::InstructionReader::Stored* stored = model.instruction_reader().find(at);
  if (stored == nullptr) return std::nullopt;
  auto in = model.instruction_reader().get(*stored);
  if (!in) return std::nullopt;
  Instr out;
  out.address = at;
  out.max = Address{at.space, at.offset + static_cast<std::uint64_t>(std::max(in->length, 1)) - 1};
  out.fall = model.fall_through(at);
  out.flow = program::flow_type_info(in->flow_type());
  out.in = std::move(*in);
  return out;
}

/// The instructions starting in `set`, in address order (getInstructions(set, true)).
[[nodiscard]] std::vector<Address> instructions_in(listing::ListingModel& model, const AddressSet& set) {
  std::vector<Address> out;
  const auto& all = model.instruction_reader().all();
  for (const AddressSet::Range& r : set.ranges()) {
    for (auto it = all.lower_bound(r.first); it != all.end() && !(r.last < it->first); ++it) out.push_back(it->first);
  }
  return out;
}

/// getOpObjects: an operand's registers, scalars and addresses.
[[nodiscard]] std::vector<const program::OpObject*> op_objects(const program::Instruction& in, std::size_t i) {
  std::vector<const program::OpObject*> out;
  if (i >= in.operands.size()) return out;
  for (const program::OpObject& o : in.operands[i]) {
    if (o.kind == program::OpObject::Kind::Register || o.kind == program::OpObject::Kind::Scalar || o.kind == program::OpObject::Kind::Address) out.push_back(&o);
  }
  return out;
}

/// getDefaultOperandRepresentationList(i) is the one character `c`.
[[nodiscard]] bool representation_is(const program::Instruction& in, std::size_t i, char c) {
  return i < in.operands.size() && in.operands[i].size() == 1 && in.operands[i][0].kind == program::OpObject::Kind::Char && in.operands[i][0].ch == c;
}

[[nodiscard]] std::optional<program::Scalar> scalar_of(const program::Instruction& in, std::size_t i) {
  return i < in.op_scalar.size() ? in.op_scalar[i] : std::nullopt;
}

/// ProgramContext.getValue(reg, at, false): the register's whole value there, if it has one.
[[nodiscard]] std::optional<std::uint64_t> context_value(listing::ListingModel& model, const Register& reg, Address at) {
  const auto held = model.register_context().value(reg, at);
  if (!held || !held->has_value()) return std::nullopt;
  return held->unsigned_value();
}

[[nodiscard]] Address register_address(const Register& reg) { return Address{reg.space, reg.offset}; }

/// RegisterContextBuilder: a register's value as an analyzer works it out, and where it was set
/// from, written over a range when the analyzer says.
class RegisterContextBuilder {
 public:
  RegisterContextBuilder(Manager& manager, const Register* reg, bool bit_register) : RegisterContextBuilder(manager, reg, std::int64_t{bit_register ? 1 : 0}) {
    bit_register_ = bit_register;
  }
  RegisterContextBuilder(Manager& manager, const Register* reg, std::int64_t mask) : manager_(manager), reg_(reg) {
    if (mask != 0) mask_ = mask;
  }

  void set_value_unknown() {
    value_.reset();
    set_addr_.reset();
  }
  void set_value_at(const Instr& in, std::int64_t value, bool assumed) {
    set_addr_ = assumed ? std::optional(in.address) : in.fall;
    if (set_addr_) value_ = mask_ ? (value & *mask_) : value;
  }
  /// setValueAt(instr, valueFrom, overwrite): the value the program has at `from`, if it has one.
  bool set_value_from(const Instr& in, Address from, bool overwrite) {
    if (!value_ || overwrite) {
      if (reg_ != nullptr) {
        if (const auto v = context_value(manager_.model(), *reg_, from)) {
          set_value_at(in, static_cast<std::int64_t>(*v), true);
          return true;
        }
      }
      set_value_unknown();
    }
    return false;
  }
  [[nodiscard]] bool has_value() const { return value_.has_value(); }
  [[nodiscard]] std::int64_t long_value() const { return *value_; }

  /// writeValue: what was set, from where it was set up to `range_end`.
  bool write_value(Address range_end) {
    if (!set_addr_ || !(*set_addr_ < range_end) || reg_ == nullptr) return false;
    std::optional<std::uint64_t> value;
    if (value_) {
      const int bits = reg_->bit_length;
      value = bits >= 64 ? static_cast<std::uint64_t>(*value_) : static_cast<std::uint64_t>(*value_) & ((std::uint64_t{1} << bits) - 1);
    }
    const Address from = *set_addr_;
    (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(reg_->name, from, range_end, value); });
    return true;
  }

  bool set_bit_at(const Instr& in, const std::optional<program::Scalar>& bit, int right_shift) {
    if (bit) return set_bit_at(in, static_cast<int>(bit->value) - right_shift);
    value_.reset();
    return false;
  }
  bool set_bit_at(const Instr& in, int bit) {
    if (bit_register_ || value_) {
      set_addr_ = in.fall;
      if (set_addr_) {
        if (!value_) value_ = 0;
        if (bit >= 0 && bit < 63) value_ = *value_ | (std::int64_t{1} << bit);
        if (mask_) value_ = *value_ & *mask_;
        return true;
      }
    }
    value_.reset();
    return false;
  }
  bool clear_bit_at(const Instr& in, const std::optional<program::Scalar>& bit, int right_shift) {
    if (bit) return clear_bit_at(in, static_cast<int>(bit->value) - right_shift);
    value_.reset();
    return false;
  }
  bool clear_bit_at(const Instr& in, int bit) {
    if (bit_register_ || value_) {
      set_addr_ = in.fall;
      if (set_addr_) {
        if (!value_) {
          value_ = 0;
        } else if (bit >= 0 && bit < 63) {
          value_ = *value_ & ~(std::int64_t{1} << bit);
        }
        return true;
      }
    }
    value_.reset();
    return false;
  }

 private:
  Manager& manager_;
  const Register* reg_ = nullptr;
  bool bit_register_ = false;
  std::optional<std::int64_t> mask_;
  std::optional<Address> set_addr_;
  std::optional<std::int64_t> value_;
};

/// A memory reference from an analyzer's step.
Result<void> add_reference(Manager& manager, Address from, Address to, std::string_view type, int source, int op) {
  return manager.step("Add Reference", [&]() -> Result<void> {
    edit::Editor& ed = manager.editor();
    return ed.add_memory_reference(from, to, ed.ref_type(type), source, op);
  });
}

/// Equate.addReference(at, op) of the named equate, made with `value` if there's none.
void add_bit_equate(Manager& manager, const std::string& name, std::int64_t value, Address at, int op) {
  (void)manager.step("Create Equate", [&]() -> Result<void> {
    edit::Editor& ed = manager.editor();
    auto known = ed.find_equate(name);
    if (!known) return std::unexpected(known.error());
    std::int64_t id = 0;
    std::int64_t held = value;
    if (*known) {
      id = **known;
      auto v = ed.equate_value(id);
      if (!v) return std::unexpected(v.error());
      if (*v) held = **v;
    } else {
      auto made = ed.create_equate(name, value);
      if (!made) return {};  // Java returns where createEquate throws
      id = *made;
    }
    std::uint64_t hash = 0;
    if (manager.model().is_instruction(at)) {
      if (auto pcode = manager.model().pcode_ops(at, true)) hash = decomp::single_constant_hash(*pcode, at, held);
    }
    return ed.add_equate_reference(id, at, op, hash);
  });
}

[[nodiscard]] bool has_references_to(listing::ListingModel& model, Address a) {
  const auto& to = model.references().to();
  const auto it = to.find(a);
  return it != to.end() && !it->second.empty();
}

/// getReferencesFrom(from, op).
[[nodiscard]] std::vector<listing::ListingModel::Xref> references_from(listing::ListingModel& model, Address from, int op) {
  std::vector<listing::ListingModel::Xref> out;
  for (listing::ListingModel::Xref& x : model.references_from(from)) {
    if (x.from == from && x.op == op) out.push_back(std::move(x));
  }
  return out;
}

// --- PIC-16 Constant Reference ------------------------------------------------------------

class Pic16Evaluator final : public ConstantEvaluator {
 public:
  Pic16Evaluator(Manager& manager, Settings settings, std::vector<const Register*> flowed, const Register* pclath)
      : ConstantEvaluator(manager, settings), flowed_(std::move(flowed)), pclath_(pclath) {}

  bool evaluate_destination(VarnodeContext& context, const FlowInstruction& instruction) override {
    // getFlowType().isFlow() always holds of an instruction's flow type.
    const std::vector<program::Reference> refs = propagator_->references_from(instruction.address);
    if (refs.size() == 1 && program::is_flow_ref_type(manager_.model().ref_type_name(refs.front().type))) write_context(refs.front().to, context);
    return ConstantEvaluator::evaluate_destination(context, instruction);
  }

  /// startNewBlock: PCLATH where a flow starts, from its address, unless it has a value there.
  static void start_new_block(Manager& manager, const Register* pclath, Address at) {
    if (pclath == nullptr) return;
    const auto held = manager.model().register_context().value(*pclath, at);
    if (held && held->has_any_value()) return;
    const std::uint64_t value = (at.offset / 2) >> 8;
    (void)manager.step("Set Register Value", [&]() -> Result<void> { return manager.editor().set_register_value(pclath->name, at, at, value); });
  }

 private:
  /// writeContext: the registers' values flowed to where the one flow goes.
  void write_context(Address dest, VarnodeContext& context) {
    for (const Register* reg : flowed_) {
      if (reg == nullptr) continue;
      const auto value = context.register_value(*reg);
      if (!value) continue;
      (void)manager_.step("Set Register Value", [&]() -> Result<void> { return manager_.editor().set_register_value(reg->name, dest, dest, *value); });
    }
    start_new_block(manager_, pclath_, dest);
  }

  std::vector<const Register*> flowed_;
  const Register* pclath_ = nullptr;
};

/// Pic16Analyzer.
class Pic16Analyzer final : public ConstantAnalyzer {
 public:
  Pic16Analyzer() : ConstantAnalyzer("PIC-16") { set_priority(priority::kDisassembly + 3); }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    return ConstantAnalyzer::can_analyze(p) && p.registers().find("PCLATH") != nullptr;
  }
  void prepare(Manager& manager) override {
    // canAnalyze: super's defaults for the program, then its own.
    program_defaults(manager);
    set_option("Speculative reference min", std::int64_t{4});
    set_option("Min absolute reference", std::int64_t{4});
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override {
    const program::Program& p = manager.program();
    const auto reg = [&](std::string_view n) { return p.registers().find(n); };
    return std::make_unique<Pic16Evaluator>(manager, evaluator_settings(),
                                            std::vector<const Register*>{reg("BSR"), reg("STATUS"), reg("PCLATH"), reg("PCL"), reg("W"), reg("RP"), reg("IRP")},
                                            reg("PCLATH"));
  }
  Result<AddressSet> flow_constants(Manager& manager, Address start, const AddressSet* flow_set, SymbolicPropagator& propagator, ConstantEvaluator&) override {
    Pic16Evaluator::start_new_block(manager, manager.program().registers().find("PCLATH"), start);
    return propagator.flow_constants(start, flow_set);
  }
};

// --- PIC Switch Tables ---------------------------------------------------------------------

constexpr std::array<std::string_view, 10> kSwitchSkips = {"CPFSEQ", "CPFSGT", "CPFSLT", "DECFSZ", "DCFSNZ", "INCFSZ", "INFSNZ", "TSTFSZ", "BTFSC", "BTFSS"};
constexpr std::uint64_t kMaxCaseSize = 32;

[[nodiscard]] bool contains(std::span<const std::string_view> set, std::string_view s) { return std::ranges::find(set, s) != set.end(); }

/// PicSwitchAnalyzer's work on one program: the instructions taken, then what it leaves to do.
class PicSwitch {
 public:
  explicit PicSwitch(Manager& manager) : manager_(manager), model_(manager.model()), pseudo_(manager.model()) {}

  /// handleAddSwitch: the cases after a computed jump on PCL, each as long as the first.
  void handle_add_switch(const Instr& instr) {
    AddressSet case_range;
    int case_num = 0;
    std::int64_t case_size = -1;
    const Address at = instr.address;
    const auto refs = references_from(model_, at, kMnemonic);
    // A switch should have three or more cases: the last may not have been looked at yet.
    if (refs.size() == 1) return;
    const bool case_update = std::ranges::any_of(refs, [](const listing::ListingModel::Xref& r) { return program::is_flow_ref_type(r.type); });
    AddressSet case_points;
    Address case_addr{at.space, at.offset + 2};
    while (true) {
      if (case_size > 0) case_addr = Address{case_addr.space, case_addr.offset + static_cast<std::uint64_t>(case_size)};
      if (case_update) {
        // Past the last case: perhaps a new last case.
        const bool referenced = std::ranges::any_of(refs, [&](const listing::ListingModel::Xref& r) { return r.to == case_addr; }) ||
                                std::ranges::any_of(references_from(model_, at, kMnemonic), [&](const listing::ListingModel::Xref& r) { return r.to == case_addr; });
        if (!referenced) {
          if (undefined_at(case_addr) && final_case_at(case_addr, case_size, case_range)) {
            (void)add_reference(manager_, at, case_addr, "COMPUTED_JUMP", manager_.editor().analysis_source(), kMnemonic);
            disassembly_.add(case_addr, case_addr);
          }
          break;
        }
      } else if (has_references_to(model_, case_addr)) {
        break;
      }
      const std::int64_t consumed = case_at(case_addr, case_size);
      if (consumed == 0) {
        // The last case may fall into the break code of the others: look again once they're code.
        if (case_num > 1 && undefined_at(case_addr)) second_pass_.add(at, at);
        break;
      }
      ++case_num;
      case_size = consumed;
      case_range.add(case_addr, Address{case_addr.space, case_addr.offset + static_cast<std::uint64_t>(case_size) - 1});
      if (!case_update) case_points.add(case_addr, case_addr);
    }
    if (case_points.count() > 1) {
      for (const AddressSet::Range& r : case_points.ranges()) {
        for (std::uint64_t o = r.first.offset;; ++o) {
          const Address c{r.first.space, o};
          (void)add_reference(manager_, at, c, "COMPUTED_JUMP", manager_.editor().analysis_source(), kMnemonic);
          disassembly_.add(c, c);
          if (o == r.last.offset) break;
        }
      }
    }
  }

  /// performFollowOnAnalysis.
  bool follow_on(const Analyzer* self) {
    bool required = false;
    if (!disassembly_.empty()) {
      required = true;
      schedule_disassembly(manager_, disassembly_);
    }
    if (!second_pass_.empty()) {
      required = true;
      if (self != nullptr) manager_.schedule_one_time(self, second_pass_);
    }
    return required;
  }

 private:
  /// getUndefinedDataAt(a) != null.
  [[nodiscard]] bool undefined_at(Address a) {
    if (manager_.program().block_at(a) == nullptr) return false;
    return !model_.defined_unit(a).has_value();
  }

  /// testDisassmbleCaseAt: the fall-through run's length up to the limit, or 0.
  std::int64_t case_at(Address at, std::int64_t case_size) {
    std::uint64_t count = 0;
    bool skip = false;
    std::optional<Address> next = at;
    while (next) {
      const PseudoDisassembler::Instruction* in = pseudo_.disassemble(*next);
      if (in == nullptr || !in->parsed) return 0;
      count += static_cast<std::uint64_t>(in->length);
      if (count > kMaxCaseSize || (case_size > 0 && count > static_cast<std::uint64_t>(case_size))) return 0;
      const Address first = in->parsed->instruction.address;
      next.reset();
      if (program::flow_type_info(in->parsed->instruction.proto_flow).fall) next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->fall_offset)};
      if (!next && skip) next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->length)};
      skip = contains(kSwitchSkips, in->parsed->instruction.mnemonic);
    }
    if (case_size <= 0 || count == static_cast<std::uint64_t>(case_size)) return static_cast<std::int64_t>(count);
    return 0;
  }

  /// testDisassmbleFinalCaseAt: whether a run from `at` reaches code the cases refer to.
  bool final_case_at(Address at, std::int64_t case_size, const AddressSet& case_range) {
    std::uint64_t count = 0;
    bool skip = false;
    std::optional<Address> next = at;
    while (next) {
      if (count != 0 && case_ref_to(*next, case_range)) return true;
      const PseudoDisassembler::Instruction* in = pseudo_.disassemble(*next);
      if (in == nullptr || !in->parsed) return false;
      count += static_cast<std::uint64_t>(in->length);
      if (count > kMaxCaseSize || (case_size > 0 && count > static_cast<std::uint64_t>(case_size))) break;
      const Address first = in->parsed->instruction.address;
      next.reset();
      if (program::flow_type_info(in->parsed->instruction.proto_flow).fall) next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->fall_offset)};
      if (!next && skip) next = Address{first.space, first.offset + static_cast<std::uint64_t>(in->length)};
      skip = contains(kSwitchSkips, in->parsed->instruction.mnemonic);
    }
    return false;
  }

  [[nodiscard]] bool case_ref_to(Address a, const AddressSet& case_range) {
    const auto& to = model_.references().to();
    const auto it = to.find(a);
    if (it == to.end()) return false;
    return std::ranges::any_of(it->second, [&](const program::ReferenceTable::Source& s) { return case_range.contains(s.from); });
  }

  Manager& manager_;
  listing::ListingModel& model_;
  PseudoDisassembler pseudo_;
  AddressSet disassembly_, second_pass_;
};

class PicSwitchAnalyzer final : public Analyzer {
 public:
  PicSwitchAnalyzer() : Analyzer("PIC Switch Tables", "Analyzes PIC Switch instructions.", AnalyzerType::Instruction) {
    set_default_enabled(true);
    set_priority(priority::kDisassembly + 4);
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return pic_processor(p); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    PicSwitch work(manager);
    for (const Address& a : instructions_in(model, set)) {
      const auto instr = instruction_at(model, a);
      if (!instr || !instr->flow.jump) continue;
      if (instr->in.mnemonic == "ADDWF" || instr->in.mnemonic == "MOVWF") work.handle_add_switch(*instr);
    }
    (void)work.follow_on(this);
    return true;
  }
};

// --- DInit Analyzer -----------------------------------------------------------------------

/// Pic24DInitAnalyzer: XC16's .dinit table of what's copied or zeroed into RAM at startup.
class Pic24DInitAnalyzer final : public Analyzer {
 public:
  Pic24DInitAnalyzer() : Analyzer("DInit Analyzer", "Processes .dinit Data Initialization Section", AnalyzerType::Byte) {
    set_priority(priority::kBlock - 1);
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    const std::string& name = p.language().processor;
    if (name != "PIC-24" && !name.starts_with("dsPIC3")) return false;
    if (p.option("Program Information", "Executable Format").value_or("") != "Executable and Linking Format (ELF)") return false;
    return block_named(p, ".dinit") != nullptr;
  }

  Result<bool> added(Manager& manager, const AddressSet&) override {
    const program::Program& p = manager.program();
    listing::ListingModel& model = manager.model();
    const program::MemoryBlock* dinit = block_named(p, ".dinit");
    if (dinit == nullptr) return true;
    if (model.defined_data_containing(dinit->start) != nullptr) {
      manager.log(name(), "Skipping .dinit processing due to existing data at " + program::ghidra_address_string(dinit->start));
      return true;
    }
    // data_record: dst, len, then format and page as bit fields, then the data.
    std::optional<std::int64_t> record_type;
    int record_length = 0, len_offset = 4, bits_offset = 8;
    auto made = manager.step(name(), [&]() -> Result<void> {
      edit::TypeMaker maker(manager.editor());
      edit::DataTypePtr s = maker.structure({}, "data_record", 0);
      maker.set_packing_enabled(*s, true);
      auto pointer = maker.pointer(nullptr, -1);
      if (!pointer) return std::unexpected(pointer.error());
      const edit::DataTypePtr long_type = maker.builtin("LongDataType");
      if (auto r = maker.add(*s, *pointer, -1, std::string("dst"), std::nullopt); !r) return r;
      if (auto r = maker.add(*s, long_type, -1, std::string("len"), std::nullopt); !r) return r;
      if (auto r = maker.add_bitfield(*s, long_type, 7, std::string("format"), std::nullopt); !r) return r;
      if (auto r = maker.add_bitfield(*s, long_type, 9, std::string("page"), std::nullopt); !r) return r;
      auto flex = maker.array(maker.builtin("ByteDataType"), 0, -1);
      if (!flex) return std::unexpected(flex.error());
      if (auto r = maker.add(*s, *flex, -1, std::string("data"), std::nullopt); !r) return r;
      auto resolved = maker.resolve(s, edit::ConflictHandler::Default);
      if (!resolved) {
        maker.release();
        return std::unexpected(resolved.error());
      }
      record_type = (*resolved)->program_id;
      record_length = maker.length(**resolved);
      for (const edit::DataType::Component& c : (*resolved)->components) {
        if (c.name == "len") len_offset = c.offset;
        if (c.name == "format") bits_offset = c.offset;
      }
      maker.release();
      return {};
    });
    if (!made || !record_type) return true;

    const program::AddressSpace* data_space = p.default_data_space();
    const auto available = static_cast<std::int64_t>(dinit->length);
    const auto word = [&](Address at, int size) -> std::optional<std::uint64_t> {
      const std::vector<std::uint8_t> b = model.bytes(at, size);
      if (static_cast<int>(b.size()) < size) return std::nullopt;
      std::uint64_t v = 0;
      for (int i = size - 1; i >= 0; --i) v = (v << 8) | b[static_cast<std::size_t>(i)];
      return v;
    };
    Address addr = dinit->start;
    std::int64_t offset = 0;
    while (offset < available) {
      const auto dst = word(addr, 2);
      if (!dst) {
        manager.log(name(), "Failed during .dinit processing: no bytes at " + program::ghidra_address_string(addr));
        break;
      }
      if (*dst == 0) break;
      const Address record = addr;
      if (auto r = manager.step(name(), [&]() -> Result<void> { return manager.editor().create_data(record, edit::TypeSpec::stored(*record_type), model); }); !r) {
        manager.log(name(), "Failed during .dinit processing: " + r.error().message);
        break;
      }
      const std::uint64_t len = word(Address{addr.space, addr.offset + static_cast<std::uint64_t>(len_offset)}, 4).value_or(0);
      const std::uint64_t bits = word(Address{addr.space, addr.offset + static_cast<std::uint64_t>(bits_offset)}, 4).value_or(0);
      const std::uint64_t format = bits & 0x7f;
      // The pointer's reference goes into ROM: the destination's in data memory.
      for (const listing::ListingModel::Xref& x : model.references_from(record)) {
        if (x.from == record && x.op == 0 && x.primary) {
          (void)manager.step(name(), [&]() -> Result<void> { return manager.editor().remove_reference(record, x.to, 0); });
          break;
        }
      }
      (void)add_reference(manager, record, Address{data_space, *dst & 0xffff}, "DATA", manager.editor().analysis_source(), 0);
      offset += record_length;
      addr = Address{addr.space, addr.offset + static_cast<std::uint64_t>(record_length)};
      if (format != 0) {
        std::int64_t flex = 0;
        if (format == 1) {
          flex = static_cast<std::int64_t>(4 * ((len + 1) / 2));  // two bytes a ROM word
        } else if (format == 2) {
          flex = static_cast<std::int64_t>(4 * ((len + 2) / 3));  // three bytes a ROM word
        } else {
          manager.log(name(), "Invalid .dinit format value at " + program::ghidra_address_string(Address{record.space, record.offset + static_cast<std::uint64_t>(bits_offset)}));
          break;
        }
        if (flex < 0 || offset + flex > available) {
          manager.log(name(), "Invalid .dinit len value at " + program::ghidra_address_string(Address{record.space, record.offset + static_cast<std::uint64_t>(len_offset)}));
          break;
        }
        const Address data = addr;
        if (auto r = manager.step(name(), [&]() -> Result<void> {
              edit::TypeMaker maker(manager.editor());
              const edit::DataTypePtr byte = maker.builtin("ByteDataType");
              maker.release();
              if (!byte || byte->builtin == nullptr) return fail(Errc::Internal, "no byte type");
              return manager.editor().create_data(data, edit::TypeSpec::array(edit::TypeSpec::of(*byte->builtin), static_cast<int>(flex)), model);
            });
            !r) {
          manager.log(name(), "Failed during .dinit processing: " + r.error().message);
          break;
        }
        offset += flex;
        addr = Address{addr.space, addr.offset + static_cast<std::uint64_t>(flex)};
      }
    }
    return true;
  }

 private:
  [[nodiscard]] static const program::MemoryBlock* block_named(const program::Program& p, std::string_view name) {
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.name == name) return &b;
    }
    return nullptr;
  }
};

// --- PIC-18 ---------------------------------------------------------------------------------

constexpr std::array<std::string_view, 24> kPic18RegModifications = {"ADDWF", "ADDWFC", "ANDWF", "CLRF",  "COMF",   "DECF",  "DECFSZ", "DCFSNZ",
                                                                     "INCF",  "INCFSZ", "INFSNZ", "IORWF", "MOVWF",  "NEGF",  "RLCF",   "RLNCF",
                                                                     "RRCF",  "RRNCF",  "SETF",   "SUBFWB", "SUBWF", "SUBWFB", "SWAPF", "XORWF"};
constexpr std::array<std::string_view, 27> kPic18FRegs = {"ADDWF", "ADDWFC", "ANDWF", "CLRF",  "COMF",  "DECF",   "DECFSZ", "DCFSNZ", "INCF",
                                                          "INCFSZ", "INFSNZ", "IORWF", "LFSR",  "MOVF",  "MOVWF",  "NEGF",   "RLCF",   "RLNCF",
                                                          "RRCF",  "RRNCF",  "SETF",  "SUBFWB", "SUBWF", "SUBWFB", "SWAPF",  "TSTFSZ", "XORWF"};
constexpr std::array<std::string_view, 5> kPic18FRegBits = {"BCF", "BSF", "BTG", "BTFSC", "BTFSS"};

using BitNames = std::map<std::string_view, std::vector<const char*>>;

const BitNames& pic18_bit_names() {
  static const BitNames names = {
      {"STKPTR", {"SP0", "SP1", "SP2", "SP3", "SP4", nullptr, "STKUNF", "STKFUL"}},
      {"INTCON", {"RBIF", "INT0IF", "TMR0IF", "RBIE", "INT0IE", "TMR0IE"}},
      {"INTCON2", {"RBIP", nullptr, "TMR0IP", nullptr, "INTEDG2", "INTEDG1", "INTEDG0", "RBPU"}},
      {"INTCON3", {"INT1IF", "INT2IF", nullptr, "INT1IE", "INT2IE", nullptr, "INT1IP", "INT2IP"}},
      {"STATUS", {"C", "DC", "Z", "OV", "N"}},
      {"T0CON", {"T0PS0", "T0PS1", "T0PS2", "PSA", "T0SE", "T0CS", "T08BIT", "TMR0ON"}},
      {"OSCCON", {"SCS"}},
      {"LVDCON", {"LVDL0", "LVDL1", "LVDL2", "LVDL3", "LVDEN", "IRVST"}},
      {"WDTCON", {"SWDTE"}},
      {"RCON", {"!BOR", "!POR", "!PD", "!TO", "!RI", nullptr, "LWRT", "IPEN"}},
      {"T1CON", {"TMR1ON", "TMR1CS", "T1SYNC", "T1OSCEN", "T1CKPS0", "T1CKPS1", nullptr, "RD16"}},
      {"T2CON", {"T2CKPS0", "T2CKPS1", "TMR2ON", "T2OUTPS0", "T2OUTPS1", "T2OUTPS2", "T2OUTPS3"}},
      {"SSPSTAT", {"BF", "UA", "R!W", "S", "P", "D!A", "CKE", "SMP"}},
      {"SSPCON1", {"SSPM0", "SSPM1", "SSPM2", "SSPM3", "CKP", "SSPEN", "SSPOV", "WCOL"}},
      {"SSPCON2", {"SEN", "RSEN", "PEN", "RCEN", "ACKEN", "ACKDT", "ACKSTAT", "GCEN"}},
      {"ADCON0", {"ADON", nullptr, "GO!DONE", "CHS0", "CHS1", "CHS2", "ADCS0", "ADCS1"}},
      {"ADCON1", {"PCFG0", "PCFG1", "PCFG2", "PCFG3", nullptr, nullptr, "ADCS2", "ADFM"}},
      {"ADCON2", {"ADCS0", "ADCS1", "ADCS2", nullptr, nullptr, nullptr, nullptr, "ADFM"}},
      {"CCP1CON", {"CCP1M0", "CCP1M1", "CCP1M2", "CCP1M3", "DC1B0", "DC1B1"}},
      {"CCP2CON", {"CCP2M0", "CCP2M1", "CCP2M2", "CCP2M3", "DC2B0", "DC2B1"}},
      {"CCP3CON", {"CCP3M0", "CCP3M1", "CCP3M2", "CCP3M3", "DC3B0", "DC3B1"}},
      {"CVRCON", {"CVR0", "CVR1", "CVR2", "CVR3", "CVRSS", "CVRR", "CVROE", "CVREN"}},
      {"CMCON", {"CM0", "CM1", "CM2", "CIS", "C1INV", "C2INV", "C1OUT", "C2OUT"}},
      {"T3CON", {"TMR3ON", "TMR3CS", "T3SYNC", "T3CCP1", "T3CKPS0", "T3CKPS1", "T3CCP2", "RD16"}},
      {"PSPCON", {nullptr, nullptr, nullptr, nullptr, "PSPMODE", "IBOV", "OBF", "IBF"}},
      {"TXSTA1", {"TX9D", "TRMT", "BRGH", nullptr, "SYNC", "TXEN", "TX9", "CSRC"}},
      {"RCSTA1", {"RX9D", "OERR", "FERR", "ADDEN", "CREN", "SREN", "RX9", "SPEN"}},
      {"EECON1", {"RD", "WR", "WREN", "WRERR", "FREE", nullptr, "CFGS", "EEPGD"}},
      {"IPR3", {"CCP3IP", "CCP4IP", "CCP5IP", "TMR4IP", "TX2IP", "RC2IP"}},
      {"PIR3", {"CCP3IF", "CCP4IF", "CCP5IF", "TMR4IF", "TX2IF", "RC2IF"}},
      {"PIE3", {"CCP3IE", "CCP4IE", "CCP5IE", "TMR4IE", "TX2IE", "RC2IE"}},
      {"IPR2", {"CCP2IP", "TMR3IP", "LVDIP", "BCLIP", "EEIP", nullptr, "CMIP"}},
      {"PIR2", {"CCP2IF", "TMR3IF", "LVDIF", "BCLIF", "EEIF", nullptr, "CMIF"}},
      {"PIE2", {"CCP2IE", "TMR3IE", "LVDIE", "BCLIE", "EEIE", nullptr, "CMIE"}},
      {"IPR1", {"TMR1IP", "TMR2IP", "CCP1IP", "SSPIP", "TXIP", "RCIP", "ADIP", "PSPIP"}},
      {"PIR1", {"TMR1IF", "TMR2IF", "CCP1IF", "SSPIF", "TXIF", "RCIF", "ADIF", "PSPIF"}},
      {"PIE1", {"TMR1IE", "TMR2IE", "CCP1IE", "SSPIE", "TXIE", "RCIE", "ADIE", "PSPIE"}},
      {"MEMCON", {"WM0", "WM1", nullptr, nullptr, "WAIT0", "WAIT1", nullptr, "EBDIS"}},
      {"T4CON", {"T4CKPS0", "T4CKPS1", "TMR4ON", "T4OUTPS0", "T4OUTPS1", "T4OUTPS2", "T4OUTPS3"}},
      {"CCP4CON", {"CCP4M0", "CCP4M1", "CCP4M2", "CCP4M3", "DC4B0", "DC4B1"}},
      {"CCP5CON", {"CCP5M0", "CCP5M1", "CCP5M2", "CCP5M3", "DC5B0", "DC5B1"}},
      {"TXSTA2", {"TX9D", "TRMT", "BRGH", nullptr, "SYNC", "TXEN", "TX9", "CSRC"}},
      {"RCSTA2", {"RX9D", "OERR", "FERR", "ADDEN", "CREN", "SREN", "RX9", "SPEN"}},
  };
  return names;
}

/// The bit's equate on operand 1, where the register's bit has a name.
void bit_equate(Manager& manager, const BitNames& names, const std::string& reg, const program::Instruction& in, Address at) {
  const auto objects = op_objects(in, 1);
  if (objects.size() != 1 || objects[0]->kind != program::OpObject::Kind::Scalar) return;
  const auto bit = static_cast<std::size_t>(objects[0]->scalar.value);
  const auto it = names.find(reg);
  if (it == names.end() || bit >= it->second.size() || it->second[bit] == nullptr) return;
  add_bit_equate(manager, it->second[bit], static_cast<std::int64_t>(bit), at, 1);
}

/// Pic18Analyzer. Its blocks are walked from the entry points of their graph, each block's
/// children in address order (Java's come in an order its JVM-wide vertex counter decides).
class Pic18Analyzer final : public Analyzer {
 public:
  Pic18Analyzer() : Analyzer("PIC-18", "Analyzes PIC-18 instructions.", AnalyzerType::Instruction) {
    set_default_enabled(true);
    set_priority(priority::kDisassembly + 3);
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return p.language().processor == "PIC-18"; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    const program::Program& p = manager.program();
    Run run{manager, p.registers().find(".STKPTR"), p.registers().find("BSR"), p.registers().find("STKPTR"),
            RegisterContextBuilder(manager, p.registers().find("BSR"), false), {}};
    if (run.bsr == nullptr || run.stkptr == nullptr || run.stkptr0 == nullptr) return true;
    SimpleBlockModel blocks(manager.model());
    const Graph graph = build_graph(manager, blocks, set);
    std::set<std::size_t> completed;
    std::deque<std::size_t> todo;
    for (const std::size_t v : graph.entry_points()) {
      todo.push_back(v);
      completed.insert(v);
    }
    while (!todo.empty()) {
      if (manager.monitor().canceled()) return false;
      const std::size_t v = todo.front();
      todo.pop_front();
      block_added(run, *graph.vertices[v]);
      std::vector<std::size_t> children(graph.children[v].begin(), graph.children[v].end());
      std::ranges::sort(children, [&](std::size_t a, std::size_t b) { return graph.vertices[a]->first < graph.vertices[b]->first; });
      for (const std::size_t c : children) {
        if (completed.insert(c).second) todo.push_back(c);
      }
    }
    if (!run.disassembly.empty()) schedule_disassembly(manager, run.disassembly);
    return true;
  }

 private:
  struct Run {
    Manager& manager;
    const Register* stkptr0 = nullptr;
    const Register* bsr = nullptr;
    const Register* stkptr = nullptr;
    RegisterContextBuilder bsr_context;
    AddressSet disassembly;
  };

  /// DirectedGraph as buildGraph makes it: vertices in the order they're made, edges as added.
  struct Graph {
    std::vector<const CodeBlock*> vertices;
    std::map<Address, std::size_t> index;  ///< by the block's first start
    std::vector<std::vector<std::size_t>> children, parents;

    std::size_t vertex(const CodeBlock& b) {
      const Address key = b.starts.empty() ? b.first : b.starts.front();
      const auto [it, made] = index.emplace(key, vertices.size());
      if (made) {
        vertices.push_back(&b);
        children.emplace_back();
        parents.emplace_back();
      }
      return it->second;
    }
    /// getEntryPoints: the vertices nothing leads to, and of each strong component of what
    /// they don't reach that nothing outside leads to, its first made; in the order made.
    [[nodiscard]] std::vector<std::size_t> entry_points() const {
      const std::size_t n = vertices.size();
      std::vector<bool> reached(n, false);
      std::vector<std::size_t> stack;
      std::set<std::size_t> entries;
      for (std::size_t v = 0; v < n; ++v) {
        if (parents[v].empty()) {
          entries.insert(v);
          stack.push_back(v);
        }
      }
      // getDescendants: what the sources reach, the sources only where a cycle reaches them.
      std::vector<bool> descendant(n, false);
      while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t c : children[v]) {
          if (!descendant[c]) {
            descendant[c] = true;
            stack.push_back(c);
          }
        }
      }
      std::vector<std::size_t> rest;
      for (std::size_t v = 0; v < n; ++v) {
        if (!descendant[v]) rest.push_back(v);
      }
      if (!rest.empty()) {
        for (const std::vector<std::size_t>& component : strong_components(rest)) {
          const std::set<std::size_t> members(component.begin(), component.end());
          bool closed = true;
          for (const std::size_t v : component) {
            for (const std::size_t p : parents[v]) closed = closed && members.contains(p);
          }
          if (closed) entries.insert(*std::ranges::min_element(component));
        }
      }
      return {entries.begin(), entries.end()};
    }

   private:
    /// Tarjan's, over the subgraph of `among`.
    [[nodiscard]] std::vector<std::vector<std::size_t>> strong_components(const std::vector<std::size_t>& among) const {
      const std::set<std::size_t> in(among.begin(), among.end());
      std::map<std::size_t, int> index_of, low;
      std::vector<std::size_t> stack;
      std::set<std::size_t> on_stack;
      std::vector<std::vector<std::size_t>> out;
      int next = 0;
      std::function<void(std::size_t)> visit = [&](std::size_t v) {
        index_of[v] = low[v] = next++;
        stack.push_back(v);
        on_stack.insert(v);
        for (const std::size_t w : children[v]) {
          if (!in.contains(w)) continue;
          if (!index_of.contains(w)) {
            visit(w);
            low[v] = std::min(low[v], low[w]);
          } else if (on_stack.contains(w)) {
            low[v] = std::min(low[v], index_of[w]);
          }
        }
        if (low[v] == index_of[v]) {
          std::vector<std::size_t> component;
          std::size_t w = 0;
          do {
            w = stack.back();
            stack.pop_back();
            on_stack.erase(w);
            component.push_back(w);
          } while (w != v);
          out.push_back(std::move(component));
        }
      };
      for (const std::size_t v : among) {
        if (!index_of.contains(v)) visit(v);
      }
      return out;
    }
  };

  /// buildGraph: the blocks holding `set`, each to those of them its flows go to.
  static Graph build_graph(Manager& manager, SimpleBlockModel& blocks, const AddressSet& set) {
    listing::ListingModel& model = manager.model();
    std::vector<Address> entries;
    std::set<Address> entry_set;
    for (const Address& a : instructions_in(model, set)) {
      const CodeBlock* b = blocks.first_containing(a);
      if (b == nullptr || b->starts.empty()) continue;
      if (entry_set.insert(b->starts.front()).second) entries.push_back(b->starts.front());
    }
    Graph graph;
    // A HashSet<Address>'s order: the vertices are made in it.
    for (const Address& at : program::java_hash_order(entries)) {
      const CodeBlock* src = blocks.block_at(at);
      if (src == nullptr) continue;
      const std::size_t from = graph.vertex(*src);
      for (const BlockFlow& flow : blocks.destinations(*src)) {
        if (!entry_set.contains(flow.to) || flow.to == src->starts.front()) continue;
        const CodeBlock* dest = blocks.destination_of(flow);
        if (dest == nullptr) continue;
        const std::size_t to = graph.vertex(*dest);
        // getConnectedVertex looks at the first edge into the block only.
        if (graph.parents[to].empty() || graph.parents[to].front() != from) {
          graph.children[from].push_back(to);
          graph.parents[to].push_back(from);
        }
      }
    }
    return graph;
  }

  static void block_added(Run& run, const CodeBlock& block) {
    Manager& manager = run.manager;
    listing::ListingModel& model = manager.model();
    bool new_block = true;
    AddressSet body;
    body.add(block.first, block.last);
    for (const Address& a : instructions_in(model, body)) {
      const auto instr = instruction_at(model, a);
      if (!instr) continue;
      if (new_block) {
        start_new_block(run, *instr);
        new_block = false;
      }
      check_register_access(run, *instr);
      const std::string& mnemonic = instr->in.mnemonic;
      if (mnemonic == "MOVFF") {
        (void)markup_freg(run, *instr, 0, "READ");
        (void)markup_freg(run, *instr, 1, "WRITE");
      } else if (mnemonic == "MOVSF") {
        (void)markup_freg(run, *instr, 1, "WRITE");
      } else if (contains(kPic18FRegs, mnemonic)) {
        (void)markup_freg(run, *instr, 0, std::nullopt);
      } else if (contains(kPic18FRegBits, mnemonic)) {
        markup_freg_and_bit(run, *instr);
      }
      if (contains(kSwitchSkips, mnemonic)) add_skip_reference(run, *instr);
    }
    run.bsr_context.write_value(block.last);
  }

  static void add_skip_reference(Run& run, const Instr& instr) {
    Manager& manager = run.manager;
    listing::ListingModel& model = manager.model();
    const auto next_at = model.next_instruction(instr.address);
    if (!next_at) return;
    const auto next = instruction_at(model, *next_at);
    if (!next) return;
    const Address skip{next->max.space, next->max.offset + 1};
    (void)add_reference(manager, instr.address, skip, "CONDITIONAL_JUMP", manager.editor().analysis_source(), kMnemonic);
    run.disassembly.add(skip, skip);
    if (next->in.length != 2) {
      // The skip always skips two bytes: the disassembler's error at the offcut is no error.
      const Address offcut{next->address.space, next->address.offset + 2};
      (void)manager.step("Bookmark", [&]() -> Result<void> {
        auto removed = manager.editor().remove_bookmark(offcut, "Error", "Bad Instruction");
        if (!removed) return std::unexpected(removed.error());
        if (*removed) return manager.editor().set_bookmark(next->address, "Analysis", "Offcut Skip Detected", "");
        return {};
      });
    }
  }

  static void markup_freg_and_bit(Run& run, const Instr& instr) {
    if (instr.in.operands.size() != 3) return;
    const auto reg = markup_freg(run, instr, 0, std::nullopt);
    if (!reg) return;
    bit_equate(run.manager, pic18_bit_names(), *reg, instr.in, instr.address);
  }

  /// markupFRegInstruction: the register's reference, and its name if known.
  static std::optional<std::string> markup_freg(Run& run, const Instr& instr, std::size_t op, std::optional<std::string_view> ref_type) {
    Manager& manager = run.manager;
    const program::Program& p = manager.program();
    const auto objects = op_objects(instr.in, op);
    if (objects.size() != 1) return std::nullopt;
    Address addr;
    const Register* reg = nullptr;
    if (objects[0]->kind == program::OpObject::Kind::Register) {
      reg = objects[0]->reg;
      addr = register_address(*reg);
    } else if (objects[0]->kind == program::OpObject::Kind::Address) {
      addr = objects[0]->address;
      reg = p.registers().at(addr.space, addr.offset, 1);
    } else {
      if (!run.bsr_context.has_value()) return std::nullopt;
      const std::uint64_t offset = ((static_cast<std::uint64_t>(run.bsr_context.long_value()) & 0x0f) << 8) + objects[0]->scalar.value;
      const program::AddressSpace* data = p.addresses().find("DATA");
      if (data == nullptr) return std::nullopt;
      addr = Address{data, offset};
      reg = p.registers().at(data, offset, 0);
    }
    std::string_view type = "READ";
    const std::string& mnemonic = instr.in.mnemonic;
    if (ref_type) {
      type = *ref_type;
    } else if (mnemonic == "CLRF" || mnemonic == "MOVWF" || mnemonic == "LFSR") {
      type = "WRITE";
    } else if (contains(kPic18FRegBits, mnemonic)) {
      if (mnemonic == "BCF" || mnemonic == "BSF") type = "READ_WRITE";
    } else if (op == 0 && instr.in.operands.size() == 3 && representation_is(instr.in, 1, 'f')) {
      type = "READ_WRITE";
    }
    if (reg == run.stkptr) addr = register_address(*run.stkptr0);
    if (addr.space != nullptr && addr.space->is_memory()) (void)add_reference(manager, instr.address, addr, type, manager.editor().analysis_source(), static_cast<int>(op));
    return reg != nullptr ? std::optional(reg->name) : std::nullopt;
  }

  static bool start_new_block(Run& run, const Instr& instr) {
    listing::ListingModel& model = run.manager.model();
    const Address addr = instr.address;
    if (addr.offset == 0 || addr.offset == 0x8 || addr.offset == 0x18) {
      // Power-on reset or an interrupt: a wrong guess for an interrupt is the handler's to fix.
      run.bsr_context.set_value_at(instr, 0, true);
      return true;
    }
    if (run.bsr_context.set_value_from(instr, addr, true)) return true;
    if (const auto fall_from = model.fall_from(addr)) {
      if (run.bsr_context.set_value_from(instr, *fall_from, true)) return true;
    }
    for (const listing::ListingModel::Xref& x : references_to_exact(model, addr)) {
      if (x.from.space != nullptr && x.from.space->name == "CODE" && run.bsr_context.set_value_from(instr, x.from, true)) return true;
    }
    return false;
  }

  static void check_register_access(Run& run, const Instr& instr) {
    if (instr.in.operands.empty()) return;
    if (instr.in.mnemonic == "MOVLB") {
      handle_bsr_modification(run, instr);
      return;
    }
    const auto objects = op_objects(instr.in, 0);
    if (objects.empty()) return;
    const program::OpObject& o = *objects[0];
    if ((o.kind == program::OpObject::Kind::Register && o.reg == run.bsr) ||
        (o.kind == program::OpObject::Kind::Address && o.address == register_address(*run.bsr))) {
      handle_bsr_modification(run, instr);
    }
  }

  static void handle_bsr_modification(Run& run, const Instr& instr) {
    RegisterContextBuilder& bsr = run.bsr_context;
    bsr.write_value(instr.max);
    const std::string& mnemonic = instr.in.mnemonic;
    if (mnemonic == "CLRF") {
      bsr.set_value_at(instr, 0, false);
    } else if (mnemonic == "BSF") {
      (void)bsr.set_bit_at(instr, scalar_of(instr.in, 1), 0);
    } else if (mnemonic == "BCF") {
      (void)bsr.clear_bit_at(instr, scalar_of(instr.in, 1), 0);
    } else if (mnemonic == "BTG") {
      const auto s = scalar_of(instr.in, 1);
      if (s && bsr.has_value()) {
        const auto bitmask = static_cast<std::int8_t>(1 << s->value);
        std::int64_t value = bsr.long_value();
        value = (value & bitmask) == 0 ? static_cast<std::int8_t>(value | bitmask) : static_cast<std::int8_t>(value & ~bitmask);
        bsr.set_value_at(instr, value, false);
      } else {
        bsr.set_value_unknown();
      }
    } else if (mnemonic == "MOVLB") {
      if (const auto s = scalar_of(instr.in, 1)) {
        bsr.set_value_at(instr, static_cast<std::int64_t>(s->value), false);
      } else {
        bsr.set_value_unknown();
      }
    } else if (contains(kPic18RegModifications, mnemonic)) {
      if (instr.in.operands.size() == 3) {
        if (representation_is(instr.in, 1, 'f')) bsr.set_value_unknown();
      } else if (instr.in.operands.size() == 2) {
        bsr.set_value_unknown();
      }
    }
  }

  /// getReferencesTo(a): those to that very address.
  static std::vector<listing::ListingModel::Xref> references_to_exact(listing::ListingModel& model, Address a) {
    std::vector<listing::ListingModel::Xref> out;
    for (listing::ListingModel::Xref& x : model.references_to(a)) {
      if (x.to == a) out.push_back(std::move(x));
    }
    return out;
  }

  friend class Pic12Analyzer;
};

// --- PIC-12C5xx or PIC-16C5x --------------------------------------------------------------

constexpr std::array<std::string_view, 3> kPic12WModifications = {"ANDLW", "IORLW", "XORLW"};
constexpr std::array<std::string_view, 14> kPic12RegModifications = {"ADDWF", "ANDWF", "COMF", "DECF", "DECFSZ", "INCF", "INCFSZ",
                                                                     "IORWF", "MOVWF", "RLF",  "RRF",  "SUBWF",  "SWAPF", "XORWF"};
constexpr std::array<std::string_view, 16> kPic12FRegs = {"ADDWF", "ANDWF", "CLRF", "COMF", "DECF", "DECFSZ", "INCF", "INCFSZ",
                                                          "IORWF", "MOVF",  "MOVWF", "RLF", "RRF",  "SUBWF",  "SWAPF", "XORWF"};
constexpr std::array<std::string_view, 4> kPic12FRegBits = {"BCF", "BSF", "BTFSC", "BTFSS"};
constexpr std::array<std::string_view, 4> kPic12Skips = {"DECFSZ", "INCFSZ", "BTFSC", "BTFSS"};

/// Pic12Analyzer: a linear walk, a block's registers written where it ends.
class Pic12Analyzer final : public Analyzer {
 public:
  Pic12Analyzer() : Analyzer("PIC-12C5xx or PIC-16C5x", "Analyzes PIC 12-bit instructions (PIC-12C5xx or PIC-16C5x).", AnalyzerType::Instruction) {
    set_default_enabled(true);
    set_priority(priority::kDisassembly + 3);
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    return p.language_id() == "PIC-12:LE:16:PIC-12C5xx" || p.language_id() == "PIC-16:LE:16:PIC-16C5x";
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    const program::Program& p = manager.program();
    const auto reg = [&](std::string_view n) { return p.registers().find(n); };
    Run run{manager,
            reg("STATUS.0"),
            reg("FSR.0"),
            reg("PCL.0"),
            reg("STATUS"),
            reg("FSR"),
            reg("PCL"),
            reg("W"),
            RegisterContextBuilder(manager, reg("W"), false),
            RegisterContextBuilder(manager, reg("PA"), std::int64_t{0x3}),
            RegisterContextBuilder(manager, reg("FSR"), false),
            {}};
    if (run.status == nullptr || run.fsr == nullptr || run.pcl == nullptr) return true;
    listing::ListingModel& model = manager.model();
    bool new_block = true;
    std::optional<Address> fall_through_instr;
    for (const Address& a : instructions_in(model, set)) {
      if (manager.monitor().canceled()) return false;
      const auto instr = instruction_at(model, a);
      if (!instr) continue;
      if (fall_through_instr && a != *fall_through_instr) {
        const Address end{fall_through_instr->space, fall_through_instr->offset - 1};
        run.fsr_context.write_value(end);
        run.pa_context.write_value(end);
        new_block = true;
      }
      if (new_block) {
        start_new_block(run, *instr);
        new_block = false;
      }
      if (instr->flow.call || instr->flow.jump) handle_call_or_branch(run, *instr);
      if (!handle_w_modification(run, *instr)) check_register_access(run, *instr);
      const std::string& mnemonic = instr->in.mnemonic;
      if (contains(kPic12FRegs, mnemonic)) {
        (void)markup_freg(run, *instr);
      } else if (contains(kPic12FRegBits, mnemonic)) {
        markup_freg_and_bit(run, *instr);
      }
      fall_through_instr = fallthrough_of(model, *instr);
      if (instr->in.flow_type() == "UNCONDITIONAL_JUMP" || instr->flow.terminal || !fall_through_instr || !set.contains(*fall_through_instr)) {
        run.fsr_context.write_value(instr->max);
        run.pa_context.write_value(instr->max);
        new_block = true;
      }
    }
    if (!run.disassembly.empty()) schedule_disassembly(manager, run.disassembly);
    return true;
  }

 private:
  struct Run {
    Manager& manager;
    const Register* status0 = nullptr;
    const Register* fsr0 = nullptr;
    const Register* pcl0 = nullptr;
    const Register* status = nullptr;
    const Register* fsr = nullptr;
    const Register* pcl = nullptr;
    const Register* w = nullptr;
    RegisterContextBuilder w_context, pa_context, fsr_context;
    AddressSet disassembly;
  };

  /// getFallthrough: the next instruction, where it's what the instruction falls to.
  static std::optional<Address> fallthrough_of(listing::ListingModel& model, const Instr& instr) {
    const auto next = model.next_instruction(instr.address);
    if (next && instr.fall && *next == *instr.fall) return next;
    return std::nullopt;
  }

  static void markup_freg_and_bit(Run& run, const Instr& instr) {
    if (instr.in.operands.size() != 2) return;
    const auto reg = markup_freg(run, instr);
    if (!reg) return;
    static const BitNames names = {{"STATUS", {"C", "DC", "Z", "!PD", "!TO", "PA0", "PA1", "GPWUF"}},
                                   {"GPIO", {"GP0", "GP1", "GP2", "GP3", "GP4", "GP5", "SDA", "SCL"}}};
    bit_equate(run.manager, names, *reg, instr.in, instr.address);
  }

  static std::optional<std::string> markup_freg(Run& run, const Instr& instr) {
    Manager& manager = run.manager;
    const program::Program& p = manager.program();
    const auto objects = op_objects(instr.in, 0);
    if (objects.size() != 1) return std::nullopt;
    Address addr;
    const Register* reg = nullptr;
    if (objects[0]->kind == program::OpObject::Kind::Register) {
      reg = objects[0]->reg;
      addr = register_address(*reg);
    } else if (objects[0]->kind == program::OpObject::Kind::Address) {
      addr = objects[0]->address;
      reg = p.registers().at(addr.space, addr.offset, 1);
    } else {
      std::uint64_t offset = objects[0]->scalar.value;
      if ((offset & 0x1f) >= 0x10) {
        if (!run.fsr_context.has_value()) return std::nullopt;
        offset = (static_cast<std::uint64_t>(run.fsr_context.long_value()) & 0x60) + offset;
      }
      const program::AddressSpace* data = p.addresses().find("DATA");
      if (data == nullptr) return std::nullopt;
      addr = Address{data, offset};
      reg = p.registers().at(data, offset, 0);
    }
    std::string_view type = "READ";
    const std::string& mnemonic = instr.in.mnemonic;
    if (mnemonic == "CLRF" || mnemonic == "MOVWF") {
      type = "WRITE";
    } else if (contains(kPic12FRegBits, mnemonic)) {
      if (mnemonic == "BCF" || mnemonic == "BSF") type = "READ_WRITE";
    } else if (instr.in.operands.size() == 2 && representation_is(instr.in, 1, 'f')) {
      type = "READ_WRITE";
    }
    if (reg != nullptr && reg == run.status && run.status0 != nullptr) {
      addr = register_address(*run.status0);
    } else if (reg != nullptr && reg == run.fsr && run.fsr0 != nullptr) {
      addr = register_address(*run.fsr0);
    } else if (reg != nullptr && reg == run.pcl && run.pcl0 != nullptr) {
      addr = register_address(*run.pcl0);
    }
    if (addr.space != nullptr && addr.space->is_memory()) (void)add_reference(manager, instr.address, addr, type, manager.editor().default_source(), 0);
    return reg != nullptr ? std::optional(reg->name) : std::nullopt;
  }

  static void start_new_block(Run& run, const Instr& instr) {
    listing::ListingModel& model = run.manager.model();
    const Address at = instr.address;
    if (at.offset == 0) {
      // Power-on reset or an interrupt.
      run.fsr_context.set_value_at(instr, 0x60, true);
      run.pa_context.set_value_at(instr, 0, true);
      run.w_context.set_value_unknown();
      return;
    }
    run.fsr_context.set_value_from(instr, at, true);
    run.pa_context.set_value_from(instr, at, true);
    run.w_context.set_value_from(instr, at, true);
    const auto fall_from = model.fall_from(at);
    if (fall_from && model.is_instruction(*fall_from)) {
      // Unknown values carried down where they can be.
      run.fsr_context.set_value_from(instr, *fall_from, false);
      run.pa_context.set_value_from(instr, *fall_from, false);
      run.w_context.set_value_from(instr, *fall_from, false);
    } else {
      // Reached by a test that skips: its values carried down.
      if (at.offset >= 4) {
        const Address skip_from{at.space, at.offset - 4};
        for (const listing::ListingModel::Xref& x : references_from(model, skip_from, kMnemonic)) {
          if (x.to == at && x.type == "CONDITIONAL_JUMP") {
            run.pa_context.set_value_from(instr, skip_from, false);
            run.fsr_context.set_value_from(instr, skip_from, false);
            run.w_context.set_value_from(instr, skip_from, false);
            break;
          }
        }
      }
      // Reached by a CALL or GOTO through PA, the fall-through and the skip done above.
      if (!run.pa_context.has_value()) run.pa_context.set_value_at(instr, static_cast<std::int64_t>((at.offset / 2) >> 9), true);
    }
    // W and FSR at the block's start, from where it's reached.
    for (const listing::ListingModel::Xref& x : Pic18Analyzer::references_to_exact(model, at)) {
      if (run.fsr_context.has_value() && run.w_context.has_value()) break;
      if (x.from.space != nullptr && x.from.space->name == "CODE") {
        run.fsr_context.set_value_from(instr, x.from, false);
        run.w_context.set_value_from(instr, x.from, false);
      }
    }
  }

  static void handle_call_or_branch(Run& run, const Instr& instr) {
    Manager& manager = run.manager;
    const std::string& mnemonic = instr.in.mnemonic;
    if (mnemonic == "CALL" || mnemonic == "GOTO") {
      if (!run.pa_context.has_value()) return;
      const auto objects = op_objects(instr.in, 0);
      if (objects.size() != 1 || objects[0]->kind != program::OpObject::Kind::Scalar) return;
      const std::uint64_t offset = ((static_cast<std::uint64_t>(run.pa_context.long_value()) << 9) + objects[0]->scalar.value) * 2;
      const Address dest{instr.address.space, offset};
      (void)add_reference(manager, instr.address, dest, instr.flow.call ? "UNCONDITIONAL_CALL" : "UNCONDITIONAL_JUMP", manager.editor().default_source(), 0);
      disassemble_at(run, dest);
    } else if (contains(kPic12Skips, mnemonic)) {
      const Address skip{instr.address.space, instr.address.offset + 4};
      (void)add_reference(manager, instr.address, skip, "CONDITIONAL_JUMP", manager.editor().default_source(), kMnemonic);
      disassemble_at(run, skip);
    }
  }

  static void disassemble_at(Run& run, Address a) {
    if (!run.manager.model().is_instruction(a)) run.disassembly.add(a, a);
  }

  static bool handle_w_modification(Run& run, const Instr& instr) {
    const std::string& mnemonic = instr.in.mnemonic;
    bool unknown = false;
    if (mnemonic == "CLRW") {
      run.w_context.set_value_at(instr, 0, false);
      return true;
    }
    if (mnemonic == "MOVF") {
      unknown = true;
    } else if (mnemonic == "MOVLW") {
      if (const auto s = scalar_of(instr.in, 0)) {
        run.w_context.set_value_at(instr, static_cast<std::int64_t>(s->value), false);
        return true;
      }
      unknown = true;
    } else if (contains(kPic12RegModifications, mnemonic) && instr.in.operands.size() == 2) {
      if (representation_is(instr.in, 1, 'w')) {
        run.w_context.set_value_unknown();
        return true;
      }
    } else if (contains(kPic12WModifications, mnemonic)) {
      unknown = true;
    }
    if (unknown) {
      run.w_context.set_value_unknown();
      return true;
    }
    return false;
  }

  static void check_register_access(Run& run, const Instr& instr) {
    if (instr.in.operands.empty()) return;
    const auto objects = op_objects(instr.in, 0);
    if (objects.empty()) return;
    const program::OpObject& o = *objects[0];
    const auto is = [&](const Register* r) {
      return r != nullptr && ((o.kind == program::OpObject::Kind::Register && o.reg == r) || (o.kind == program::OpObject::Kind::Address && o.address == register_address(*r)));
    };
    if (is(run.status)) {
      handle_status_modification(run, instr);
    } else if (is(run.fsr)) {
      handle_fsr_modification(run, instr);
    }
  }

  static void handle_status_modification(Run& run, const Instr& instr) {
    RegisterContextBuilder& pa = run.pa_context;
    pa.write_value(instr.max);
    const std::string& mnemonic = instr.in.mnemonic;
    if (mnemonic == "CLRF") {
      pa.set_value_at(instr, 0, false);
    } else if (mnemonic == "BSF" || mnemonic == "BCF") {
      if (const auto s = scalar_of(instr.in, 1)) {
        const auto bit = static_cast<int>(s->value);
        if (bit == 5 || bit == 6) {
          (void)(mnemonic == "BSF" ? pa.set_bit_at(instr, bit - 5) : pa.clear_bit_at(instr, bit - 5));
        }
      }
    } else if (mnemonic == "MOVWF") {
      if (run.w_context.has_value()) {
        pa.set_value_at(instr, run.w_context.long_value() >> 5, false);
      } else {
        pa.set_value_unknown();
      }
    } else if (contains(kPic12RegModifications, mnemonic)) {
      if (instr.in.operands.size() == 2) {
        if (representation_is(instr.in, 1, 'f')) pa.set_value_unknown();
      } else if (instr.in.operands.size() == 1) {
        pa.set_value_unknown();
      }
    }
  }

  static void handle_fsr_modification(Run& run, const Instr& instr) {
    RegisterContextBuilder& fsr = run.fsr_context;
    fsr.write_value(instr.max);
    const std::string& mnemonic = instr.in.mnemonic;
    if (mnemonic == "CLRF") {
      fsr.set_value_at(instr, 0, false);
    } else if (mnemonic == "BSF") {
      if (!fsr.set_bit_at(instr, scalar_of(instr.in, 1), 0)) fsr.set_value_unknown();
    } else if (mnemonic == "BCF") {
      if (!fsr.clear_bit_at(instr, scalar_of(instr.in, 1), 0)) fsr.set_value_unknown();
    } else if (mnemonic == "INCF") {
      if (fsr.has_value()) {
        fsr.set_value_at(instr, fsr.long_value() + 1, false);
      } else {
        fsr.set_value_unknown();
      }
    } else if (mnemonic == "DECF") {
      if (fsr.has_value()) {
        fsr.set_value_at(instr, fsr.long_value() - 1, false);
      } else {
        fsr.set_value_unknown();
      }
    } else if (mnemonic == "MOVWF") {
      if (run.w_context.has_value()) {
        fsr.set_value_at(instr, run.w_context.long_value(), false);
      } else {
        fsr.set_value_unknown();
      }
    } else if (contains(kPic12RegModifications, mnemonic)) {
      if (instr.in.operands.size() == 2) {
        // INCF is taken not to reach FSR's bank bits.
        if (representation_is(instr.in, 1, 'f') && mnemonic != "INCF") fsr.set_value_unknown();
      } else if (instr.in.operands.size() == 1) {
        fsr.set_value_unknown();
      }
    }
  }
};

}  // namespace

bool add_pic_switch(Manager& manager, Address at, std::string& error) {
  const program::Program& p = manager.program();
  if (!pic_processor(p)) {
    error = "Only Sleigh PIC languages are supported!";
    return false;
  }
  listing::ListingModel& model = manager.model();
  const auto instr = instruction_at(model, at);
  bool ok = false;
  if (instr && instr->flow.jump && instr->flow.computed) {
    const Address after{instr->max.space, instr->max.offset + 1};
    ok = !model.defined_unit(after).has_value() && p.block_at(after) != nullptr;
  }
  if (!ok) {
    error = "Switch may only be created when current instruction modifies register PC/PCL\n and where the following code unit is clear.";
    return false;
  }
  PicSwitch work(manager);
  work.handle_add_switch(*instr);
  if (!work.follow_on(manager.analyzer("PIC Switch Tables"))) {
    error = "Failed to identify PIC switch code";
    return false;
  }
  return true;
}

void add_pic_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<Pic16Analyzer>());
  out.push_back(std::make_unique<PicSwitchAnalyzer>());
  out.push_back(std::make_unique<Pic24DInitAnalyzer>());
  out.push_back(std::make_unique<Pic18Analyzer>());
  out.push_back(std::make_unique<Pic12Analyzer>());
}

}  // namespace geryon::analysis
