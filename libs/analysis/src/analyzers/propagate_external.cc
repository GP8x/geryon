// WindowsPE x86 Propagate External Parameters (MicrosoftCodeAnalyzer's
// PropagateExternalParametersAnalyzer): at each call of an external function with parameters,
// directly or through a thunk, the pushes before the call commented with the parameters they pass;
// then where a pushed operand refers to memory, that address labeled and commented for the
// parameter, and made data of its type where nothing's defined.

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using edit::CommentKind;
using program::Address;
using program::AddressSet;

constexpr std::string_view kName = "WindowsPE x86 Propagate External Parameters";
constexpr std::string_view kPe = "Portable Executable (PE)";  // PeLoader.PE_NAME
constexpr std::string_view kBinary = "Raw Binary";            // BinaryLoader.BINARY_NAME

/// A NullPointerException out of the analyzer: the task's reported and analysis goes on.
class NullPointer : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// MemoryByteProvider over the default space: `count` bytes from `offset`, each in a block that
/// holds bytes; none where one isn't.
std::optional<std::vector<std::uint8_t>> read_default(const program::Program& p, std::uint64_t offset, int count) {
  const program::AddressSpace* space = p.addresses().default_space();
  std::vector<std::uint8_t> out;
  for (int i = 0; i < count; ++i) {
    const std::uint64_t at = offset + static_cast<std::uint64_t>(i);
    if (at < offset || at > space->max_offset()) return std::nullopt;
    const program::MemoryBlock* b = p.block_at(Address{space, at});
    if (b == nullptr) return std::nullopt;
    std::array<std::byte, 1> one{};
    if (!p.read_block(*b, at - b->start.offset, one)) return std::nullopt;
    out.push_back(static_cast<std::uint8_t>(one[0]));
  }
  return out;
}

std::uint32_t le32(const std::vector<std::uint8_t>& b, std::size_t at) {
  return static_cast<std::uint32_t>(b[at]) | static_cast<std::uint32_t>(b[at + 1]) << 8 | static_cast<std::uint32_t>(b[at + 2]) << 16 |
         static_cast<std::uint32_t>(b[at + 3]) << 24;
}

/// PEUtil.canAnalyze: a PE, or raw bytes starting with a DOS header (its 64 bytes read through
/// e_lfanew) whose e_lfanew holds the NT signature.
bool pe_can_analyze(const program::Program& p) {
  const std::string format = p.option("Program Information", "Executable Format").value_or("");
  if (format == kPe) return true;
  if (format != kBinary) return false;
  const auto magic = read_default(p, 0, 2);
  if (!magic || ((*magic)[0] | (*magic)[1] << 8) != 0x5a4d) return false;  // IMAGE_DOS_SIGNATURE
  const auto header = read_default(p, 0, 64);
  if (!header) return false;
  const auto lfanew = static_cast<std::int32_t>(le32(*header, 0x3c));
  if (lfanew < 0) return false;
  const auto nt = read_default(p, static_cast<std::uint64_t>(lfanew), 4);
  return nt && le32(*nt, 0) == 0x4550;  // IMAGE_NT_SIGNATURE
}

/// A parameter as getParameters gives it: its name and data type.
struct Param {
  std::string name;
  program::VarType type;
};

/// PushedParamInfo: a push commented for a parameter of the function it's passed to.
struct Pushed {
  std::string name;
  program::VarType type;
  Address address;
  std::string called;
};

/// A code unit as getCodeUnits gives it: an instruction, data or an undefined byte.
struct Unit {
  Address first;
  std::string mnemonic;  ///< an instruction's; empty for data and undefined bytes
};

class PropagateExternalParameters final : public Analyzer {
 public:
  PropagateExternalParameters()
      : Analyzer(std::string(kName),
                 "This analyzer uses external Windows function call parameter information to populate comments next to pushed parameters. In some cases, data "
                 "is labeled and commented as well",
                 AnalyzerType::Byte) {
    set_one_time();
    set_priority(priority::kDataTypePropagation + 5);  // DATA_TYPE_PROPOGATION.after() five times
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return pe_can_analyze(p); }

  Result<bool> added(Manager& manager, const AddressSet&) override {
    m_ = &manager;
    listing::ListingModel& model = manager.model();
    // getExternalSymbols, by address: each external function with parameters, at what refers to
    // it (Symbol.getReferences).
    std::vector<Address> externals;
    for (const auto& [address, f] : model.functions().external_entries()) externals.push_back(address);
    for (const Address& entry : externals) {
      const program::Function* f = model.function_at(entry);
      if (f == nullptr) continue;
      std::vector<Param> params;
      for (const program::Variable& v : model.functions().parameters(*f)) params.push_back({v.name, model.functions().data_type(v)});
      if (params.empty()) continue;
      const std::string name = model.symbols().name(*f->symbol);
      for (const Address& from : sources(entry)) {
        if (auto r = process_reference(from, params, name); !r) return std::unexpected(r.error());
      }
    }
    // The results, this run's and every earlier run's (the list is never emptied): what a pushed
    // operand refers to labeled, commented and given the parameter's type.
    for (std::size_t i = 0; i < results_.size(); ++i) {
      const Pushed info = results_[i];
      if (auto r = apply_result(info); !r) return std::unexpected(r.error());
    }
    return true;
  }

 private:
  listing::ListingModel& model() { return m_->model(); }
  edit::Editor& ed() { return m_->editor(); }

  /// getReferencesTo's order: where the references to an address come from (entry points' none).
  std::vector<Address> sources(Address to) {
    std::vector<Address> out;
    const auto& table = model().references().to();
    const auto it = table.find(to);
    if (it == table.end()) return out;
    for (const program::ReferenceTable::Source& s : it->second) {
      if (s.from.valid()) out.push_back(s.from);
    }
    return out;
  }

  /// processExternalFunction, for one reference: a thunk's jump to it, or a call of it.
  Result<void> process_reference(Address from, const std::vector<Param>& params, const std::string& name) {
    const program::Function* calling = model().function_containing(from);
    if (calling == nullptr) return {};
    auto mnemonic = mnemonic_at(from);
    if (!mnemonic) return std::unexpected(mnemonic.error());
    if (*mnemonic == "JMP" && calling->thunked) {
      // processThunkReference: the calls of the thunk.
      for (const Address& thunk_from : sources(calling->entry)) {
        const program::Function* thunk = model().function_containing(thunk_from);
        if (thunk == nullptr) continue;
        auto call = mnemonic_at(thunk_from);
        if (!call) return std::unexpected(call.error());
        if (*call != "CALL") continue;
        if (auto r = propagate_if_pushed(*thunk, thunk_from, params, name); !r) return r;
      }
    } else if (*mnemonic == "CALL") {
      return propagate_if_pushed(*calling, from, params, name);
    }
    return {};
  }

  Result<void> propagate_if_pushed(const program::Function& function, Address ref, const std::vector<Param>& params, const std::string& name) {
    UnitsBefore pushes(*this, function, ref);
    if (!has_enough_pushes(pushes, static_cast<int>(params.size()))) return {};
    UnitsBefore units(*this, function, ref);
    return propagate(params, units, name);
  }

  /// getCodeUnitAt(a).getMnemonicString(): none inside a code unit (a NullPointerException).
  Result<std::string> mnemonic_at(Address a) {
    const auto unit = model().defined_unit(a);
    if (unit && unit->first != a) throw NullPointer("no code unit at " + program::ghidra_address_string(a));
    if (!unit || !unit->instruction) return std::string();
    const program::InstructionReader::Stored* stored = model().instruction_reader().find(a);
    if (stored == nullptr) return std::string();
    auto in = model().instruction_reader().view(*stored);
    if (!in) return std::unexpected(in.error());
    return (*in)->mnemonic;
  }

  /// getCodeUnitsFromFunctionStartToRef: the code units starting in the function's body at or
  /// before the one before the reference's (getCodeUnitBefore), last first, one at a time.
  class UnitsBefore {
   public:
    UnitsBefore(PropagateExternalParameters& owner, const program::Function& function, Address ref) : owner_(owner) {
      listing::ListingModel& model = owner.model();
      // getCodeUnitBefore: the memory address before, and the code unit holding it.
      std::optional<Address> before;
      for (const AddressSet::Range& r : model.memory().ranges()) {
        if (r.first >= ref) break;
        before = r.last < ref ? r.last : Address{ref.space, ref.offset - 1};
      }
      if (!before) throw NullPointer("no code unit before " + program::ghidra_address_string(ref));
      const auto holding = model.defined_unit(*before);
      const Address previous = holding ? holding->first : *before;
      for (auto range = function.body.rbegin(); range != function.body.rend(); ++range) {
        if (range->first > previous) continue;
        ranges_.emplace_back(range->first, range->second > previous ? previous : range->second);
      }
      if (!ranges_.empty()) at_ = ranges_.front().second;
    }

    /// The next unit back, if any.
    std::optional<Unit> next() {
      listing::ListingModel& model = owner_.model();
      while (range_ < ranges_.size()) {
        const Address lo = ranges_[range_].first;
        Address a = at_;
        const auto unit = model.defined_unit(a);
        std::optional<Unit> out;
        if (unit && unit->first != a) {
          // Inside a unit: it's listed at its start, if that's in the body.
          if (unit->first >= lo) {
            at_ = unit->first;
            continue;
          }
        } else {
          out = Unit{a, {}};
          if (unit && unit->instruction) {
            auto m = owner_.mnemonic_at(a);
            if (m) out->mnemonic = std::move(*m);
          }
        }
        if (a == lo || (unit && unit->first < lo)) {
          if (++range_ < ranges_.size()) at_ = ranges_[range_].second;
        } else {
          at_ = Address{a.space, a.offset - 1};
        }
        if (out) return out;
      }
      return std::nullopt;
    }

   private:
    PropagateExternalParameters& owner_;
    std::vector<std::pair<Address, Address>> ranges_;  ///< the body at or before it, last first
    std::size_t range_ = 0;
    Address at_;
  };

  /// numParams: the parameters of the function a call's first reference goes to.
  int num_params(Address unit) {
    const auto& from = model().references().from();
    const auto it = from.find(unit);
    if (it == from.end() || it->second.empty()) return 0;
    const program::Function* f = model().referenced_function(it->second.front().to);
    return f != nullptr ? static_cast<int>(model().functions().parameters(*f).size()) : 0;
  }

  /// hasEnoughPushes: as many pushes as parameters before the start of the function, a call
  /// between them wanting its own as well.
  bool has_enough_pushes(UnitsBefore& units, int wanted) {
    int pushes = 0;
    while (pushes < wanted) {
      const std::optional<Unit> u = units.next();
      if (!u) break;
      if (u->mnemonic == "CALL") {
        wanted += num_params(u->first);
      } else if (u->mnemonic == "PUSH") {
        ++pushes;
      }
    }
    return pushes >= wanted;
  }

  /// propogateParams: each push commented for the parameter it passes, the pushes for a call in
  /// between skipped, and a labeled unit (a branch's target) the last looked at.
  Result<void> propagate(const std::vector<Param>& params, UnitsBefore& units, const std::string& called) {
    std::size_t index = 0;
    int skips = 0;
    while (index < params.size()) {
      const std::optional<Unit> next = units.next();
      if (!next) break;
      const Unit& u = *next;
      const bool branch = model().primary_symbol(u.first) != nullptr || model().has_dynamic_symbol(u.first);
      if (u.mnemonic == "CALL") {
        skips += num_params(u.first);
      } else if (u.mnemonic == "PUSH") {
        if (skips > 0) {
          --skips;
        } else {
          const Param& p = params[index];
          const std::string text = program::var_type_display(model().types(), p.type) + " " + p.name + " for " + called;
          if (auto r = set_comment(u.first, CommentKind::Eol, text); !r) return r;
          results_.push_back({p.name, p.type, u.first, called});
          ++index;
        }
      }
      if (branch) break;
    }
    return {};
  }

  /// SetCommentCmd: on the code unit holding the address, or the innermost data there; only a
  /// change is written.
  Result<void> set_comment(Address a, CommentKind kind, std::string text) {
    if (!model().memory().contains(a)) return {};
    const auto unit = model().defined_unit(a);
    Address at = a;
    if (unit) at = unit->instruction || unit->first == a ? unit->first : model().primitive_at(a).value_or(unit->first);
    std::erase(text, '\0');  // CommentUtils.sanitize
    auto now = ed().unit_comment(a, kind, model());
    if (!now) return std::unexpected(now.error());
    if (*now == text) return {};
    return m_->step(std::string(kName), [&]() -> Result<void> { return ed().set_comment(at, kind, text); });
  }

  /// The pushed operand's first reference, if it's to memory, labeled, commented and typed.
  Result<void> apply_result(const Pushed& info) {
    listing::ListingModel& m = model();
    const auto unit = m.defined_unit(info.address);
    if (!unit || !unit->instruction || unit->first != info.address) throw NullPointer("no instruction at " + program::ghidra_address_string(info.address));
    const program::InstructionReader::Stored* stored = m.instruction_reader().find(info.address);
    if (stored == nullptr) throw NullPointer("no instruction at " + program::ghidra_address_string(info.address));
    auto in = m.instruction_reader().view(*stored);
    if (!in) return std::unexpected(in.error());
    const program::Instruction& instruction = **in;
    if (instruction.operands.empty()) throw NullPointer("no operand 0");
    // getOperandRefType(0).isData: a push's operand is read, never a branch's or call's target.
    auto data = operand_ref_is_data(instruction);
    if (!data) return std::unexpected(data.error());
    if (!*data) return {};
    if (!address_reference_operand(instruction)) return {};
    // getReferencedAddress: the operand's first reference, to memory.
    std::optional<Address> referenced;
    const auto& from = m.references().from();
    if (const auto it = from.find(info.address); it != from.end()) {
      for (const program::Reference& r : it->second) {
        if (r.op != 0) continue;
        if (r.to.space->is_memory()) referenced = r.to;
        break;
      }
    }
    if (!referenced) return {};
    const Address to = *referenced;
    if (auto r = add_symbol(to, info.name + "_" + program::ghidra_address_string(to)); !r) return r;
    const std::string text = info.name + " parameter of " + info.called + "\n";
    if (auto r = create_comment(to, text, info.called); !r) return r;
    if (auto r = clear_undefined(to); !r) return r;
    return create_data(info, to);
  }

  /// getOperandRefType(0).isData: not the target of a branch or call in the instruction's p-code
  /// (a static operand's varnode; a dynamic one, through memory, when the flow's computed).
  Result<bool> operand_ref_is_data(const program::Instruction& in) {
    if (in.op_scalar.empty()) return true;
    if (in.op_scalar[0]) return true;  // a constant
    constexpr int kBranch = 4, kCbranch = 5, kBranchInd = 6, kCall = 7, kCallInd = 8, kReturn = 10;
    if (in.op_dynamic[0]) {
      const program::FlowTypeInfo flow = program::flow_type_info(in.proto_flow);
      return !(flow.computed && (flow.call || flow.jump));
    }
    std::string space;
    std::uint64_t offset = 0;
    if (const program::Register* reg = in.op_register[0]) {
      space = reg->space->name;
      offset = reg->offset;
    } else if (in.op_address[0]) {
      space = in.op_address[0]->space->name;
      offset = in.op_address[0]->offset;
    } else {
      return true;
    }
    auto ops = model().pcode_ops(in.address, false);
    if (!ops) return std::unexpected(ops.error());
    for (const lang::PcodeOpData& op : *ops) {
      if (op.code != kBranch && op.code != kCbranch && op.code != kBranchInd && op.code != kCall && op.code != kCallInd && op.code != kReturn) continue;
      if (!op.inputs.empty() && op.inputs[0].space == space && op.inputs[0].offset == offset) return false;
    }
    return true;
  }

  /// isAddressReferenceOperand(getOperandType(0)): ADDRESS (a static address, or a primary
  /// reference to memory, the stack or an external) with DATA, SCALAR or DYNAMIC.
  bool address_reference_operand(const program::Instruction& in) {
    const bool dynamic = in.op_dynamic.empty() || in.op_dynamic[0];
    const bool scalar = !dynamic && in.op_scalar[0].has_value();
    const bool static_address = !dynamic && in.op_address[0].has_value();
    bool address = static_address;
    const auto& from = model().references().from();
    if (const auto it = from.find(in.address); it != from.end()) {
      for (const program::Reference& r : it->second) {
        if (r.op != 0 || !r.primary) continue;
        if (r.to.space->is_stack() || r.to.space->type == program::SpaceType::External || r.to.space->is_memory()) address = true;
        break;
      }
    }
    return address && (static_address || scalar || dynamic);
  }

  /// addSymbol: a primary user-defined label, unless string data is there.
  Result<void> add_symbol(Address a, const std::string& name) {
    listing::ListingModel& m = model();
    const auto& all = m.defined_data();
    if (const auto it = all.find(a); it != all.end()) {
      if (program::string_data(m.program(), m.types(), m.data_settings(), it->second).has_string_value) return {};
    }
    return m_->step(std::string(kName), [&]() -> Result<void> {
      auto id = ed().create_label(a, name, 0, ed().user_source());
      if (!id) {
        // InvalidInputException: Msg.trace, nothing else.
        return id.error().code == Errc::Io || id.error().code == Errc::Internal ? Result<void>(std::unexpected(id.error())) : Result<void>();
      }
      auto primary = ed().set_primary(*id);
      if (!primary) return std::unexpected(primary.error());
      return {};
    });
  }

  /// createComment: a plate comment, or one added to a plate comment that doesn't name the
  /// called function.
  Result<void> create_comment(Address a, const std::string& text, const std::string& called) {
    const std::optional<std::string> plate = model().comment_at(a, static_cast<int>(CommentKind::Plate));
    if (!plate) return set_comment(a, CommentKind::Plate, text);
    if (plate->find(called) == std::string::npos) return set_comment(a, CommentKind::Plate, *plate + "\n" + text);
    return {};
  }

  /// clearUndefinedDataType: undefined data there cleared.
  Result<void> clear_undefined(Address a) {
    const auto& all = model().defined_data();
    const auto it = all.find(a);
    if (it == all.end() || !program::is_undefined_type(model().types(), it->second.type)) return {};
    return m_->step(std::string(kName), [&]() -> Result<void> { return ed().clear_code_units(a, a, false, model()); });
  }

  /// createData: CreateDataCmd with the parameter's type, where all of it is undefined.
  Result<void> create_data(const Pushed& info, Address a) {
    auto spec = type_spec(info.type);
    if (!spec) return std::unexpected(spec.error());
    if (!*spec) return {};
    const int length = type_length(info.type);
    if (length <= 0) return {};
    const std::uint64_t last = a.offset + static_cast<std::uint64_t>(length) - 1;
    if (last < a.offset || last > a.space->max_offset()) return {};
    if (!undefined(a, Address{a.space, last})) return {};  // don't overwrite existing data
    // "Error making data: …" goes to Msg.error alone.
    (void)m_->step(std::string(kName), [&]() -> Result<void> { return ed().apply_data(a, **spec, model(), edit::ClearData::Undefined); });
    return {};
  }

  /// Listing.isUndefined: all in memory, and no instruction or defined data in it.
  bool undefined(Address first, Address last) {
    bool in_memory = false;
    for (const AddressSet::Range& r : model().memory().ranges()) {
      if (r.first <= first && last <= r.last) in_memory = true;
    }
    return in_memory && !model().defined_unit(first) && model().defined_units(first, last).empty();
  }

  /// What the editor makes data of for a variable's type; none for one it can't.
  Result<std::optional<edit::TypeSpec>> type_spec(const program::VarType& t) {
    using K = program::VarType::Kind;
    switch (t.kind) {
      case K::Stored: return std::optional(edit::TypeSpec::stored(t.id));
      case K::Undefined: {
        auto b = ed().builtin_type("undefined" + std::to_string(t.size));
        if (!b) return std::optional<edit::TypeSpec>();
        return std::optional(*b);
      }
      case K::Pointer: {
        edit::TypeSpec target = edit::TypeSpec::stored(0);
        if (t.target) {
          auto inner = type_spec(*t.target);
          if (!inner) return std::unexpected(inner.error());
          if (!*inner) return std::optional<edit::TypeSpec>();
          target = **inner;
        }
        return std::optional(edit::TypeSpec::pointer(std::move(target), t.size));
      }
      default: return std::optional<edit::TypeSpec>();
    }
  }

  int type_length(const program::VarType& t) {
    using K = program::VarType::Kind;
    switch (t.kind) {
      case K::Stored: return t.id == 0 ? 1 : model().types().length(t.id);
      case K::Undefined: return t.size;
      case K::Pointer: return t.size != 0 ? t.size : model().program().pointer_size();
      default: return 0;
    }
  }

  Manager* m_ = nullptr;
  std::vector<Pushed> results_;  ///< kept from one run to the next, as Java's field is
};

}  // namespace

void add_propagate_external_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<PropagateExternalParameters>()); }

}  // namespace geryon::analysis
