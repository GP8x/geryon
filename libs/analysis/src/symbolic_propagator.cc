#include <algorithm>
#include <cstdlib>
#include <string_view>

#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;
using program::FlowTypeInfo;

namespace {

// PcodeOp's opcodes.
enum : int {
  kUnimplemented = 0,
  kCopy = 1,
  kLoad = 2,
  kStore = 3,
  kBranch = 4,
  kCBranch = 5,
  kBranchInd = 6,
  kCall = 7,
  kCallInd = 8,
  kCallOther = 9,
  kReturn = 10,
  kIntEqual = 11,
  kIntNotEqual = 12,
  kIntSLess = 13,
  kIntSLessEqual = 14,
  kIntLess = 15,
  kIntLessEqual = 16,
  kIntZExt = 17,
  kIntSExt = 18,
  kIntAdd = 19,
  kIntSub = 20,
  kIntCarry = 21,
  kIntSCarry = 22,
  kIntSBorrow = 23,
  kInt2Comp = 24,
  kIntNegate = 25,
  kIntXor = 26,
  kIntAnd = 27,
  kIntOr = 28,
  kIntLeft = 29,
  kIntRight = 30,
  kIntSRight = 31,
  kIntMult = 32,
  kIntDiv = 33,
  kIntSDiv = 34,
  kIntRem = 35,
  kIntSRem = 36,
  kBoolNegate = 37,
  kBoolXor = 38,
  kBoolAnd = 39,
  kBoolOr = 40,
  kSubpiece = 63,
  kSegmentOp = 67,
};

constexpr int kMaxExactInstructions = 100;
constexpr int kNotContinuing = -1;
constexpr int kMaxExtraInstructionFlow = 16;
constexpr int kMnemonic = -1;
constexpr int kUnknownStackChange = 0x7fffffff, kInvalidStackChange = 0x7ffffffe;
constexpr std::uint64_t kNoCall = ~std::uint64_t{0};

const std::uint64_t kMaskSize[] = {0xff, 0xff, 0xffff, 0xffffff, 0xffffffff, 0xffffffffff, 0xffffffffffff, 0xffffffffffffff, ~std::uint64_t{0}};

bool is_indirect(std::string_view type) { return type == "INDIRECTION" || type == "READ_IND" || type == "WRITE_IND" || type == "READ_WRITE_IND" || type == "DATA_IND"; }

std::uint64_t calc_mask(int size) { return size < 0 || size >= 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (8 * size)) - 1; }

/// AddressSpace.getOverlayAddress: into the instruction's overlay, where it's in one.
Address overlay_of(Address in, Address a) { return in.space->overlay_base == a.space ? Address{in.space, a.offset} : a; }

std::uint64_t key_of(Address a) { return a.offset ^ (static_cast<std::uint64_t>(a.space->space_id()) << 48); }

bool trace_references() {
  static const bool on = std::getenv("GERYON_TRACE_REFS") != nullptr;
  return on;
}

std::string traced(Address a) {
  char text[32];
  std::snprintf(text, sizeof text, "%0*llx", static_cast<int>(a.space->bits / 4), static_cast<unsigned long long>(a.offset));
  return text;
}

}  // namespace

SymbolicPropagator::SymbolicPropagator(Manager& manager, ContextEvaluator* evaluator)
    : manager_(manager), model_(manager.model()), program_(manager.program()), evaluator_(evaluator), context_(manager, evaluator) {
  pointer_size_ = std::min(program_.pointer_size(), 8);
  pointer_mask_ = kMaskSize[pointer_size_];
}

SymbolicPropagator::~SymbolicPropagator() = default;

void SymbolicPropagator::init_memory_spaces() {
  // Only the default spaces, code and data, and overlays of them.
  const program::AddressSpace* data = program_.default_data_space();
  const program::AddressSpace* code = program_.addresses().default_space();
  default_spaces_same_ = data == code;
  memory_spaces_.clear();
  for (const auto& owned : program_.addresses().spaces()) {
    const program::AddressSpace* space = owned.get();
    if (!space->is_loaded()) continue;
    if (space->overlay_base != nullptr) {
      if (space->overlay_base != data && space->overlay_base != code) continue;
    } else if (space != data && space != code) {
      continue;
    }
    if (space == code) {
      memory_spaces_.insert(memory_spaces_.begin(), space);
    } else {
      memory_spaces_.push_back(space);
    }
  }
}

Result<AddressSet> SymbolicPropagator::flow_constants(Address start, const AddressSet* restrict) {
  init_memory_spaces();
  context_.flow_to_address(Address{}, start);
  // Registers known by the program start out with their values.
  const program::ProgramContext& registers = model_.register_context();
  for (const program::Register* reg : registers.with_values()) {
    const auto value = registers.value(*reg, start);
    if (!value || !value->has_value()) continue;
    const Vn node = context_.register_varnode(*reg);
    const auto v = value->unsigned_value();
    context_.put_value(node, context_.create_constant(v, reg->min_bytes()), false);
  }
  context_.propagate_results(false);
  AddressSet done = flow(Address{}, start, restrict);
  if (auto r = flush(); !r) return std::unexpected(r.error());
  if (!status_) return std::unexpected(status_.error());
  return done;
}

std::vector<Op> SymbolicPropagator::converted(const std::vector<lang::PcodeOpData>& ops) {
  const auto convert = [&](const lang::PcodeVarnode& v) { return Vn{context_.space_named(v.space), v.offset, v.size, 0}; };
  std::vector<Op> out;
  out.reserve(ops.size());
  for (const lang::PcodeOpData& op : ops) {
    Op made;
    made.code = op.code;
    if (op.output) made.out = convert(*op.output);
    made.in.reserve(op.inputs.size());
    for (const lang::PcodeVarnode& v : op.inputs) {
      if (v.space_ref) {
        made.in.push_back(Vn{VarnodeContext::kConstantSpace, static_cast<std::uint64_t>(context_.space_named(v.space)), 8, 0});
      } else {
        made.in.push_back(convert(v));
      }
    }
    out.push_back(std::move(made));
  }
  return out;
}

std::optional<std::vector<Op>> SymbolicPropagator::injected_pcode(decomp::Queries::Inject kind, const std::string& name, const FlowInstruction& instruction, std::optional<Address> call, const std::vector<lang::PcodeVarnode>& inputs, const std::vector<lang::PcodeVarnode>& outputs) {
  const decomp::InjectLibrary* library = manager_.inject();
  const decomp::InjectLibrary::Payload* payload = library != nullptr ? library->find(kind, name) : nullptr;
  if (payload == nullptr) return std::nullopt;
  // A payload the specs mark dynamic is the language's to compute (JVM and Dalvik's callother
  // fixups, doCallOtherPcodeInjection), from the class or .dex file in the program.
  const decomp::ComputedPayloads* computed = payload->snippet < 0 && kind == decomp::Queries::Inject::CallOtherFixup ? manager_.computed() : nullptr;
  if (payload->snippet < 0 && computed == nullptr) return std::nullopt;
  lang::SnippetSite site;
  site.space = instruction.address.space->name;
  site.base = instruction.address.offset;
  site.next = site.base + static_cast<std::uint64_t>(instruction.fall_offset);
  site.call = call ? call->offset : 0;
  site.inputs = inputs;
  site.outputs = outputs;
  auto ops = computed != nullptr ? computed->callother(name, site, instruction.address) : model_.sleigh().snippet_pcode(payload->snippet, site);
  if (!ops) return std::nullopt;
  return converted(*ops);
}

std::optional<std::vector<Op>> SymbolicPropagator::call_fixup_pcode(const program::Function* function, const FlowInstruction& instruction) {
  if (function == nullptr) return std::nullopt;
  const program::Function& f = model_.functions().resolved(*function);
  if (!f.call_fixup) return std::nullopt;
  return injected_pcode(decomp::Queries::Inject::CallFixup, *f.call_fixup, instruction, function->entry, {}, {});
}

std::optional<std::vector<Op>> SymbolicPropagator::upon_return_pcode(const program::Function* function, std::optional<Address> target, const FlowInstruction& instruction) {
  const program::PrototypeModel* convention = function != nullptr ? model_.functions().convention(*function) : nullptr;
  if (convention == nullptr) convention = model_.functions().default_convention();
  if (convention == nullptr) return std::nullopt;
  return injected_pcode(decomp::Queries::Inject::CallMechanism, convention->name() + "@@inject_uponreturn", instruction, target, {}, {});
}

std::optional<std::vector<Op>> SymbolicPropagator::call_other_pcode(const FlowInstruction& instruction, const std::vector<Vn>& in, const OptVn& out) {
  const std::vector<std::string>& names = model_.user_op_names();
  if (in[0].offset >= names.size()) return std::nullopt;
  const std::string& name = names[static_cast<std::size_t>(in[0].offset)];
  const bool segment = name == "segment";
  const decomp::Queries::Inject kind = segment ? decomp::Queries::Inject::Executable : decomp::Queries::Inject::CallOtherFixup;
  const std::string payload = segment ? "segment_pcode" : name;
  const decomp::InjectLibrary* library = manager_.inject();
  if (library == nullptr || library->find(kind, payload) == nullptr) return std::nullopt;
  VarnodeContext& c = context_;
  std::vector<lang::PcodeVarnode> inputs, outputs;
  for (std::size_t i = 1; i < in.size(); ++i) {
    const OptVn value = c.value(in[i], true);
    if (!value || !c.is_constant(*value)) {
      // checkSegmentCallOther: a segment stays a COPY as long as it's symbolic.
      if (!segment || in.size() != 3) return std::nullopt;
      const OptVn inner = c.value(in[2], true);
      if (!inner || !c.is_symbolic(inner->space) || !c.is_register(in[1])) return std::nullopt;
      return std::vector<Op>{Op{kSegmentOp, out, in}};
    }
    inputs.push_back({"const", value->offset, value->size});
  }
  if (out) {
    const program::AddressSpace* space = c.space(out->space).real;
    if (space == nullptr) return std::nullopt;
    outputs.push_back({space->name, out->offset, out->size});
  }
  return injected_pcode(kind, payload, instruction, std::nullopt, inputs, outputs);
}

void SymbolicPropagator::read_instruction(FlowInstruction& made, Address a) {
  program::InstructionReader& reader = model_.instruction_reader();
  const program::InstructionReader::Stored* stored = reader.find(a);
  if (stored == nullptr) return;
  auto in = reader.view(*stored);
  if (!in) return;
  made.in = std::move(*in);
  made.stored = stored;
  made.address = a;
  made.max = {a.space, a.offset + static_cast<std::uint64_t>(made.in->length) - 1};
  made.info = program::flow_type_info(made.in->flow_type());
  made.fall = model_.fall_through(a);
  made.fall_offset = reader.fall_offset(*stored);
  if (auto ops = model_.pcode_ops(a, true)) made.ops = converted(*ops);
}

const FlowInstruction* SymbolicPropagator::instruction_at(Address a) {
  const std::uint64_t key = key_of(a);
  if (const auto it = instructions_.find(key); it != instructions_.end()) return it->second.get();
  std::shared_ptr<FlowInstruction> made;
  if (model_.instruction_reader().find(a) != nullptr) {
    made = std::make_shared<FlowInstruction>();
    read_instruction(*made, a);
    if (made->stored == nullptr) made.reset();
  }
  const FlowInstruction* out = made.get();
  instructions_[key] = std::move(made);
  return out;
}

void SymbolicPropagator::override_flow(const FlowInstruction& instruction, int flow_override) {
  overrides_.emplace_back(instruction.address, flow_override);
  if (!in_pcode_) settle_overrides();
}

void SymbolicPropagator::settle_overrides() {
  if (overrides_.empty()) return;
  if (auto r = flush(); !r) status_ = r;
  for (const auto& [at, flow_override] : std::exchange(overrides_, {})) {
    auto r = manager_.step("Set Flow Override", [&, at = at, flow_override = flow_override]() -> Result<void> { return manager_.editor().set_flow_override(at, flow_override, model_); });
    if (!r) status_ = r;
    // The p-code stays as it was first read.
    if (const auto found = instructions_.find(key_of(at)); found != instructions_.end() && found->second != nullptr) {
      std::vector<Op> ops = std::move(found->second->ops);
      read_instruction(*found->second, at);
      found->second->ops = std::move(ops);
    }
  }
}

void SymbolicPropagator::code_changed(const FlowInstruction& instruction) {
  const Address at = instruction.address;
  for (auto& [key, held] : instructions_) {
    if (held != nullptr) retired_.push_back(std::move(held));
  }
  instructions_.clear();
  // The one in hand goes on as what it's become.
  for (auto it = retired_.rbegin(); it != retired_.rend(); ++it) {
    if ((*it)->address != at) continue;
    if (model_.instruction_reader().find(at) != nullptr) read_instruction(**it, at);
    break;
  }
}

const FlowInstruction* SymbolicPropagator::instruction_containing(Address a) {
  if (const FlowInstruction* in = instruction_at(a)) return in;
  const auto start = model_.instruction_over(a);
  return start ? instruction_at(*start) : nullptr;
}

const program::Function* SymbolicPropagator::function_at(Address a) { return model_.function_at(a); }

void SymbolicPropagator::set_register(Address at, const program::Register& reg) {
  VarnodeContext& c = context_;
  c.flow_to_address(Address{}, at);
  const Vn value = c.create_varnode(0, c.register_space(reg), reg.bit_length / 8);
  c.put_value(c.register_varnode(reg), value, false);
  c.propagate_results(false);
  c.flow_end(at);
}

const std::vector<Address>& SymbolicPropagator::instruction_flows(const FlowInstruction& instruction) {
  // Kept from the first time it's asked, whatever's been added since.
  const auto [held, fresh] = flows_cache_.try_emplace(key_of(instruction.address));
  if (!fresh) return held->second;
  // InstructionDB.getFlows: its flow references, but for pointers to them.
  std::vector<Address>& out = held->second;
  for (const program::Reference& ref : references_from(instruction.address)) {
    const std::string type = model_.ref_type_name(ref.type);
    if (program::is_data_ref_type(type) || is_indirect(type)) continue;
    out.push_back(ref.to);
  }
  if (instruction.in->flow_override() == 4 && out.size() == 1) out.clear();
  return out;
}

void SymbolicPropagator::make_reference(const FlowInstruction& instruction, int op, const program::AddressSpace* space, std::uint64_t value, int size, const std::string& type, int pcode, bool known) {
  (void)make_reference(instruction, op, context_.space_of(space), value, size, type, pcode, known, false);
}

std::vector<program::Reference> SymbolicPropagator::references_from(Address a) {
  if (pending_from_.contains(a)) {
    if (auto r = flush(); !r) status_ = r;
  }
  const auto& from = model_.references().from();
  const auto it = from.find(a);
  return it != from.end() ? it->second : std::vector<program::Reference>{};
}

Result<void> SymbolicPropagator::flush() {
  if (pending_.empty()) return {};
  edit::Editor& editor = manager_.editor();
  const int source = model_.symbols().analysis_source;
  std::vector<Pending> list = std::move(pending_);
  pending_.clear();
  pending_from_.clear();
  // Data's made a step at a time, as each has to see the last: references go together.
  for (std::size_t i = 0; i < list.size();) {
    if (list[i].kind == Pending::Kind::Data || list[i].kind == Pending::Kind::PlainData) {
      if (auto r = create_undefined_data(manager_, list[i].to, list[i].op, list[i].kind == Pending::Kind::PlainData); !r) return r;
      ++i;
      continue;
    }
    std::size_t end = i;
    while (end < list.size() && list[end].kind != Pending::Kind::Data && list[end].kind != Pending::Kind::PlainData) ++end;
    auto r = manager_.step("Add References", [&]() -> Result<void> {
      for (std::size_t k = i; k < end; ++k) {
        const Pending& p = list[k];
        if (p.kind == Pending::Kind::Add) {
          if (auto w = editor.add_memory_reference(p.from, p.to, p.type, source, p.op); !w) return w;
        } else if (auto w = editor.remove_reference(p.from, p.to, p.op); !w) {
          return w;
        }
      }
      return {};
    });
    if (!r) return r;
    i = end;
  }
  return {};
}

void SymbolicPropagator::defer_data(Address at, int size, bool plain) { pending_.push_back({plain ? Pending::Kind::PlainData : Pending::Kind::Data, at, at, 0, size}); }

void SymbolicPropagator::add_operand_reference(const FlowInstruction& instruction, int op, Address to, const std::string& type) {
  pending_.push_back({Pending::Kind::Add, instruction.address, to, manager_.editor().ref_type(type), op});
  pending_from_.insert(instruction.address);
}

void SymbolicPropagator::push_flow(std::vector<SavedFlow>& stack, std::optional<std::string> flow_type, Address source, Address destination, int pcode_index, int continue_after) {
  stack.push_back({std::move(flow_type), source, destination, pcode_index, continue_after});
  context_.push_mem_state(pcode_index != 0);
}

AddressSet SymbolicPropagator::flow(Address from, Address start, const AddressSet* restrict) {
  if (trace_references()) std::fprintf(stderr, "OT flow %s\n", traced(start).c_str());
  visited_ = AddressSet{};
  // Jump targets that have become call targets, and might be on saved future flows.
  std::set<Address> do_not_flow_to;
  std::vector<SavedFlow> stack;
  push_flow(stack, std::nullopt, from, start, 0, kNotContinuing);
  canceled_ = false;
  std::map<Address, std::set<Address>> visited_map;
  while (!stack.empty()) {
    if (manager_.monitor().canceled() || canceled_) return visited_;
    const SavedFlow next_flow = std::move(stack.back());
    stack.pop_back();
    bool just_popped = true;
    std::optional<Address> next = next_flow.destination;
    const Address flow_from = next_flow.source;
    int pcode_start = next_flow.pcode_index;
    int continue_after = next_flow.continue_after;
    context_.pop_mem_state();
    if (next_flow.flow_type) {
      const FlowTypeInfo info = program::flow_type_info(*next_flow.flow_type);
      // An inlined call: only those are pushed.
      if (info.call) {
        AddressSet saved = visited_;
        const program::Function* f = function_at(*next);
        AddressSet body;
        for (const auto& [first, last] : f->body) body.add(first, last);
        (void)flow(next_flow.source, *next, &body);
        visited_ = std::move(saved);
        continue;
      }
      // A jump, to another function, is as a call.
      if (info.jump && !info.conditional) {
        const program::Function* f = function_at(*next);
        if (f != nullptr && std::ranges::none_of(f->body, [&](const auto& r) { return r.first <= start && start <= r.second; })) {
          context_.flow_start(*next);
          if (const FlowInstruction* in = instruction_at(flow_from)) function_side_effects(*in, *next);
          continue;
        }
      }
    }
    if (do_not_flow_to.contains(*next)) continue;
    const auto seen = visited_map.find(*next);
    if (seen != visited_map.end()) {
      if (seen->second.contains(flow_from)) continue;
      if (continue_after == kNotContinuing) continue_after = 0;
    } else if (continue_after == kNotContinuing && visited_.contains(*next)) {
      continue_after = 0;
    }
    visited_map[*next].insert(flow_from);
    context_.flow_to_address(from, *next);
    last_full_hash_ = 0;
    last_instr_code_ = -1;
    same_instr_count_ = 0;
    while (next) {
      if (manager_.monitor().canceled()) return visited_;
      context_.flow_start(*next);
      if (!visited_.contains(*next)) continue_after = kNotContinuing;
      if (restrict != nullptr && !restrict->contains(*next)) break;
      const FlowInstruction* in = instruction_at(*next);
      if (in == nullptr) break;
      if (same_instruction_run(*in)) break;
      const Address min_addr = in->address;
      Address max_addr = in->max;
      if (in->in->delay_slot_bytes > 0) max_addr = {min_addr.space, min_addr.offset + static_cast<std::uint64_t>(in->fall_offset) - 1};
      context_.set_current(in);
      const std::string original_flow = in->in->flow_type();
      if (evaluator_ != nullptr && evaluator_->evaluate_context_before(context_, *in)) return visited_;
      in_pcode_ = true;
      const bool go_on = apply_pcode(stack, *in, pcode_start, continue_after);
      in_pcode_ = false;
      settle_overrides();
      pcode_start = 0;
      if (evaluator_ != nullptr && evaluator_->evaluate_context(context_, *in)) return visited_;
      // Turned into a call: its targets, already pushed as flows, don't get its values.
      if (in->info.call && in->in->flow_type() != original_flow) {
        for (const Address& target : instruction_flows(*in)) {
          function_side_effects(*in, target);
          do_not_flow_to.insert(target);
        }
      }
      // If already hit a flow, only go on for a while, or until a call.
      if (visited_.contains(min_addr) && !just_popped) {
        continue_after = continue_after > kNotContinuing ? continue_after + 1 : 0;
        if (continue_after >= kMaxExtraInstructionFlow || in->info.call) break;
      }
      visited_.add(min_addr, max_addr);
      just_popped = false;
      context_.flow_end(min_addr);
      hit_code_flow_ = hit_code_flow_ || in->info.call || in->info.jump || in->info.terminal || !in->info.fall;
      next = go_on ? in->fall : std::nullopt;
    }
  }
  return visited_;
}

bool SymbolicPropagator::same_instruction_run(const FlowInstruction& in) {
  const int code = in.stored->prototype;
  if (last_instr_code_ == code) {
    if (last_full_hash_ == 0) {
      last_full_hash_ = 1;
    } else {
      const std::vector<std::uint8_t> bytes = model_.bytes(in.address, in.in->proto_length);
      std::size_t hash = std::hash<std::string_view>()(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size())) | 2;
      if (last_full_hash_ == 1) last_full_hash_ = hash;
      if (last_full_hash_ == hash) {
        if (++same_instr_count_ > kMaxExactInstructions) return true;
      } else {
        last_full_hash_ = 0;
        same_instr_count_ = 0;
      }
    }
  } else {
    same_instr_count_ = 0;
    last_full_hash_ = 0;
  }
  last_instr_code_ = code;
  return false;
}

bool SymbolicPropagator::apply_pcode(std::vector<SavedFlow>& stack, const FlowInstruction& instruction, int start_index, int continue_after) {
  if (instruction.ops.empty()) return true;  // a nop
  const std::vector<Op>* ops = &instruction.ops;
  std::vector<Op> replaced;
  std::set<Address> injected_targets;  // no injecting at a site twice
  bool injected = false;               // what's stored by injected code is nothing to go on
  const Address min_addr = instruction.address;
  auto count = static_cast<int>(ops->size());
  const auto inject = [&](int at, std::vector<Op> fresh) {
    // What's left to do goes after, as it's not to be lost.
    fresh.insert(fresh.end(), ops->begin() + at + 1, ops->end());
    replaced = std::move(fresh);
    ops = &replaced;
    count = static_cast<int>(ops->size());
    injected = true;
  };
  VarnodeContext& c = context_;
  constexpr bool must_clear = false;
  const auto same_size_constant = [&](const std::optional<std::int64_t>& v1, const OptVn& val, std::uint64_t result) -> OptVn {
    (void)v1;
    return c.create_constant(result, val->size);
  };
  for (int index = start_index; index < count; ++index) {
    const Op& op = (*ops)[static_cast<std::size_t>(index)];
    const std::vector<Vn>& in = op.in;
    OptVn out = op.out;
    OptVn val1, val2, val3, result, vt;
    std::optional<std::int64_t> c1, c2;
    bool suspect = false;
    switch (op.code) {
      case kCopy:
        if (c.is_memory(in[0]) && (c.register_at(in[0]) == nullptr)) make_reference(instruction, kMnemonic, in[0], "READ", op.code, true);
        c.copy(*out, in[0], must_clear);
        break;
      case kSegmentOp: {
        OptVn value = c.value(in[2], true);
        if (value && c.is_symbolic(value->space)) value = c.create_varnode(value->offset, value->space, out->size);
        c.put_value(out, value, must_clear);
        break;
      }
      case kLoad: {
        OptVn mem;
        val1 = c.value(in[0], true);
        val2 = c.value(in[1], true);
        if (val1 && val2) {
          suspect = c.is_suspect(*val2);
          vt = c.varnode(in[0], val2, out->size);
          if (vt) {
            add_load_store_reference(instruction, op.code, vt, in[0], in[1], "READ", !suspect);
            mem = c.value(vt, true);
          }
        }
        c.put_value(out, mem, must_clear);
        break;
      }
      case kStore: {
        OptVn offs = c.value(in[1], true, true);
        OptVn location;
        if (offs) {
          suspect = c.is_suspect(*offs);
          location = c.varnode(in[0], offs, in[2].size);
        }
        add_load_store_reference(instruction, op.code, location, in[0], in[1], "WRITE", !suspect);
        val3 = c.value(in[2], false);
        if (val3 && !injected) add_stored_references(instruction, location, *val3);
        c.put_value(location, val3, must_clear);
        break;
      }
      case kBranchInd: {
        val1 = c.value(in[0], true);
        if (val1) {
          suspect = c.is_suspect(*val1);
          vt = constant_or_external(min_addr, *val1);
          if (vt) make_reference(instruction, -1, *vt, instruction.in->flow_type(), op.code, !suspect);
        }
        // Even not knowing where, branch to any jump references already on it.
        c.propagate_results(true);
        for (const program::Reference& ref : references_from(min_addr)) {
          const FlowTypeInfo info = program::flow_type_info(model_.ref_type_name(ref.type));
          if (info.computed && info.jump) push_flow(stack, "UNCONDITIONAL_JUMP", ref.from, ref.to, 0, continue_after);
        }
        if (evaluator_ != nullptr && evaluator_->evaluate_destination(c, instruction)) {
          canceled_ = true;
          return false;
        }
        break;
      }
      case kCallInd:
      case kCall: {
        std::optional<Address> target;
        const program::Function* func = nullptr;
        if (op.code == kCallInd) {
          val1 = c.value(in[0], true);
          if (val1) {
            if (c.is_constant(*val1)) {
              suspect = c.is_suspect(*val1);
              target = Address{min_addr.space, (val1->offset * static_cast<std::uint64_t>(min_addr.space->word_size)) & min_addr.space->max_offset()};
            } else if (c.is_memory(*val1)) {
              target = resolve_function_reference(c.address_of(*val1));
            } else if (c.is_external(val1->space)) {
              target = c.address_of(*val1);
            }
            if (target) {
              const std::vector<program::Reference> refs = references_from(min_addr);
              // Not a read's reference replaced with a call to the same place.
              if (refs.empty() || refs.front().to != *target) {
                const Address old = *target;
                target = make_reference(instruction, kMnemonic, c.space_of(target->space), target->offset / static_cast<std::uint64_t>(target->space->word_size), val1->size, instruction.in->flow_type(), op.code, !suspect, false);
                if (!target) target = old;  // nulled out: already made
              }
            }
          }
        } else {
          target = c.address_of(in[0]);
        }
        if (target) {
          if (target->space->is_memory()) c.propagate_results(false);
          func = function_at(*target);
          if (func == nullptr && op.code == kCallInd) {
            const std::vector<program::Reference> refs = references_from(min_addr);
            if (!refs.empty()) {
              const std::string type = model_.ref_type_name(refs.front().type);
              if (program::is_data_ref_type(type) || is_indirect(type)) {
                target = refs.front().to;
                func = function_at(*target);
              }
            }
          }
        }
        // A call-fixup in the call's place, but only the once for a target.
        if (target && !injected_targets.contains(*target)) {
          if (auto fresh = call_fixup_pcode(func, instruction); fresh && !fresh->empty()) {
            injected_targets.insert(*target);
            inject(index, std::move(*fresh));
            index = -1;
            continue;
          }
        }
        // isInline: a thunk's is the thunked function's.
        if (func != nullptr && model_.functions().resolved(*func).is_inline()) {
          // The fall-through's p-code after the call, and the call first.
          push_flow(stack, "FALL_THROUGH", min_addr, func->entry, index + 1, continue_after);
          push_flow(stack, "UNCONDITIONAL_CALL", min_addr, func->entry, 0, continue_after);
          return false;
        }
        function_side_effects(instruction, target);
        // The calling convention's injection on the way back.
        if (auto fresh = upon_return_pcode(func, target, instruction); fresh && !fresh->empty()) {
          inject(index, std::move(*fresh));
          index = -1;
          continue;
        }
        break;
      }
      case kCallOther: {
        if (auto fresh = call_other_pcode(instruction, in, out)) {
          inject(index, std::move(*fresh));
          index = -1;
          continue;
        }
        if (out) c.put_value(out, c.create_bad(), must_clear);
        break;
      }
      case kBranch: {
        if (c.is_plain_constant(in[0])) {
          const int sequence = static_cast<int>(in[0].offset);
          if (sequence < 0) {
            index = count;  // no looping inside
            break;
          }
          index += sequence - 1;
          break;
        }
        c.propagate_results(true);
        push_flow(stack, "UNCONDITIONAL_JUMP", min_addr, overlay_of(min_addr, c.address_of(in[0])), 0, continue_after);
        return false;
      }
      case kCBranch: {
        const bool internal = c.is_plain_constant(in[0]);
        if (internal) {
          if (index + static_cast<int>(in[0].offset) >= count) c.propagate_results(false);
        } else if (c.is_memory(in[0])) {
          c.propagate_results(false);
        }
        const OptVn condition = c.value(in[1], false);
        if (condition) {
          c1 = c.constant(condition, false);
        } else {
          c1 = 0;  // no telling which way: the fall-through first
        }
        const bool follow_false = evaluator_ == nullptr || evaluator_->follow_false_conditional_branches();
        const bool met = c1 && *c1 != 0;
        if (met) {
          if (internal) {
            const int sequence = static_cast<int>(in[0].offset);
            if (sequence > 0) {
              if (follow_false) push_flow(stack, "FALL_THROUGH", min_addr, min_addr, index + 1, continue_after);
              index += sequence - 1;
            } else if (!follow_false) {
              index = count;
              break;
            }
          } else {
            if (follow_false) push_flow(stack, "FALL_THROUGH", min_addr, min_addr, index + 1, continue_after);
            push_flow(stack, "CONDITIONAL_JUMP", min_addr, overlay_of(min_addr, c.address_of(in[0])), 0, continue_after);
            return false;
          }
        } else if (internal) {
          const int sequence = static_cast<int>(in[0].offset);
          if (sequence > 0) {
            if (follow_false) push_flow(stack, "FALL_THROUGH", min_addr, min_addr, index + sequence, continue_after);
          } else if (!follow_false) {
            index = count;
            break;
          }
        } else if (follow_false) {
          push_flow(stack, "CONDITIONAL_JUMP", min_addr, overlay_of(min_addr, c.address_of(in[0])), 0, continue_after);
        }
        break;
      }
      case kReturn:
        val1 = c.value(in[0], true);
        if (val1 && evaluator_ != nullptr && evaluator_->evaluate_return(*val1, c, instruction)) {
          canceled_ = true;
          return false;
        }
        add_return_references(instruction);
        break;
      case kIntZExt:
      case kIntSExt:
        if (c.is_memory(in[0])) make_reference(instruction, kMnemonic, in[0], "READ", op.code, true);
        c.put_value(out, c.extend_value(*out, in, op.code == kIntSExt), must_clear);
        break;
      case kIntAdd:
        val1 = c.value(in[0], false, true);
        if (!val1) val1 = c.create_bad();
        val2 = c.value(in[1], false, true);
        if (!val2) val2 = c.create_bad();
        if (val1->equals(*val2)) {
          if (const auto v = c.constant(val1, true)) val1 = val2 = c.create_constant(static_cast<std::uint64_t>(*v), val1->size);
        }
        c.put_value(out, c.add(val1, val2), must_clear);
        break;
      case kIntSub:
        c.put_value(out, [&] {
          OptVn a = c.value(in[0], false, true), b = c.value(in[1], false, true);
          return c.subtract(a, b);
        }(), must_clear);
        break;
      case kIntCarry:
      case kIntSCarry:
      case kIntSBorrow:
        val1 = c.value(in[0], false, true);
        val2 = c.value(in[1], false, true);
        c1 = c.constant(val1, true);
        c2 = c.constant(val2, true);
        if (c1 && c2) {
          const auto a = static_cast<std::uint64_t>(*c1), b = static_cast<std::uint64_t>(*c2);
          const int bit = (in[0].size * 8 - 1) & 63;
          std::uint64_t r = 0;
          if (op.code == kIntCarry) {
            r = a > ((a + b) & calc_mask(in[0].size)) ? 1 : 0;
          } else if (op.code == kIntSCarry) {
            const std::uint64_t res = a + b;
            const std::uint64_t x = (static_cast<std::uint64_t>(static_cast<std::int64_t>(a) >> bit)) & 1, y = (static_cast<std::uint64_t>(static_cast<std::int64_t>(b) >> bit)) & 1;
            std::uint64_t s = (static_cast<std::uint64_t>(static_cast<std::int64_t>(res) >> bit)) & 1;
            s ^= x;
            r = s & (x ^ y ^ 1);
          } else {
            const std::uint64_t res = a - b;
            std::uint64_t x = (static_cast<std::uint64_t>(static_cast<std::int64_t>(a) >> bit)) & 1;
            const std::uint64_t y = (static_cast<std::uint64_t>(static_cast<std::int64_t>(b) >> bit)) & 1;
            std::uint64_t s = (static_cast<std::uint64_t>(static_cast<std::int64_t>(res) >> bit)) & 1;
            x ^= s;
            s = s ^ y ^ 1;
            r = x & s;
          }
          result = same_size_constant(c1, val1, r);
        }
        c.put_value(out, result, must_clear);
        break;
      case kInt2Comp:
        val1 = c.value(in[0], false, true);
        c1 = c.constant(val1, true);
        if (c1) result = c.create_constant(~(static_cast<std::uint64_t>(*c1) - 1) & calc_mask(in[0].size), val1->size);
        c.put_value(out, result, must_clear);
        break;
      case kIntNegate:
        val1 = c.value(in[0], false, true);
        c1 = c.constant(val1, true);
        if (c1) result = c.create_constant(~static_cast<std::uint64_t>(*c1), val1->size);
        c.put_value(out, result, must_clear);
        break;
      case kIntXor:
        if (c.is_register_kind(in[0]) && in[0].equals(in[1])) {
          result = c.create_constant(0, out->size);
        } else {
          val1 = c.value(in[0], false, true);
          val2 = c.value(in[1], false, true);
          c1 = c.constant(val1, true);
          c2 = c.constant(val2, true);
          if (c1 && c2) result = c.create_constant(static_cast<std::uint64_t>(*c1 ^ *c2), val1->size);
        }
        c.put_value(out, result, must_clear);
        break;
      case kIntAnd:
        val1 = c.value(in[0], false, true);
        val2 = c.value(in[1], false, true);
        c.put_value(out, c.and_(val1, val2), must_clear);
        break;
      case kIntOr:
        val1 = c.value(in[0], false, true);
        val2 = c.value(in[1], false, true);
        c.put_value(out, c.or_(val1, val2), must_clear);
        break;
      case kIntLeft:
        val1 = c.value(in[0], false, true);
        val2 = c.value(in[1], false, true);
        c.put_value(out, c.left(val1, val2), must_clear);
        break;
      case kIntRight:
      case kIntSRight:
      case kIntMult:
      case kIntDiv:
      case kIntSDiv:
      case kIntRem:
      case kIntSRem:
      case kIntLess:
      case kIntSLess:
      case kIntLessEqual:
      case kIntSLessEqual:
      case kIntEqual:
      case kIntNotEqual:
      case kBoolXor:
      case kBoolAnd:
      case kBoolOr: {
        const bool first_signed = op.code == kIntSRight || op.code == kIntMult || op.code == kIntSDiv || op.code == kIntSRem || op.code == kIntSLess || op.code == kIntSLessEqual;
        const bool second_signed = op.code == kIntMult || op.code == kIntSDiv || op.code == kIntSRem || op.code == kIntSLess || op.code == kIntSLessEqual;
        val1 = c.value(in[0], first_signed, true);
        val2 = c.value(in[1], second_signed, true);
        c1 = c.constant(val1, true);
        c2 = c.constant(val2, true);
        if (c1 && c2) {
          const std::int64_t a = *c1, b = *c2;
          const auto ua = static_cast<std::uint64_t>(a), ub = static_cast<std::uint64_t>(b);
          std::optional<std::uint64_t> r;
          switch (op.code) {
            case kIntRight: r = ua >> (ub & 63); break;
            case kIntSRight: r = static_cast<std::uint64_t>(a >> (ub & 63)); break;
            case kIntMult: r = ua * ub; break;
            case kIntDiv:
              if (b != 0) r = ua / ub;
              break;
            case kIntSDiv:
              if (b != 0) r = b == -1 ? 0 - ua : static_cast<std::uint64_t>(a / b);
              break;
            case kIntRem:
              if (b != 0) r = ua % ub;
              break;
            case kIntSRem:
              if (b != 0) r = b == -1 ? 0 : static_cast<std::uint64_t>(a % b);
              break;
            case kIntLess: r = ua < ub ? 1 : 0; break;
            case kIntSLess: r = a < b ? 1 : 0; break;
            case kIntLessEqual: r = ua <= ub ? 1 : 0; break;
            case kIntSLessEqual: r = a <= b ? 1 : 0; break;
            // The two are compared as objects: only those Long.valueOf caches are ever the same.
            case kIntEqual: r = a == b && a >= -128 && a <= 127 ? 1 : 0; break;
            case kIntNotEqual: r = a == b && a >= -128 && a <= 127 ? 0 : 1; break;
            case kBoolXor: r = ua ^ ub; break;
            case kBoolAnd: r = ua & ub; break;
            default: r = ua | ub; break;
          }
          if (r) result = c.create_constant(*r, val1->size);
        }
        c.put_value(out, result, must_clear);
        break;
      }
      case kSubpiece: {
        val1 = c.value(in[0], true, true);
        val2 = c.value(in[1], true, true);
        c2 = c.constant(val2, true);
        if (val1 && c2) {
          const std::int64_t sub_byte = 8 * *c2;
          if (c.is_symbol(*val1) && sub_byte == 0 && out->size == min_addr.space->pointer_size()) {
            // Downcasting to use as a pointer: it's already an offset.
            result = val1;
          } else if (out->size <= 8) {
            c1 = c.constant(val1, true);
            if (c1) result = c.create_constant(static_cast<std::uint64_t>(*c1 >> (sub_byte & 63)) & kMaskSize[out->size], out->size);
          }
        }
        c.put_value(out, result, must_clear);
        break;
      }
      case kBoolNegate:
        val1 = c.value(in[0], false, true);
        c1 = c.constant(val1, true);
        if (c1) result = c.create_constant(*c1 == 0 ? 1 : 0, val1->size);
        c.put_value(out, result, must_clear);
        break;
      default:
        if (out) c.put_value(out, std::nullopt, false);
        break;
    }
  }
  c.propagate_results(true);
  return true;
}

OptVn SymbolicPropagator::constant_or_external(Address at, const Vn& value) {
  if (context_.is_external(value.space)) return value;
  const auto v = context_.constant(value, true);
  if (!v) return std::nullopt;
  return context_.varnode(context_.space_of(at.space), static_cast<std::uint64_t>(*v), 0);
}

void SymbolicPropagator::function_side_effects(const FlowInstruction& instruction, std::optional<Address> target) {
  VarnodeContext& c = context_;
  const program::Function* target_func = target ? function_at(*target) : nullptr;
  const std::optional<Address> fall = instruction.fall;
  // A call right below is ignored; otherwise what it changes is forgotten.
  if (!fall || !target || target->offset != fall->offset) {
    if (check_param_refs_ && evaluator_ != nullptr && evaluator_->evaluate_reference(c, instruction, kUnimplemented, target.value_or(Address{}), 0, "UNCONDITIONAL_CALL")) {
      add_param_references(target_func, target, instruction);
    }
    for (const Vn& v : c.return_varnodes(target_func)) c.put_value(v, c.create_bad(), false);
    for (const Vn& v : c.killed_varnodes(target_func)) c.put_value(v, c.create_bad(), false);
  }
  if (target_func != nullptr && model_.functions().resolved(*target_func).is_inline()) return;
  if (target_func != nullptr && model_.functions().resolved(*target_func).noreturn()) c.propagate_results(false);
  const OptVn out_stack = c.stack_varnode();
  if (!out_stack) return;
  const int purge = stack_override(instruction.address, purge_of(target_func));
  if (purge == kUnknownStackChange || purge == kInvalidStackChange) {
    OptVn current;
    if (fall) {
      // Any flow here may have found a good stack value right after this function.
      if (const std::vector<Address>* from = c.known_flow_to(*fall)) {
        for (const Address& known : *from) {
          current = c.register_varnode_value(*c.stack_register(), *fall, false);
          if (current) break;
          (void)known;
        }
      }
    }
    if (current) {
      c.put_value(out_stack, current, false);
    } else if (instruction.in->length != 1) {
      c.put_value(out_stack, std::nullopt, false);
    }
  } else if (purge != 0) {
    const Vn purge_var = c.create_constant(static_cast<std::uint64_t>(static_cast<std::int64_t>(purge)), out_stack->size);
    const OptVn val = c.value(out_stack, true, true);
    OptVn sum;
    if (val) sum = c.add(val, purge_var);
    c.put_value(out_stack, sum, false);
  }
}

std::optional<Address> SymbolicPropagator::resolve_function_reference(Address a) {
  std::optional<Address> external;
  for (const program::Reference& ref : references_from(a)) {
    if (ref.to.space->type == program::SpaceType::External) {
      external = ref.to;
    } else if (ref.to.space->is_memory() && program::flow_type_info(model_.ref_type_name(ref.type)).call) {
      return ref.to;
    }
  }
  return external;
}

int SymbolicPropagator::purge_of(const program::Function* function) const {
  // getFunctionPurge, then getDefaultStackDepthChange; a thunk's convention and purge are its
  // thunked function's.
  const program::FunctionManager& functions = model_.functions();
  if (function != nullptr) function = &functions.resolved(*function);
  const program::PrototypeModel* model = function != nullptr ? functions.known_convention(*function) : nullptr;
  if (model == nullptr) model = functions.default_convention();
  if (model == nullptr) return kUnknownStackChange;
  int depth = kUnknownStackChange;
  if (function != nullptr && function->purge != kUnknownStackChange && function->purge != kInvalidStackChange) depth = function->purge;
  const int shift = model->stackshift();
  if (model->extrapop() != program::PrototypeModel::kUnknownExtrapop) return shift;
  if (depth == kUnknownStackChange || depth == kInvalidStackChange) return kUnknownStackChange;
  return shift + depth;
}

int SymbolicPropagator::stack_override(Address at, int purge) const {
  const auto change = model_.stack_depth_change(at);
  if (!change) return purge;
  if (purge == kUnknownStackChange || purge == kInvalidStackChange) return static_cast<int>(*change);
  return purge + static_cast<int>(*change);
}

void SymbolicPropagator::add_param_references(const program::Function* func, std::optional<Address> target, const FlowInstruction& instruction) {
  if (!check_param_refs_) return;
  const program::FunctionManager& functions = model_.functions();
  const program::SymbolTable& symbols = model_.symbols();
  const program::PrototypeModel* convention = functions.default_convention();
  std::vector<program::Variable> params;
  int extra_param = -1;
  int signature_source = symbols.default_source;
  if (func != nullptr) {
    if (const program::PrototypeModel* own = functions.known_convention(*func)) convention = own;
    params = functions.parameters(*func);
    // In a class, params could be off by a `this` not set.
    const program::Symbol* parent = symbols.find(symbols.parent_namespace(*func->symbol));
    if (parent != nullptr && parent->type == symbols.class_type) {
      const program::PrototypeModel* this_call = functions.conventions().find("__thiscall");
      if (convention != this_call) extra_param = static_cast<int>(params.size());
    }
    signature_source = functions.signature_source(*func);
  } else if (check_param_pointer_refs_) {
    return;  // can't check for pointer types
  }
  const std::int64_t call_offset = target ? static_cast<std::int64_t>(target->offset) : -1;
  const bool assigned = signature_source != symbols.default_source;
  const bool trust = assigned || !params.empty();
  if (trust && !functions.resolved(*func).varargs()) {
    for (const program::Variable& p : params) {
      const program::VarType type = functions.data_type(p);
      const program::DataTypeManager& types = model_.types();
      const program::DataTypeRecord* record = type.kind == program::VarType::Kind::Stored && type.id != 0 ? types.find(types.typedef_base(type.id)) : nullptr;
      const bool pointer = type.kind == program::VarType::Kind::Pointer || (record != nullptr && (record->kind == program::TypeKind::Pointer || (record->builtin != nullptr && record->builtin->kind == "pointer")));
      // What's passed on is the parameter's type, or a typedef's base where it isn't a pointer.
      program::VarType passed = type;
      if (!pointer) {
        if (check_param_pointer_refs_) continue;
        // An undefined, or an int, could still be a pointer.
        const bool undefined = type.kind == program::VarType::Kind::Undefined || (type.kind == program::VarType::Kind::Stored && type.id == 0) ||
                               (record != nullptr && record->builtin != nullptr && record->builtin->repr.starts_with("Undefined"));
        const bool integer = record != nullptr && record->builtin != nullptr && record->builtin->class_name == "ghidra.program.model.data.IntegerDataType";
        if (!undefined && !integer) continue;
        if (type.kind == program::VarType::Kind::Stored && type.id != 0) passed = program::VarType::stored(types.typedef_base(type.id));
      }
      storage_reference(instruction, true, p.storage, call_offset, &passed);
    }
    if (extra_param != -1) {
      const program::VariableStorage storage = convention->arg_location(extra_param, pointer_size_);
      if (!storage.is_stack()) storage_reference(instruction, true, storage, call_offset);
    }
  } else if (!check_param_pointer_refs_) {
    // None defined: the first few places a parameter could be.
    for (int pi = 0; pi < 8; ++pi) {
      const program::VariableStorage storage = convention->arg_location(pi, pointer_size_);
      if (storage.is_stack()) continue;
      storage_reference(instruction, true, storage, call_offset);
    }
  }
}

void SymbolicPropagator::add_return_references(const FlowInstruction& instruction) {
  if (!check_return_refs_) return;
  const program::FunctionManager& functions = model_.functions();
  const program::Function* func = functions.containing(instruction.address);
  const program::PrototypeModel* convention = nullptr;
  const int pointer = program_.pointer_size();
  if (func != nullptr) {
    convention = functions.known_convention(*func);
    // getReturnType: what the return holds, a pointer for what's returned through one and
    // nothing where the hidden pointer isn't handed back.
    const program::VarType type = functions.data_type(functions.return_value(*func), true);
    using Kind = program::VarType::Kind;
    const bool unset = type.kind == Kind::Stored && type.id == 0;  // DefaultDataType
    const int length = type.kind == Kind::Stored    ? model_.types().length(type.id)
                       : type.kind == Kind::Pointer ? (type.size != 0 ? type.size : model_.types().organization().pointer_size)
                       : type.kind == Kind::Undefined ? type.size
                                                      : 0;
    if (!unset && length < pointer) return;
  }
  if (convention == nullptr) convention = functions.default_convention();
  // Only what fits in a pointer.
  storage_reference(instruction, false, convention->return_location(pointer), 0);
}

void SymbolicPropagator::add_load_store_reference(const FlowInstruction& instruction, int pcode, const OptVn& location, const Vn& space, const Vn& assigning, const char* type, bool known) {
  if (!location) return;
  VarnodeContext& c = context_;
  const int op = operand_assigning(instruction, assigning);
  if (instruction.info.call) {
    make_reference(instruction, op, *location, type, pcode, known);
    return;
  }
  if (c.is_symbolic(location->space) && evaluator_ != nullptr && !c.is_stack_symbolic(*location)) {
    // Maybe a large constant offset from the symbolic space.
    const auto real = c.space(static_cast<int>(space.offset)).real;
    const std::uint64_t offset = real != nullptr ? location->offset & real->max_offset() : location->offset;
    const ContextEvaluator::Constant answer = evaluator_->evaluate_constant(c, instruction, pcode, offset, 0, real, type);
    if (answer.allow && real != nullptr) {
      const Address fresh = answer.target.value_or(Address{real, offset});
      make_reference(instruction, kMnemonic, c.space_of(fresh.space), fresh.offset, 0, "DATA", pcode, false, false);
      return;
    }
  }
  make_reference(instruction, op, *location, type, pcode, known);
}

int SymbolicPropagator::operand_assigning(const FlowInstruction& instruction, const Vn& assigning) const {
  if (!context_.is_unique(assigning)) return -1;
  for (std::size_t i = 0; i < instruction.in->op_outputs.size(); ++i) {
    for (const auto& [offset, size] : instruction.in->op_outputs[i]) {
      if (offset == assigning.offset && size == assigning.size) return static_cast<int>(i);
    }
  }
  return -1;
}

void SymbolicPropagator::add_stored_references(const FlowInstruction& instruction, const OptVn& storage, const Vn& value) {
  if (!check_stored_refs_) return;
  if (storage && context_.is_register_kind(*storage)) return;  // a register isn't a reference
  if (!context_.is_constant(value)) return;
  make_reference(instruction, -1, -1, value.offset, 0, "DATA", kStore, false, false);
}

void SymbolicPropagator::storage_reference(const FlowInstruction& instruction, bool with_convention, const program::VariableStorage& storage, std::int64_t call_offset,
                                           const program::VarType* data_type) {
  VarnodeContext& c = context_;
  std::optional<Address> last;
  std::uint64_t value = 0;
  if (storage.is_stack()) {
    if (!with_convention) return;
    const program::Varnode& s = storage.varnodes.front();
    const OptVn stack = c.stack_varnode();
    const OptVn stack_val = c.value(stack, false);
    if (!stack_val) return;
    const Vn real = c.create_varnode(stack_val->offset + s.address.offset, stack_val->space, s.address.space->pointer_size());
    const OptVn held = c.value(real, true);
    if (!held || !c.is_constant(*held)) return;
    value = held->offset;
    last = c.last_set(real);
  } else if (storage.varnodes.size() == 1 && storage.varnodes.front().address.space->type == program::SpaceType::Register) {
    const program::Varnode& v = storage.varnodes.front();
    const program::Register* reg = program_.registers().at(v.address.space, v.address.offset, v.size);
    if (reg == nullptr) return;
    const auto held = c.register_value(*reg);
    if (!held) return;
    value = *held;
    last = c.last_set(*reg, held);
    // A delay slot's in the way: check the value's what it was set to.
    if (last && instruction.in->delay_slot_bytes > 0) {
      const auto then = c.register_value_at(*reg, *last);
      if (!then || *then != *held) last = instruction.max;
    }
  } else {
    return;
  }
  make_storage_reference(instruction, call_offset, last, value, data_type);
}

void SymbolicPropagator::make_storage_reference(const FlowInstruction& instruction, std::int64_t call_offset, std::optional<Address> last_set, std::uint64_t value,
                                                const program::VarType* data_type) {
  const Address last = last_set.value_or(instruction.max);
  if (static_cast<std::int64_t>(value) == call_offset) return;
  // A pointer typedef's value is the address it reads as (getPointerDataTypeValue, from a buffer at
  // where the value was set): a plain one's is the value itself, in that address's space, and a
  // known reference.
  int known_space = -1;
  bool known = false;
  if (data_type != nullptr && data_type->kind == program::VarType::Kind::Stored && data_type->id != 0) {
    const program::DataTypeManager& types = model_.types();
    const program::DataTypeRecord* record = types.find(data_type->id);
    const program::DataTypeRecord* base = record != nullptr && record->kind == program::TypeKind::Typedef ? types.find(types.typedef_base(data_type->id)) : nullptr;
    if (base != nullptr && base->kind == program::TypeKind::Pointer) {
      known_space = context_.space_of(last.space);
      known = true;
    }
  }
  // The last set address could be in the base instruction.
  const FlowInstruction* in = &instruction;
  if (last < instruction.address || instruction.max < last) in = instruction_containing(last);
  if (in == nullptr) return;
  bool found = false;
  for (const program::Reference& ref : references_from(in->address)) {
    const std::uint64_t addr = (value * static_cast<std::uint64_t>(ref.to.space->word_size)) & ref.to.space->max_offset();
    if (model_.ref_type_name(ref.type) == "PARAM" && !visited_.contains(ref.from)) {
      // Not in the body yet, so this is the first time here: it could change.
      pending_.push_back({Pending::Kind::Remove, in->address, ref.to, 0, ref.op});
      pending_from_.insert(in->address);
    } else if (ref.to.offset == addr) {
      found = true;
    }
  }
  make_reference(*in, kMnemonic, known_space, value, 0, call_offset == 0 ? "DATA" : "PARAM", kUnimplemented, known, found, data_type);
}

int SymbolicPropagator::reference_space(const FlowInstruction& instruction, std::uint64_t offset) {
  const auto signed_offset = static_cast<std::int64_t>(offset);
  if (signed_offset <= 4 && signed_offset >= -1) return -1;  // no speculating on these
  const program::AddressSpace* fallback = program_.default_data_space();
  if (memory_spaces_.size() == 1) return context_.space_of(fallback);
  int real_spaces = 0, containing = 0, symbols = 0;
  std::optional<Address> containing_addr, symbol_target;
  const program::AddressSpace* instruction_space = instruction.address.space;
  if (instruction_space->overlay_base == fallback) fallback = instruction_space;
  for (const program::AddressSpace* space : memory_spaces_) {
    if (space->overlay_base != nullptr) {
      if (space != instruction_space) continue;
    } else {
      ++real_spaces;
    }
    const Address addr{space, (offset * static_cast<std::uint64_t>(space->word_size)) & space->max_offset()};
    if (program_.registers().at(space, addr.offset, 0) != nullptr) {
      if (space->overlay_base == nullptr) --real_spaces;
      continue;
    }
    if (program_.block_at(addr) != nullptr) {
      ++containing;
      containing_addr = addr;
    }
    if (model_.references().to().contains(addr) || model_.primary_symbol(addr) != nullptr) {
      ++symbols;
      symbol_target = addr;
    }
  }
  if (containing == 1) return context_.space_of(containing_addr->space);
  if (symbols == 1) return context_.space_of(symbol_target->space);
  if (real_spaces != 1 && !default_spaces_same_) return -1;
  return context_.space_of(fallback);
}

std::optional<Address> SymbolicPropagator::make_reference(const FlowInstruction& instruction, int op, const Vn& target, const std::string& type, int pcode, bool known) {
  VarnodeContext& c = context_;
  if (!c.is_memory(target) && !c.is_external(target.space)) {
    if (evaluator_ != nullptr) evaluator_->evaluate_symbolic_reference(c, instruction, target);
    return std::nullopt;
  }
  return make_reference(instruction, op, target.space, c.word_offset(target), target.size, type, pcode, known, false);
}

std::optional<Address> SymbolicPropagator::make_reference(const FlowInstruction& instruction_in, int op, int known_space, std::uint64_t word_offset, int size, const std::string& type, int pcode, bool known, bool pre_existing,
                                                          const program::VarType* data_type) {
  if (trace_references()) std::fprintf(stderr, "OT mr %s %s %llx known %s\n", traced(instruction_in.address).c_str(), type.c_str(), static_cast<unsigned long long>(word_offset), known ? "true" : "false");
  VarnodeContext& c = context_;
  const FlowInstruction* instruction = &instruction_in;
  int space_id = known_space;
  if (space_id == -1) {
    space_id = reference_space(*instruction, word_offset);
    if (space_id == -1) return std::nullopt;
  }
  const program::AddressSpace* space = c.space(space_id).real;
  if (space == nullptr) return std::nullopt;
  const FlowTypeInfo info = program::flow_type_info(type);
  const auto word = static_cast<std::uint64_t>(space->word_size);
  Address target;
  if (space->type == program::SpaceType::External) {
    target = {space, word_offset * word};
  } else {
    if (!space->is_loaded()) return std::nullopt;
    // Too low an offset could be from a bad calculation.
    if (word_offset == 0) return std::nullopt;
    if (static_cast<std::int64_t>(word_offset) < 0 && space->bits < 64) {
      target = {space, (word_offset * word) & space->max_offset()};  // sign extended: chop it off
    } else {
      if (space->bits < 64 && word_offset > (space->max_offset() / word)) return std::nullopt;  // AddressOutOfBounds
      target = {space, word_offset * word};
    }
    word_offset = target.offset / word;
    if (program_.registers().at(space, target.offset, 0) != nullptr) return std::nullopt;  // no references to registers
    target = overlay_of(instruction->address, target);
    // If not known to be good, memory has to hold it.
    if (!known && program_.block_at(target) == nullptr && !program::is_flow_ref_type(type)) {
      if (auto r = flush(); !r) status_ = r;
      if (!model_.references().to().contains(target)) return std::nullopt;
    }
  }
  // A call that isn't computed shouldn't be here.
  if (info.call && !info.computed) return std::nullopt;
  // The evaluator can stop or change the reference (evaluateReference).
  if (evaluator_ != nullptr) {
    if (known_space == -1 || !known) {
      const ContextEvaluator::Constant answer = evaluator_->evaluate_constant(c, *instruction, pcode, word_offset, size, nullptr, type);
      if (!answer.allow) return std::nullopt;
      if (answer.target) target = *answer.target;
    }
    evaluator_->reference_type = data_type;
    const bool keep = evaluator_->evaluate_reference(c, *instruction, pcode, target, size, type);
    evaluator_->reference_type = nullptr;
    if (!keep) return std::nullopt;
  }
  if (pre_existing) return std::nullopt;
  if (program::is_data_ref_type(type) && !pure_data_ref(*instruction, word_offset, type, target)) return std::nullopt;
  if (info.jump && info.computed) {
    // Not with references already.
    const std::vector<Address>& flows = instruction_flows(*instruction);
    if (flows.size() > 1 || std::ranges::find(flows, target) != flows.end()) return target;
  }
  op = op_index_for_ref(*instruction, op, word_offset, type);
  // Not the right operand, and a delay slot: the reference may be for the instruction in it.
  if (op == -1 && instruction->in->delay_slot_bytes > 0 && instruction->in->flow_type() != type) {
    const auto next = model_.after(instruction->max);
    instruction = next ? instruction_at(*next) : nullptr;
    if (instruction == nullptr) return target;
    op = op_index_for_ref(*instruction, op, word_offset, type);
  }
  if (op == -1 && (!program::is_flow_ref_type(type) || target.space->type == program::SpaceType::External)) {
    op = static_cast<int>(instruction->in->operands.size()) - 1;
    // Invisible: on the mnemonic, then.
    if (op < 0 || instruction->in->operands[static_cast<std::size_t>(op)].empty()) op = -1;
    if (target.space->type == program::SpaceType::External && !references_from(instruction->address).empty()) op = -1;
  }
  add_operand_reference(*instruction, op, target, type);
  return target;
}

bool SymbolicPropagator::pure_data_ref(const FlowInstruction& instruction, std::uint64_t word_offset, const std::string& type, Address target) {
  if (program::is_read_ref_type(type) || program::is_write_ref_type(type)) return true;
  // A speculative constant matching the fall-through isn't to be believed.
  if (instruction.info.fall || instruction.in->flow_override() != 0) {
    if (instruction.address.offset + static_cast<std::uint64_t>(instruction.fall_offset) == word_offset) return false;
  }
  if (program_.block_at(target) != nullptr) {
    if (const FlowInstruction* there = instruction_containing(target)) {
      const Address normal = PseudoDisassembler::normalized(program_, target);
      if (there->address != normal || there->in->in_delay_slot) return false;
      const program::Function* func = model_.function_containing(target);
      if (func != nullptr && func->entry != normal) return false;
    }
  }
  return true;
}

bool SymbolicPropagator::off_by_one(const program::Register* reg, std::uint64_t word_offset) {
  if (reg == nullptr) return false;
  const auto held = context_.register_value(*reg, false);
  if (!held) return false;
  const std::uint64_t value = static_cast<std::uint64_t>(*held) & pointer_mask_;
  return value == word_offset || (value ^ word_offset) == 1;
}

int SymbolicPropagator::op_index_for_ref(const FlowInstruction& instruction, int op, std::uint64_t word_offset, const std::string& type) {
  const program::Instruction& in = *instruction.in;
  const bool is_flow = program::is_flow_ref_type(type);
  const int count = static_cast<int>(in.operands.size());
  const auto& from = references_from(instruction.address);
  const auto primary_to = [&](int i) -> std::optional<Address> {
    for (const program::Reference& r : from) {
      if (r.op == i && r.primary) return r.to;
    }
    return std::nullopt;
  };
  const auto& all_registers = program_.registers().all();
  const program::Register* pc = program_.registers().program_counter();
  for (int i = 0; i < count; ++i) {
    const auto index = static_cast<std::size_t>(i);
    // getOperandType's ADDRESS: the operand's own, or a primary reference on it.
    std::optional<Address> address = primary_to(i);
    if (!address && index < in.op_address.size()) address = in.op_address[index];
    if (address && address->offset / static_cast<std::uint64_t>(address->space->word_size) == word_offset) {
      op = i;
      break;
    }
    if (index < in.op_scalar.size() && in.op_scalar[index]) {
      const std::uint64_t value = in.op_scalar[index]->value;
      if (value == word_offset || value == (static_cast<std::uint64_t>(static_cast<std::int64_t>(word_offset) >> 1))) {
        op = i;
        break;
      }
    }
    // Not the more complicated ones with one found already: only exact ones from here.
    if (op != kMnemonic) continue;
    if (index < in.op_register.size() && in.op_register[index] != nullptr) {
      const program::Register* reg = in.op_register[index];
      if (is_flow && reg == pc) {
        op = i;
        break;
      }
      if (off_by_one(reg, word_offset)) {
        op = i;
        if (is_flow) break;
      }
      const program::Register* parent = reg->parent >= 0 ? &all_registers[static_cast<std::size_t>(reg->parent)] : nullptr;
      if (off_by_one(parent, word_offset)) {
        op = i;
        if (is_flow) break;
      }
    }
    if (index < in.op_dynamic.size() && in.op_dynamic[index]) {
      const std::vector<program::OpObject>& list = in.operands[index];
      if (list.empty()) continue;
      std::uint64_t base = 0;
      std::uint64_t residue_pos = word_offset, residue_neg = word_offset;
      bool done = false;
      for (const program::OpObject& object : list) {
        if (object.kind == program::OpObject::Kind::Scalar) {
          const std::uint64_t value = object.scalar.value;
          if (value == word_offset || value == (static_cast<std::uint64_t>(static_cast<std::int64_t>(word_offset) >> 1)) || value + base == word_offset) {
            op = i;
            done = true;
            break;
          }
          const auto s = static_cast<std::uint64_t>(object.scalar.signed_value());
          residue_neg -= s;
          residue_pos += s;
        } else if (object.kind == program::OpObject::Kind::Register && object.reg != nullptr) {
          if (const auto held = context_.register_value(*object.reg, false)) {
            base = static_cast<std::uint64_t>(*held);
            if ((base & pointer_mask_) == word_offset) op = i;
            residue_neg -= base;
            residue_pos -= base;
          }
        }
      }
      if (done || residue_neg == 0 || residue_pos == 0) {
        op = i;
        break;
      }
      if (op == kMnemonic && i == count - 1) op = i;
    }
  }
  return op;
}

}  // namespace geryon::analysis
