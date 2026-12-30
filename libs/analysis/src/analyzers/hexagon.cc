#include <algorithm>
#include <array>
#include <string>

#include "analyzers.hh"
#include "byte_patterns.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

[[nodiscard]] bool hexagon(const program::Program& program) { return program.language().processor == "Hexagon"; }

/// HexagonParallelInstructionHelper.isParallelInstruction.
bool parallel(listing::ListingModel& model, Address at) {
  const program::Register* offset = model.program().registers().find("packetOffset");
  if (offset == nullptr) return false;
  const auto value = model.register_context().value(*offset, at);
  return value && value->has_value() && value->unsigned_value() != 0;
}

class HexagonEvaluator final : public ConstantEvaluator {
 public:
  using ConstantEvaluator::ConstantEvaluator;

  bool evaluate_reference(VarnodeContext& context, const FlowInstruction& instruction, int pcodeop, Address address, int size, const std::string& type) override {
    if (address.valid() && address.space->type == program::SpaceType::External) return true;
    if (!ConstantEvaluator::evaluate_reference(context, instruction, pcodeop, address, size, type)) return false;
    if (program::is_data_ref_type(type)) {
      // Writes are on the left of what's assigned, reads on the right.
      if (program::is_write_ref_type(type)) {
        propagator_->add_operand_reference(instruction, 0, address, type);
        return false;
      }
      if (program::is_read_ref_type(type)) {
        propagator_->add_operand_reference(instruction, 1, address, type);
        return false;
      }
    }
    return mark_up_parallel(instruction, type, address);
  }

 private:
  /// Back through the packet for an assignment of this as a constant, and it's marked there.
  bool mark_up_parallel(const FlowInstruction& instruction, const std::string& type, Address address) {
    listing::ListingModel& model = manager_.model();
    const FlowInstruction* previous = &instruction;
    for (int count = 0; parallel(model, previous->address) && count < 5; ++count) {
      const auto fall = model.fall_from(previous->address);
      previous = fall ? propagator_->instruction_at(*fall) : nullptr;
      if (previous == nullptr) break;
      for (std::size_t i = 0; i < previous->in->op_scalar.size(); ++i) {
        if (previous->in->op_scalar[i] && previous->in->op_scalar[i]->value == address.offset) {
          propagator_->add_operand_reference(*previous, static_cast<int>(i), address, type);
          return false;
        }
      }
    }
    return true;
  }
};

/// HexagonAnalyzer.
class HexagonConstants final : public ConstantAnalyzer {
 public:
  HexagonConstants() : ConstantAnalyzer("Hexagon") { set_priority(priority::kCode + 1); }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    const program::RegisterModel& registers = program.registers();
    return hexagon(program) && registers.find("R25") != nullptr && registers.find("LR") != nullptr && registers.find("LR.new") != nullptr;
  }

 protected:
  std::unique_ptr<ConstantEvaluator> make_evaluator(Manager& manager) override { return std::make_unique<HexagonEvaluator>(manager, evaluator_settings()); }
};

/// HexagonThunkAnalyzer: the thunk the compiler writes out, by its bytes.
class HexagonThunks final : public Analyzer {
 public:
  HexagonThunks() : Analyzer("Hexagon Thunks", "Detects common Thunk pattern used within Hexagon code", AnalyzerType::Instruction) {
    set_default_enabled(true);
    set_priority(priority::kCode - 1);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return hexagon(program); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (!searcher_) {
      auto pattern = parse_ditted_bits("0x1d7ffdbf 0xfefc9da7 ..................11110001110010 ..................11110001110001 0x1d411db0 0x00409c52 0x1cc09d91");
      if (!pattern) return std::unexpected(pattern.error());
      std::vector<BytePattern> patterns;
      patterns.push_back(std::move(*pattern));
      searcher_ = std::make_unique<PatternSearcher>(std::move(patterns));
    }
    std::vector<Address> found;
    searcher_->search(manager.program(), set, [&](const BytePattern&, Address at) {
      found.push_back(at);
      return true;
    });
    for (const Address& at : found) {
      if (auto r = create_thunk(manager, at); !r) return std::unexpected(r.error());
    }
    return true;
  }

 private:
  static std::optional<Address> thunk_destination(listing::ListingModel& model, const AddressSet& body) {
    const auto last = model.instruction_over(body.last());
    if (!last) return std::nullopt;
    const program::FlowTypeInfo flow = program::flow_type_info(model.flow_type_at(*last).value_or(""));
    if (!flow.call && !flow.jump) return std::nullopt;
    const auto& from = model.references().from();
    const auto refs = from.find(*last);
    if (refs == from.end()) return std::nullopt;
    std::optional<Address> out;
    for (const program::Reference& ref : refs->second) {
      const std::string type = model.ref_type_name(ref.type);
      if (!program::is_flow_ref_type(type)) continue;
      const program::FlowTypeInfo info = program::flow_type_info(type);
      if (out || (!info.call && !info.jump)) return std::nullopt;
      out = ref.to;
    }
    return out;
  }

  static Result<void> create_thunk(Manager& manager, Address at) {
    listing::ListingModel& model = manager.model();
    const program::Function* function = model.function_at(at);
    if (function != nullptr && function->thunked) return {};
    if (!model.is_instruction(at)) return {};
    // A dummy body, as there's none known.
    AddressSet body;
    body.add(at, Address{at.space, at.offset + 27});
    // The reference to the destination first, restricted to this.
    SymbolicPropagator propagator(manager, nullptr);
    auto flowed = propagator.flow_constants(at, &body);
    if (!flowed) return std::unexpected(flowed.error());
    // Fallen into by something other than a jump here, it's no thunk.
    if (const auto fall = model.fall_from(at); fall && model.is_instruction(*fall)) {
      const program::FlowTypeInfo flow = program::flow_type_info(model.flow_type_at(*fall).value_or(""));
      if (!flow.jump || flow.conditional) return {};
      const auto refs = model.references().from().find(*fall);
      if (refs != model.references().from().end() && !refs->second.empty()) return {};
    }
    if (function == nullptr) {
      edit::Editor::Ranges ranges;
      for (const AddressSet::Range& r : body.ranges()) ranges.emplace_back(r.first, r.last);
      auto r = manager.step("Create Function", [&]() -> Result<void> {
        auto thunk = manager.editor().make_thunk(at, &body, model);
        if (!thunk) return std::unexpected(thunk.error());
        if (*thunk) return {};
        auto made = manager.editor().create_function(at, ranges, "", 0, model.symbols().analysis_source);
        if (!made) return std::unexpected(made.error());
        return {};
      });
      if (!r) return r;
      function = model.function_at(at);
    }
    if (function == nullptr) return {};
    const std::optional<Address> destination = thunk_destination(model, body);
    if (!destination) return {};
    if (model.function_at(*destination) == nullptr) {
      if (!model.is_instruction(*destination)) return {};
      auto made = create_function(manager, *destination);
      if (!made) return std::unexpected(made.error());
      if (model.function_at(*destination) == nullptr) return {};
    }
    manager.editor().hint_thunk(at, *destination);
    return manager.step("Set Thunked Function", [&]() -> Result<void> {
      auto thunk = manager.editor().make_thunk(at, nullptr, model);
      if (!thunk) return std::unexpected(thunk.error());
      return {};
    });
  }

  std::unique_ptr<PatternSearcher> searcher_;
};

/// HexagonPrologEpilogAnalyzer: the routines that save and restore registers.
class HexagonPrologs final : public Analyzer {
 public:
  HexagonPrologs() : Analyzer("Hexagon Prolog/Epilog Functions", "Detects common Prolog/Epilog functions used within Hexagon code and marks them as inline", AnalyzerType::Function) {
    set_default_enabled(true);
    set_priority(priority::kCode - 1);
    add_option({"Prolog/Epilog Function Fixup", std::string("Name_Only"), "Select fixup type which should be applied to Prolog functions (save registers) and Epilog functions (restore registers).", {"Name_Only", "Inline", "Call_Fixup"}, "ghidra.app.plugin.core.analysis.HexagonPrologEpilogAnalyzer$FIXUP_TYPES"});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return hexagon(program); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    manager_ = &manager;
    listing::ListingModel& model = manager.model();
    std::vector<Address> entries;
    const auto& known = model.functions().entries();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = known.lower_bound(r.first); it != known.end() && it->first <= r.last; ++it) entries.push_back(it->first);
    }
    for (const Address& entry : entries) {
      if (manager.monitor().canceled()) return false;
      const program::Function* f = model.function_at(entry);
      if (f == nullptr || model.functions().resolved(*f).is_inline() || model.functions().resolved(*f).call_fixup) continue;
      auto prolog = is_routine(entry, true, true);
      if (!prolog) return std::unexpected(prolog.error());
      if (*prolog) {
        if (auto r = mark(entry, true); !r) return std::unexpected(r.error());
        continue;
      }
      auto epilog = is_routine(entry, false, true);
      if (!epilog) return std::unexpected(epilog.error());
      if (*epilog) {
        if (auto r = mark(entry, false); !r) return std::unexpected(r.error());
      }
    }
    return true;
  }

 private:
  /// InstructionMaskValue.
  [[nodiscard]] static bool matches(std::uint32_t word, std::uint32_t mask, std::uint32_t value) { return (word & mask) == (value & mask); }

  /// isProlog and isEpilog.
  Result<bool> is_routine(Address entry, bool prolog, bool recurse) {
    constexpr std::uint32_t kNopMask = 0xffff3fff, kNop = 0x7f000000, kJumpRlr = 0x529f0000, kJumpMask = 0xfe000001, kJump = 0x58000000;
    constexpr std::uint32_t kMemMask = 0xfdff0000, kPush = 0xa5de0000, kPop = 0x95de0000, kDeallocFrame = 0x901e001e, kDeallocReturn = 0x961e001e;
    listing::ListingModel& model = manager_->model();
    int memd = 0;
    bool return_pending = false;
    for (int i = 0; i < 5; ++i) {
      const Address at{entry.space, entry.offset + static_cast<std::uint64_t>(i * 4)};
      const std::vector<std::uint8_t> bytes = model.bytes(at, 4);
      if (bytes.size() != 4) return false;
      const std::uint32_t word = bytes[0] | std::uint32_t{bytes[1]} << 8 | std::uint32_t{bytes[2]} << 16 | std::uint32_t{bytes[3]} << 24;
      if (matches(word, kNopMask, kNop)) {
        // nothing to it
      } else if (matches(word, kNopMask, kJumpRlr) || (!prolog && matches(word, kNopMask, kDeallocReturn))) {
        return_pending = true;
      } else if (matches(word, kJumpMask, kJump)) {
        if (!recurse) return false;
        auto next = has_continuation(at, prolog);
        if (!next) return next;
        if (!*next) return false;
        return_pending = true;
      } else if (matches(word, kMemMask, prolog ? kPush : kPop)) {
        ++memd;
      } else if (prolog || !matches(word, kNopMask, kDeallocFrame)) {
        return false;  // not what these are made of
      }
      if (return_pending && (bytes[1] & 0xc0) == 0xc0) break;  // and that's the end of the packet
    }
    return memd != 0;
  }

  /// hasContinuationFunction.
  Result<bool> has_continuation(Address from, bool prolog) {
    listing::ListingModel& model = manager_->model();
    const program::InstructionReader::Stored* stored = model.instruction_reader().find(from);
    if (stored == nullptr) return false;
    auto in = model.instruction_reader().get(*stored);
    if (!in || in->op_address.empty() || !in->op_address[0]) return false;
    const Address destination = *in->op_address[0];
    auto is = is_routine(destination, prolog, false);
    if (!is || !*is) return is;
    const program::Function* f = model.function_at(destination);
    if (f == nullptr) {
      auto made = create_function(*manager_, destination);
      if (!made) return made;
      if (!*made) return false;
    } else if (model.functions().resolved(*f).is_inline()) {  // isInline: a thunk's is the thunked function's
      return true;
    }
    if (auto r = mark(destination, prolog); !r) return std::unexpected(r.error());
    return true;
  }

  /// setPrologEpilog.
  Result<void> mark(Address entry, bool prolog) {
    listing::ListingModel& model = manager_->model();
    const program::Function* f = model.function_at(entry);
    if (f == nullptr) return {};
    const std::string fixup = option_text("Prolog/Epilog Function Fixup");
    const std::int64_t id = f->symbol->id;
    const bool named = f->symbol->source != model.symbols().default_source;
    return manager_->step("Set Function", [&]() -> Result<void> {
      edit::Editor& editor = manager_->editor();
      if (fixup == "Inline") {
        if (auto r = editor.set_inline(id, true); !r) return r;
      } else if (fixup == "Call_Fixup") {
        if (auto r = editor.set_call_fixup(id, prolog ? "prolog_save_regs" : "prolog_restore_regs"); !r) return r;
      }
      if (named) return {};
      return editor.rename_symbol(id, (prolog ? "prolog_save_regs@" : "epilog_restore_regs@") + program::ghidra_address_string(entry), model.symbols().analysis_source);
    });
  }

  Manager* manager_ = nullptr;
};

/// HexagonUnsupportSemanticAnalyzer: predicates read before their packet's written them.
class HexagonSemantics final : public Analyzer {
 public:
  HexagonSemantics() : Analyzer("Hexagon Unsupported Semantic Check", "Detects and bookmarks instruction packets which read a predicate register before it is written", AnalyzerType::Instruction) {
    set_default_enabled(true);
    set_one_time();
    set_priority(priority::kCode);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return hexagon(program); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    for (const AddressSet::Range& r : set.ranges()) {
      if (auto done = scan(manager, r.first, r.last); !done) return std::unexpected(done.error());
    }
    return true;
  }

  Result<bool> removed(Manager& manager, const AddressSet& set) override {
    std::vector<listing::ListingModel::Mark> marks;
    for (const AddressSet::Range& r : set.ranges()) {
      for (listing::ListingModel::Mark& mark : manager.model().marks(r.first, r.last)) {
        if (mark.type == "Warning" && mark.category == kCategory && set.contains(mark.address)) marks.push_back(std::move(mark));
      }
    }
    auto r = manager.step("Remove Bookmarks", [&]() -> Result<void> {
      for (const listing::ListingModel::Mark& mark : marks) {
        auto gone = manager.editor().remove_bookmark(mark.address, mark.type, mark.category);
        if (!gone) return std::unexpected(gone.error());
      }
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return true;
  }

 private:
  static constexpr std::string_view kCategory = "Unsupported Semantics";

  [[nodiscard]] static bool start_of_packet(listing::ListingModel& model, Address at) { return !parallel(model, at); }

  /// The register at a one-byte varnode, if it's one of P0.new to P3.new: which.
  [[nodiscard]] static std::optional<int> predicate(const program::Program& p, const lang::PcodeVarnode& v, std::string& name) {
    if (v.size != 1) return std::nullopt;
    const program::AddressSpace* space = p.addresses().find(v.space);
    if (space == nullptr || space->type != program::SpaceType::Register) return std::nullopt;
    const program::Register* r = p.registers().at(space, v.offset, 1);
    if (r == nullptr || r->name.size() != 6 || r->name[0] != 'P' || !r->name.ends_with(".new") || r->name[1] < '0' || r->name[1] > '3') return std::nullopt;
    name = r->name;
    return r->name[1] - '0';
  }

  static Result<void> scan(Manager& manager, Address first, Address last) {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    std::array<bool, 4> written{};
    // Back to the start of the packet.
    Address at = first;
    while (model.is_instruction(at) && !start_of_packet(model, at) && at.offset >= 4) {
      const Address previous{at.space, at.offset - 4};
      if (!model.is_instruction(previous)) break;
      at = previous;
    }
    std::optional<Address> current = model.is_instruction(at) ? std::optional(at) : model.next_instruction(at);
    while (current && (*current <= last || !start_of_packet(model, *current))) {
      if (start_of_packet(model, *current)) written.fill(false);
      auto ops = model.pcode_ops(*current, true);
      if (ops) {
        for (const lang::PcodeOpData& op : *ops) {
          for (const lang::PcodeVarnode& in : op.inputs) {
            std::string name;
            const auto index = predicate(p, in, name);
            if (!index || written[static_cast<std::size_t>(*index)]) continue;
            const Address here = *current;
            auto r = manager.step("Set Bookmark", [&]() -> Result<void> { return manager.editor().set_bookmark(here, "Warning", kCategory, "Predicate " + name + " read before written"); });
            if (!r) return r;
          }
          std::string name;
          if (op.output) {
            if (const auto index = predicate(p, *op.output, name)) written[static_cast<std::size_t>(*index)] = true;
          }
        }
      }
      const Address next{current->space, current->offset + 4};
      if (model.is_instruction(next)) {
        current = next;
      } else {
        current = model.next_instruction(next);
        written.fill(false);
      }
    }
    return {};
  }
};

}  // namespace

void add_hexagon_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<HexagonConstants>());
  out.push_back(std::make_unique<HexagonThunks>());
  out.push_back(std::make_unique<HexagonPrologs>());
  out.push_back(std::make_unique<HexagonSemantics>());
}

}  // namespace geryon::analysis
