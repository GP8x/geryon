#include <algorithm>
#include <set>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kCallReturn = 3;

/// SharedReturnAnalyzer and SharedReturnJumpAnalyzer, which goes under the same name: branches
/// to other functions are calls followed by a return.
class SharedReturn final : public Analyzer {
 public:
  explicit SharedReturn(AnalyzerType type)
      : Analyzer("Shared Return Calls",
                 "Converts branches to calls, followed by an immediate return, when the destination is a function.  Since this analysis is triggered by the creation of the destination function, the one-shot analysis action can be used if functions were created while this analyzer was disabled or not present.",
                 type),
        jumps_(type == AnalyzerType::Instruction) {
    set_priority(priority::kCode - 2);
    if (!jumps_) set_one_time();
    add_option({"Assume Contiguous Functions Only", true, "Signals to assume all function bodies are contiguous and all jumps across other functions should be treated as a call-return.", {}});
    add_option({"Allow Conditional Jumps", false, "Signals to allow conditional jumps to be consider for shared return jumps to other functions.", {}});
  }

  void prepare(Manager& manager) override {
    const auto& properties = manager.program().language_properties();
    if (const auto value = properties.find("enableContiguousFunctionsOnly"); value != properties.end()) set_option("Assume Contiguous Functions Only", value->second == "true");
  }

  [[nodiscard]] bool default_enabled(const program::Program& program) const override {
    const auto& properties = program.language_properties();
    const auto value = properties.find("enableSharedReturnAnalysis");
    if (value != properties.end() && value->second != "true") return false;
    return program.compiler_spec_id() != "golang";
  }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    listing::ListingModel& model = manager.model();
    manager_ = &manager;
    model_ = &model;
    conditional_ = option_bool("Allow Conditional Jumps");
    AddressSet set = given;
    if (jumps_) {
      // What's jumped to, that's a function.
      set.clear();
      const auto& from = model.references().from();
      for (const AddressSet::Range& r : given.ranges()) {
        for (auto it = from.lower_bound(r.first); it != from.end() && it->first <= r.last; ++it) {
          if (!program::flow_type_info(model.flow_type_at(it->first).value_or("")).jump) continue;
          for (const program::Reference& ref : it->second) {
            if (program::flow_type_info(model.ref_type_name(ref.type)).jump && model.function_at(ref.to) != nullptr) set.add(ref.to);
          }
        }
      }
    }
    if (auto r = run(set); !r) return std::unexpected(r.error());
    return true;
  }

 private:
  [[nodiscard]] std::vector<Address> functions_in(const AddressSet& set) const {
    std::vector<Address> out;
    const auto& entries = model_->functions().entries();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = entries.lower_bound(r.first); it != entries.end() && it->first <= r.last; ++it) out.push_back(it->first);
    }
    return out;
  }

  [[nodiscard]] std::optional<Address> function_after(Address a) const {
    const auto& entries = model_->functions().entries();
    const auto next = entries.upper_bound(a);
    return next != entries.end() && next->first.space == a.space ? std::optional(next->first) : std::nullopt;
  }

  [[nodiscard]] std::optional<Address> function_before(Address a) const {
    const auto& entries = model_->functions().entries();
    auto previous = entries.lower_bound(a);
    if (previous == entries.begin()) return std::nullopt;
    --previous;
    return previous->first.space == a.space ? std::optional(previous->first) : std::nullopt;
  }

  /// SharedReturnAnalysisCmd.
  Result<void> run(const AddressSet& set) {
    for (const Address& entry : functions_in(set)) {
      if (manager_->monitor().canceled()) return {};
      if (auto r = process_jump_references(entry); !r) return r;
    }
    if (!option_bool("Assume Contiguous Functions Only")) return {};
    auto cold = manager_->program().address_set_map("ColdEntries");
    AddressSet scan;
    for (const Address& entry : functions_in(set)) {
      check_above(entry, scan);
      check_below(entry, scan);
    }
    std::set<Address> conditional_targets, unconditional_targets;
    /// A function looked for: where it is, or that there isn't one.
    struct Remembered {
      std::optional<Address> address;
    };
    std::optional<Remembered> after, before;
    const auto& from = model_->references().from();
    const auto& to = model_->references().to();
    for (const AddressSet::Range& r : scan.ranges()) {
      std::optional<Address> cursor = r.first;
      while (cursor && *cursor <= r.last) {
        if (manager_->monitor().canceled()) return {};
        const auto here = from.lower_bound(*cursor);
        if (here == from.end() || here->first > r.last) break;
        const Address source = here->first;
        cursor = source.offset == source.space->max_offset() ? std::nullopt : std::optional(Address{source.space, source.offset + 1});
        // What's flagged with several flows goes by the first.
        const auto flow = std::ranges::find_if(here->second, [&](const program::Reference& ref) { return program::is_flow_ref_type(model_->ref_type_name(ref.type)); });
        if (flow == here->second.end()) continue;
        const program::FlowTypeInfo info = program::flow_type_info(model_->ref_type_name(flow->type));
        if (!info.jump || info.conditional) continue;
        const Address destination = flow->to;
        if (source.space != destination.space) continue;
        if (cold && cold->contains(destination)) continue;
        if (!option_bool("Allow Conditional Jumps")) {
          if (conditional_targets.contains(destination)) continue;
          if (!unconditional_targets.contains(destination)) {
            const auto sources = to.find(destination);
            const bool conditional = sources != to.end() && std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) {
              const std::string type = model_->ref_type_name(s.type);
              return program::is_flow_ref_type(type) && program::flow_type_info(type).conditional;
            });
            if (conditional) {
              conditional_targets.insert(destination);
              continue;
            }
            unconditional_targets.insert(destination);
          }
        }
        // Remembered as they go by, as what's remembered decides things: where a forward jump
        // moves `after` on, `before` can stay where it was.
        if (after && after->address && after->address->space != source.space) after.reset();
        if (before && before->address && before->address->space != source.space) before.reset();
        if (source < destination) {
          if (after && !after->address) continue;  // none after here
          if (!after || *after->address <= source) {
            after = Remembered{function_after(source)};
            if (!after->address) continue;
          }
          if (destination >= *after->address) {
            if (auto done = create_function_at(destination); !done) return done;
          }
        } else {
          if (!after) after = Remembered{function_after(source)};
          if (before && !before->address) {
            if (!after->address) continue;  // no functions at all: rare
            if (source < *after->address) continue;  // not past the next: none before
            before.reset();
            after = Remembered{function_after(source)};
          }
          if (!before || (after->address && source >= *after->address)) {
            before = Remembered{function_before(source)};
            if (!before->address) continue;
          }
          if (destination < *before->address) {
            if (auto done = create_function_at(destination); !done) return done;
          }
        }
      }
    }
    return {};
  }

  Result<void> create_function_at(Address entry) {
    if (model_->function_at(entry) != nullptr) return process_jump_references(entry);
    if (could_fall_into(entry)) return {};  // not even later in analysis, then
    AddressSet at;
    at.add(entry);
    schedule_function(*manager_, at, false);
    return {};
  }

  /// checkIfCouldHaveFallThruTo.
  [[nodiscard]] bool could_fall_into(Address location) const {
    if (!model_->is_instruction(location)) return true;
    if (const auto fall = model_->fall_from(location)) {
      if (const auto holding = model_->instruction_over(*fall); holding && model_->fall_through(*holding) == location) return true;
    }
    return model_->flow_type_at(location) == "TERMINATOR";  // a terminal on its own might yet be
  }

  void check_above(Address entry, AddressSet& scan) const {
    const std::optional<Address> before = function_before(entry);
    scan.add(before.value_or(Address{entry.space, 0}), entry);
  }

  void check_below(Address entry, AddressSet& scan) const {
    const program::Function* f = model_->function_at(entry);
    const auto add_body = [&](bool on) {
      for (const auto& [first, last] : f->body) {
        if (on) {
          scan.add(first, last);
        } else {
          scan.remove(first, last);
        }
      }
    };
    if (f->body.size() > 1) add_body(true);
    const std::optional<Address> after = function_after(entry);
    scan.add(entry, after ? Address{after->space, after->offset - 1} : Address{entry.space, entry.space->max_offset()});
    if (f->body.size() <= 1) add_body(false);
  }

  /// getSingleFlowReferenceFrom.
  [[nodiscard]] std::optional<program::Reference> single_flow_from(Address at) const {
    const auto& from = model_->references().from();
    const auto refs = from.find(at);
    if (refs == from.end()) return std::nullopt;
    std::optional<program::Reference> out;
    for (const program::Reference& ref : refs->second) {
      if (!ref.to.space->is_memory() || !program::is_flow_ref_type(model_->ref_type_name(ref.type))) continue;
      if (out) return std::nullopt;  // only where there's just the one
      out = ref;
    }
    return out;
  }

  /// processFunctionJumpReferences.
  Result<void> process_jump_references(Address entry) {
    std::vector<Address> jumps;
    const auto& to = model_->references().to();
    if (const auto sources = to.find(entry); sources != to.end()) {
      for (const program::ReferenceTable::Source& s : sources->second) {
        const program::FlowTypeInfo info = program::flow_type_info(model_->ref_type_name(s.type));
        if (info.jump && (conditional_ || !info.conditional)) jumps.push_back(s.from);
      }
    }
    for (const Address& at : jumps) {
      if (!model_->is_instruction(at)) continue;
      const std::optional<program::Reference> only = single_flow_from(at);
      if (!only || model_->function_at(at) != nullptr) continue;  // where a function starts, it's a thunk
      const program::Function* containing = model_->function_containing(at);
      if (containing != nullptr && containing->entry == entry) continue;  // back to its own top
      if (only->to != entry) continue;
      const program::InstructionReader::Stored* stored = model_->instruction_reader().find(at);
      auto in = stored != nullptr ? model_->instruction_reader().get(*stored) : std::unexpected(Error{});
      if (!in || in->flow_override() != 0) continue;
      auto r = manager_->step("Set Flow Override", [&]() -> Result<void> { return manager_->editor().set_flow_override(at, kCallReturn, *model_); });
      if (!r) return r;
    }
    return {};
  }

  bool jumps_ = false, conditional_ = false;
  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};

}  // namespace

void add_shared_return_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<SharedReturn>(AnalyzerType::Function));
  out.push_back(std::make_unique<SharedReturn>(AnalyzerType::Instruction));
}

}  // namespace geryon::analysis
