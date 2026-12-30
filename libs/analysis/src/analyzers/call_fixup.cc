#include <algorithm>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kCallReturn = 3;

/// CallFixupAnalyzer, and CallFixupChangeAnalyzer under the same name for changed modifiers: the
/// compiler spec's call-fixups go on the functions they name, and calls to what doesn't come back
/// stop falling through.
class CallFixup final : public Analyzer {
 public:
  explicit CallFixup(AnalyzerType type) : Analyzer("Call-Fixup Installer", "Installs Call-Fixups defined by the compiler specification and fixes any functions calling Non-Returning or Call-Fixup Functions.", type) {
    set_priority(priority::kDisassembly + 1);
    set_default_enabled(true);
    if (type == AnalyzerType::Function) set_one_time();
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    manager_ = &manager;
    model_ = &manager.model();
    listing::ListingModel& model = manager.model();
    const decomp::InjectLibrary* library = manager.inject();
    AddressSet change, repaired, keep;
    std::vector<Address> not_fixed;
    std::vector<Address> entries;
    // getFunctions(set): the external functions in it too (an archive's signature can make one
    // non-returning).
    for (const AddressSet::Range& r : set.ranges()) {
      const auto& known = r.first.space->type == program::SpaceType::External ? model.functions().external_entries() : model.functions().entries();
      for (auto it = known.lower_bound(r.first); it != known.end() && it->first <= r.last; ++it) entries.push_back(it->first);
    }
    std::uint64_t done = 0;
    for (const Address& entry : entries) {
      if (manager.monitor().canceled()) return false;
      manager.monitor().set_progress(++done, entries.size());
      const program::Function* function = model.function_at(entry);
      if (function == nullptr) continue;
      const std::optional<std::string> fixup = library != nullptr ? fixup_for(*library, *function) : std::nullopt;
      const std::int64_t id = function->symbol->id;
      if (fixup && !model.functions().resolved(*function).call_fixup) {
        auto r = manager.step("Set Call Fixup", [&]() -> Result<void> { return manager.editor().set_call_fixup(id, *fixup); });
        if (!r) return std::unexpected(r.error());
        function = model.function_at(entry);
      }
      // Whether or not it's just gone on, something's changed.
      const program::Function& resolved = model.functions().resolved(*function);
      const std::optional<std::string>& applied = resolved.call_fixup;
      const bool no_return = resolved.noreturn();
      if (no_return || (applied && !applied->empty())) {
        bool falls_through = true;
        if (applied && library != nullptr) {
          if (const auto* payload = library->find(decomp::Queries::Inject::CallFixup, *applied)) falls_through = payload->falls_through;
        }
        if (no_return) falls_through = false;
        if (!falls_through) {
          // Calls through thunks too.
          AddressSet addresses;
          addresses.add(entry);
          if (const std::vector<std::int64_t>* thunks = model.symbols().thunks_to(id)) {
            for (const std::int64_t thunk : *thunks) {
              const program::Function* other = model.functions().find(thunk);
              if (other != nullptr && !other->external && !set.contains(other->entry)) addresses.add(other->entry);
            }
          }
          for (const AddressSet::Range& r : addresses.ranges()) {
            for (Address a = r.first;; ++a.offset) {
              keep.add(a);
              auto fixed = repair_locations(a);
              if (!fixed) return std::unexpected(fixed.error());
              repaired.add(*fixed);
              if (a == r.last) break;
            }
          }
        }
      }
      // Nothing changed on it: it's not to come back round for ever.
      if (!fixup) not_fixed.push_back(entry);
    }
    keep.add(manager.protected_locations());
    if (auto r = clear_and_repair(repaired, keep); !r) return std::unexpected(r.error());
    change.add(repaired);
    AddressSet to_fix;
    for (const AddressSet::Range& r : change.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        const program::Function* f = model.function_containing(a);
        to_fix.add(f != nullptr ? f->entry : a);
        if (a == r.last) break;
      }
    }
    for (const Address& entry : not_fixed) {
      to_fix.remove(entry, entry);
      change.remove(entry, entry);
    }
    if (!to_fix.empty()) manager.function_defined(to_fix);
    if (!change.empty()) {
      manager.code_defined(change);
      manager.block_added(change);
    }
    return true;
  }

 private:
  /// getCallFixupNameForFunction.
  [[nodiscard]] std::optional<std::string> fixup_for(const decomp::InjectLibrary& library, const program::Function& function) const {
    std::string name = model_->symbols().name(*function.symbol);
    constexpr std::string_view kConflict = "libID_conflict_";
    if (name.starts_with(kConflict)) name.erase(0, kConflict.size());
    const auto& targets = library.call_fixup_targets();
    for (const std::string& candidate : {name, "_" + name, "__" + name}) {
      if (const auto found = targets.find(candidate); found != targets.end()) return found->second;
    }
    return std::nullopt;
  }

  /// repairLocationsForNonReturningFunction: setNoFallThru and fixCallingFunctionBody.
  Result<AddressSet> repair_locations(Address entry) {
    listing::ListingModel& model = *model_;
    AddressSet called;
    std::vector<Address> callers;
    const auto& to = model.references().to();
    if (const auto sources = to.find(entry); sources != to.end()) {
      for (const program::ReferenceTable::Source& s : sources->second) {
        if (program::flow_type_info(model.ref_type_name(s.type)).call) callers.push_back(s.from);
      }
    }
    for (const Address& from : callers) {
      const program::InstructionReader::Stored* stored = model.instruction_reader().find(from);
      if (stored == nullptr) continue;
      auto in = model.instruction_reader().get(*stored);
      if (!in || in->flow_override() == kCallReturn || !model.fall_through(from)) continue;
      auto r = manager_->step("Set Flow Override", [&]() -> Result<void> { return manager_->editor().set_flow_override(from, kCallReturn, model); });
      if (!r) return std::unexpected(r.error());
      // Some overridden flows, like a conditional call, go on falling through.
      if (program::flow_type_info(model.flow_type_at(from).value_or("")).fall) continue;
      called.add(from);
    }
    AddressSet fixed;
    for (const AddressSet::Range& r : called.ranges()) {
      for (Address from = r.first;; ++from.offset) {
        if (!fixed.contains(from)) {
          if (const program::Function* f = model.function_containing(from)) {
            auto done = fixup_function_body(*manager_, f);
            if (!done) return std::unexpected(done.error());
            if (const program::Function* now = model.function_containing(from)) {
              for (const auto& [first, last] : now->body) fixed.add(first, last);
            }
          }
        }
        if (from == r.last) break;
      }
    }
    return called;
  }

  [[nodiscard]] bool has_flow_into(Address a) const {
    const auto& to = model_->references().to();
    const auto sources = to.find(a);
    if (sources == to.end()) return false;
    return std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) { return program::is_flow_ref_type(model_->ref_type_name(s.type)); });
  }

  /// clearAndRepairFlows.
  Result<void> clear_and_repair(const AddressSet& repaired, const AddressSet& keep) {
    listing::ListingModel& model = *model_;
    AddressSet clear_instructions, clear_data;
    std::vector<listing::ListingModel::Mark> errors;
    for (const AddressSet::Range& r : repaired.ranges()) {
      for (const listing::ListingModel::Mark& mark : model.marks(r.first, r.last)) {
        if (mark.type == "Error" && repaired.contains(mark.address)) errors.push_back(mark);
      }
      for (Address from = r.first;; ++from.offset) {
        const program::InstructionReader::Stored* stored = model.instruction_reader().find(from);
        auto in = stored != nullptr ? model.instruction_reader().get(*stored) : std::unexpected(Error{});
        if (in) {
          const Address fall = model.fall_through(from).value_or(Address{from.space, from.offset + static_cast<std::uint64_t>(model.instruction_reader().fall_offset(*stored))});
          const program::Function* below = model.function_at(fall);
          const bool named_below = below != nullptr && below->symbol->source != model.symbols().default_source;
          if (!model.is_entry_point(fall) && !named_below && !has_flow_into(fall)) (model.is_instruction(fall) ? clear_instructions : clear_data).add(fall);
        }
        if (from == r.last) break;
      }
    }
    if (!errors.empty()) {
      auto r = manager_->step("Remove Bookmark", [&]() -> Result<void> {
        for (const listing::ListingModel::Mark& mark : errors) {
          auto gone = manager_->editor().remove_bookmark(mark.address, mark.type, mark.category);
          if (!gone) return std::unexpected(gone.error());
        }
        return {};
      });
      if (!r) return r;
    }
    if (!clear_instructions.empty()) {
      AddressSet protect = repaired;
      protect.add(keep);
      if (auto r = clear_flow_and_repair(*manager_, clear_instructions, protect, true, false, true); !r) return r;
    }
    // Data's not cleared, only its bookmarks.
    if (!clear_data.empty()) return clear_bad_bookmarks(*manager_, clear_data);
    return {};
  }

  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};

}  // namespace

void add_call_fixup_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<CallFixup>(AnalyzerType::Function));
  out.push_back(std::make_unique<CallFixup>(AnalyzerType::FunctionModifiers));
}

}  // namespace geryon::analysis
