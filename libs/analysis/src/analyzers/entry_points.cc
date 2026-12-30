#include <algorithm>
#include <set>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

/// How a language's defined symbols mark an address.
const program::Program::DefaultSymbol* default_symbol(const program::Program& program, Address a) {
  for (const program::Program::DefaultSymbol& s : program.default_symbols()) {
    if (s.address == a) return &s;
  }
  return nullptr;
}

/// EntryPointAnalyzer: disassembles what the importer said was code.
class EntryPoints final : public Analyzer {
 public:
  explicit EntryPoints(int run_priority = priority::kBlock) : Analyzer("Disassemble Entry Points", "Disassembles entry points in newly added memory.", AnalyzerType::Byte) {
    set_priority(run_priority);
    set_default_enabled(true);
    add_option({"Respect Execute Flag", true, "Respect Execute flag on memory blocks when checking entry points for code.", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    AddressSet set = given;
    const program::Program& p = manager.program();
    listing::ListingModel& model = manager.model();
    const AddressSet execute = execute_set(p);
    if (!execute.empty()) set = set.intersection(execute);

    // The codemap property the importer laid down knows what was code: first of all.
    auto code = p.address_set_map("CodeMap");
    if (!code) return std::unexpected(code.error());
    if (auto r = do_disassembly(manager, *code); !r) return std::unexpected(r.error());

    // Functions with no code, holding a place: disassembled now, their bodies fixed later.
    std::set<Address> dummies;
    std::vector<Address> redo;
    for (const AddressSet::Range& r : set.ranges()) {
      const auto& entries = model.functions().entries();
      for (auto it = entries.lower_bound(r.first); it != entries.end() && it->first <= r.last; ++it) {
        const Address entry = it->first;
        if (model.defined_data_containing(entry) != nullptr && model.is_data(entry) && model.defined_unit(entry)->first == entry) continue;
        if (listing::ListingModel::body_size(*it->second) == 1) redo.push_back(entry);
        if (model.is_instruction(entry)) continue;
        dummies.insert(entry);
      }
    }
    if (auto r = do_disassembly(manager, set_of(dummies)); !r) return std::unexpected(r.error());

    std::set<Address> now, later;
    // Labels.
    const auto& symbols = model.symbols_by_address();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = symbols.lower_bound(r.first); it != symbols.end() && it->first <= r.last; ++it) {
        for (const program::Symbol* s : it->second) {
          if (s->type == model.symbols().label_type) now.insert(it->first);
        }
      }
    }
    // External entry points without a symbol of their own.
    int external_count = 0;
    for (const Address& entry : model.entry_points()) {
      ++external_count;
      const program::Symbol* primary = model.primary_symbol(entry);
      if (set.contains(entry) && (primary == nullptr || primary->source == model.symbols().default_source)) now.insert(entry);
    }
    const bool single = external_count == 1 && now.size() == 1 && model.is_entry_point(*now.begin());
    PseudoDisassembler pseudo(model);
    if (!single) {
      // Suspect ones wait: they may be what a data pointer's name left behind.
      std::set<Address> indirect;
      for (auto it = now.begin(); it != now.end();) {
        const Address entry = *it;
        if (manager.monitor().canceled()) return false;
        if (model.defined_unit(entry)) {
          it = now.erase(it);
          continue;
        }
        const program::Program::DefaultSymbol* defined = default_symbol(p, entry);
        const bool language_entry = defined != nullptr && defined->entry;
        if (!model.is_entry_point(entry)) {
          later.insert(entry);
          it = now.erase(it);
        } else if (language_entry) {
          if (defined->type == "code_ptr") {
            auto to = lay_down_code_pointer(manager, entry);
            if (!to) return std::unexpected(to.error());
            if (*to) indirect.insert(**to);
            it = now.erase(it);
          } else {
            ++it;
          }
        } else if (!pseudo.is_valid_subroutine(entry)) {
          later.insert(entry);
          it = now.erase(it);
        } else {
          ++it;
        }
      }
      now.insert(indirect.begin(), indirect.end());
    }
    if (auto r = do_disassembly(manager, set_of(now)); !r) return std::unexpected(r.error());

    // Anything left is checked loosely.
    pseudo.set_respect_execute(option_bool("Respect Execute Flag"));
    std::set<Address> relocated;
    if (!later.empty()) {
      auto relocations = p.relocations();
      if (!relocations) return std::unexpected(relocations.error());
      for (const program::Relocation& r : *relocations) relocated.insert(r.address);
    }
    for (auto it = later.begin(); it != later.end();) {
      if (manager.monitor().canceled()) return false;
      const Address entry = *it;
      const bool keep = !model.defined_unit(entry) && !relocated.contains(entry) && pseudo.is_valid_subroutine(entry, true, false);
      it = keep ? std::next(it) : later.erase(it);
    }
    if (!later.empty()) {
      if (priority() == priority::kBlock) {
        // Later, if this is block analysis.
        manager.schedule_one_time(std::make_shared<EntryPoints>(priority::kReference - 1), set_of(later));
      } else if (auto r = do_disassembly(manager, set_of(later)); !r) {
        return std::unexpected(r.error());
      }
    }
    if (auto r = fix_dummy_bodies(manager, redo); !r) return std::unexpected(r.error());
    return true;
  }

 private:
  static AddressSet set_of(const std::set<Address>& addresses) {
    AddressSet out;
    for (const Address& a : addresses) out.add(a);
    return out;
  }

  /// layDownCodePointer: where a pointer at `entry` goes.
  static Result<std::optional<Address>> lay_down_code_pointer(Manager& manager, Address entry) {
    std::optional<Address> to;
    listing::ListingModel& model = manager.model();
    auto made = manager.step("Create Data", [&]() -> Result<void> {
      edit::TypeSpec pointer;
      pointer.kind = edit::TypeSpec::Kind::Pointer;
      return manager.editor().create_data(entry, pointer, model);
    });
    if (!made) return std::optional<Address>{};
    const auto value = manager.model().pointer_value(entry);
    if (value && value->offset != 0) {
      auto target = set_target_context(manager, *value);
      if (!target) return std::unexpected(target.error());
      Address code = *target;
      const auto alignment = static_cast<std::uint64_t>(model.instruction_reader().alignment());
      code.offset -= code.offset % alignment;
      to = code;
    }
    return to;
  }

  static Result<void> do_disassembly(Manager& manager, const AddressSet& entries) {
    if (entries.empty()) return {};
    auto made = disassemble(manager, entries);
    if (!made) return std::unexpected(made.error());
    manager.code_defined(*made);
    listing::ListingModel& model = manager.model();
    AddressSet functions;
    for (const AddressSet::Range& r : entries.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        if (model.is_instruction(a) && model.is_entry_point(a) && model.function_containing(a) == nullptr) functions.add(a);
        if (a == r.last) break;
      }
    }
    if (!functions.empty()) {
      CreateFunctionCommand create(functions);
      return create.apply(manager);
    }
    return {};
  }

  /// fixDummyFunctionBodies: which single-address functions to make again, and what else that
  /// takes.
  static Result<void> fix_dummy_bodies(Manager& manager, const std::vector<Address>& redo) {
    listing::ListingModel& model = manager.model();
    std::vector<Address> recreate;
    const auto add = [&](Address a) {
      if (std::ranges::find(recreate, a) == recreate.end()) recreate.push_back(a);
    };
    for (const Address& entry : program::java_hash_order(redo)) {
      const program::Function* function = model.function_at(entry);
      if (function == nullptr || !model.is_instruction(entry)) continue;
      const auto refs = model.references_to(entry);
      bool non_jump = std::ranges::any_of(refs, [](const listing::ListingModel::Xref& r) { return !program::flow_type_info(r.type).jump; });
      if (!non_jump) non_jump = model.has_thunks(*function);
      if (model.is_entry_point(entry) || non_jump) {
        add(entry);
        continue;
      }
      for (const listing::ListingModel::Xref& r : refs) {
        if (const program::Function* f = model.function_containing(r.from)) add(f->entry);
      }
      if (const auto from = model.fall_from(entry)) {
        if (const program::Function* f = model.function_containing(*from)) add(f->entry);
      }
      add(entry);
    }
    for (const Address& entry : program::java_hash_order(std::move(recreate))) {
      auto r = fixup_function_body(manager, model.function_at(entry));
      if (!r) return std::unexpected(r.error());
    }
    return {};
  }
};

/// ExternalEntryFunctionAnalyzer.
class ExternalEntries final : public Analyzer {
 public:
  ExternalEntries() : Analyzer("External Entry References", "Creates function definitions for external entry points where instructions already exist.", AnalyzerType::Byte) {
    set_priority(priority::kCode - 2);
    set_default_enabled(true);
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    AddressSet starts;
    manager.monitor().set_message("Finding External Entry Functions");
    for (const Address& entry : model.entry_points()) {
      if (manager.monitor().canceled()) return false;
      if (!set.contains(entry) || !good_start(model, entry)) continue;
      // Not what's a function already.
      if (model.function_at(entry) == nullptr) starts.add(entry);
    }
    if (!starts.empty()) schedule_function(manager, starts, false);
    return true;
  }

 private:
  /// isGoodFunctionStart: an instruction, that nothing before it falls into.
  static bool good_start(listing::ListingModel& model, Address a) {
    if (!model.is_instruction(a)) return false;
    if (a.offset == 0) return true;
    const auto before = model.instruction_over({a.space, a.offset - 1});
    if (!before) return true;
    return model.fall_through(*before) != a;
  }
};

/// FunctionAnalyzer: functions where something calls.
/// FunctionAnalyzer and, with `only_thunks`, CreateThunkAnalyzer, which goes under the same name.
class SubroutineReferences final : public Analyzer {
 public:
  explicit SubroutineReferences(bool only_thunks = false) : Analyzer("Subroutine References", "Create Function definitions for code that is called.", AnalyzerType::Instruction), only_thunks_(only_thunks) {
    set_priority(only_thunks ? priority::kBlock + 2 : priority::kCode - 1);
    set_default_enabled(true);
    if (only_thunks) add_option({"Create Thunks Early", true, "If checked, create thunk functions early in analysis flow.", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (only_thunks_ && !option_bool("Create Thunks Early")) return true;
    listing::ListingModel& model = manager.model();
    AddressSet starts;
    const auto& from = model.references().from();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = from.lower_bound(r.first); it != from.end() && it->first <= r.last; ++it) {
        if (manager.monitor().canceled()) return false;
        const Address at = it->first;
        const std::optional<std::string> flow = model.flow_type_at(at);
        if (!flow || !program::flow_type_info(*flow).call) continue;
        for (const program::Reference& ref : it->second) {
          // fallthroughCall compares two addresses as objects, so it's never so.
          if (program::flow_type_info(model.ref_type_name(ref.type)).call) starts.add(ref.to);
        }
      }
    }
    // Not what's a function already, unless it only holds a place.
    AddressSet functions;
    for (const AddressSet::Range& r : starts.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        const program::Function* f = model.function_at(a);
        if (f != nullptr && !place_holder_to_fix(model, *f)) functions.add(a);
        if (a == r.last) break;
      }
    }
    starts.remove(functions);
    if (only_thunks_) {
      AddressSet thunks;
      for (const AddressSet::Range& r : starts.ranges()) {
        for (Address a = r.first;; ++a.offset) {
          if (manager.editor().is_thunk(a, model)) thunks.add(a);
          if (a == r.last) break;
        }
      }
      starts = std::move(thunks);
    }
    if (!starts.empty()) schedule_function(manager, starts, false);
    return true;
  }

 private:
  static bool place_holder_to_fix(listing::ListingModel& model, const program::Function& f) {
    if (f.external || listing::ListingModel::body_size(f) > 1) return false;
    if (!model.is_instruction(f.entry)) return false;
    const std::optional<std::string> flow = model.flow_type_at(f.entry);
    return model.instruction_length(f.entry) > 1 || !flow || !program::flow_type_info(*flow).terminal;
  }

  bool only_thunks_ = false;
};

}  // namespace

std::shared_ptr<Analyzer> subroutine_references() { return std::make_shared<SubroutineReferences>(); }

void add_entry_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<EntryPoints>());
  out.push_back(std::make_unique<ExternalEntries>());
  out.push_back(std::make_unique<SubroutineReferences>(true));
  out.push_back(std::make_unique<SubroutineReferences>());
}

}  // namespace geryon::analysis
