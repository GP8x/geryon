#include <algorithm>
#include <fstream>
#include <set>
#include <string>

#include "analyzers.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::string_view kProperty = "functionNamesFile";

/// NonReturningFunctionNames.
std::vector<std::filesystem::path> name_files(const std::filesystem::path& install, const program::Program& program) {
  const std::vector<std::filesystem::path> dirs = module_data_dirs(install);
  DecisionTree tree;
  for (const std::filesystem::path& dir : dirs) {
    if (std::filesystem::exists(dir / "noReturnFunctionConstraints.xml")) (void)tree.load(dir / "noReturnFunctionConstraints.xml", {std::string(kProperty)});
  }
  std::vector<std::filesystem::path> out;
  for (const std::string& name : tree.decisions(program, kProperty)) {
    if (auto file = find_data_file(dirs, name); !file.empty()) out.push_back(std::move(file));
  }
  return out;
}

/// NoReturnFunctionAnalyzer: functions known by name not to return.
class KnownNoReturn final : public Analyzer {
 public:
  KnownNoReturn() : Analyzer("Non-Returning Functions - Known", "Locates known functions by name, that generally do not return (exit, abort, etc) and sets the \"No Return\" flag.", AnalyzerType::Byte) {
    set_default_enabled(true);
    // Ahead of almost all else: non-returning functions cause many issues slow to fix later.
    set_priority(priority::kFormat - 3);
    add_option({"Create Analysis Bookmarks", true, "If checked, an analysis bookmark will created on each function marked as non-returning.", {}});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (!loaded_) load(manager);
    listing::ListingModel& model = manager.model();
    const program::SymbolTable& symbols = model.symbols();
    std::vector<const program::Symbol*> primaries;
    const auto& by_address = model.symbols_by_address();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = by_address.lower_bound(r.first); it != by_address.end() && it->first <= r.last; ++it) {
        if (const program::Symbol* s = model.primary_symbol(it->first)) primaries.push_back(s);
      }
    }
    std::vector<std::int64_t> ids;
    for (const program::Symbol* s : primaries) ids.push_back(s->id);
    std::uint64_t done = 0;
    for (const std::int64_t id : ids) {
      if (manager.monitor().canceled()) return false;
      manager.monitor().set_progress(++done, ids.size());
      const program::Symbol* s = symbols.find(id);
      if (s == nullptr) continue;
      std::string_view name;
      const std::string full = symbols.name(*s);
      name = full;
      name.remove_prefix(std::min(name.find_first_not_of('_'), name.size()));
      const bool known = names_.contains(name) || std::ranges::any_of(prefixes_, [&](const std::string& p) { return name.starts_with(p); });
      if (!known) continue;
      if (auto r = mark(manager, *s); !r) return std::unexpected(r.error());
    }
    return true;
  }

 private:
  void load(Manager& manager) {
    loaded_ = true;
    for (const std::filesystem::path& file : name_files(manager.install(), manager.program())) {
      std::ifstream in(file);
      std::string line;
      while (std::getline(in, line)) {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos) continue;
        std::string text = line.substr(first, line.find_last_not_of(" \t\r") - first + 1);
        if (text.front() == '#') continue;
        text.erase(0, text.find_first_not_of('_'));
        if (text.ends_with('*')) {
          text.pop_back();
          prefixes_.insert(std::move(text));
        } else {
          names_.insert(std::move(text));
        }
      }
    }
  }

  /// checkForAssociatedExternalSymbol: a pointer to something external stands for it.
  static const program::Symbol* associated_external(listing::ListingModel& model, const program::Symbol& symbol) {
    if (symbol.address.space->type == program::SpaceType::External) return &symbol;
    if (!model.is_data(symbol.address) || model.defined_unit(symbol.address)->first != symbol.address || !model.pointer_value(symbol.address)) return &symbol;
    const auto refs = model.references().from().find(symbol.address);
    if (refs == model.references().from().end()) return &symbol;
    for (const program::Reference& r : refs->second) {
      if (r.to.space->type == program::SpaceType::External) return model.primary_symbol(r.to);
    }
    return &symbol;
  }

  Result<void> mark(Manager& manager, const program::Symbol& found) {
    listing::ListingModel& model = manager.model();
    const program::SymbolTable& symbols = model.symbols();
    // Only what's global, or in a library: Menu::_exit() isn't exit().
    const std::int64_t parent = symbols.parent_namespace(found);
    const program::Symbol* outer = symbols.find(parent);
    if (parent != 0 && (outer == nullptr || outer->type != symbols.library_type)) return {};
    const program::Symbol* symbol = associated_external(model, found);
    if (symbol == nullptr) return {};
    if (symbol->address.space->type == program::SpaceType::External) {
      const std::int64_t id = symbol->id;
      return manager.step("Set No Return", [&]() -> Result<void> {
        auto made = manager.editor().create_external_function(id);
        if (!made) return std::unexpected(made.error());
        return manager.editor().set_noreturn(*made, true);
      });
    }
    const Address address = symbol->address;
    if (symbol->type == symbols.label_type) {
      if (outer != nullptr) return {};  // a library's no parent for a function here
      auto made = create_function(manager, address);
      if (!made) return std::unexpected(made.error());
    }
    const program::Function* function = model.function_at(address);
    if (function == nullptr) {
      manager.log(name(), "Failed to create \"no return\" function " + symbols.path(*symbol) + " at " + address.str());
      return {};
    }
    const std::int64_t id = function->symbol->id;
    return manager.step("Set No Return", [&]() -> Result<void> {
      if (auto r = manager.editor().set_noreturn(id, true); !r) return r;
      if (!option_bool("Create Analysis Bookmarks")) return {};
      return manager.editor().set_bookmark(address, "Analysis", "Non-Returning Function", "Non-Returning Function Identified");
    });
  }

  bool loaded_ = false;
  std::set<std::string, std::less<>> names_, prefixes_;
};

/// FindNoReturnFunctionsAnalyzer: what follows calls gives away that they don't come back.
class DiscoveredNoReturn final : public Analyzer {
 public:
  DiscoveredNoReturn()
      : Analyzer("Non-Returning Functions - Discovered",
                 "As code is disassembled, discovers indications that functions do not return.  When a threshold of evidence is crossed, functions are marked non-returning.The one-shot analysis action can be used if functions were created while this analyzer was disabled or not present.",
                 AnalyzerType::Instruction) {
    set_priority(priority::kDisassembly + 2);
    set_one_time();
    add_option({"Function Non-return Threshold", std::int64_t{3}, "Enter the number of indications for a given function before it is considered non-returning.", {}});
    add_option({"Repair Flow Damage", true, "Signals to repair any flow after a call to found non-returning functions.", {}});
    add_option({"Create Analysis Bookmarks", true, "Signals to create an analysis bookmark on each function marked as non-returning.", {}});
  }

  [[nodiscard]] bool default_enabled(const program::Program& program) const override {
    const auto& properties = program.language_properties();
    const auto value = properties.find("enableNoReturnAnalysis");
    return value == properties.end() || value->second != "false";
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    manager_ = &manager;
    model_ = &manager.model();
    x86_ = manager.program().language().processor == "x86";
    AddressSet no_return;
    // Again with what's known by now, if it left doubts.
    if (detect(no_return, set)) detect(no_return, set);
    std::vector<Address> found;
    for (const AddressSet::Range& r : no_return.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        found.push_back(a);
        if (a == r.last) break;
      }
    }
    std::uint64_t done = 0;
    for (const Address& address : found) {
      if (manager.monitor().canceled()) return false;
      manager.monitor().set_progress(++done, found.size());
      if (auto r = set_non_returning(address); !r) return std::unexpected(r.error());
      if (auto r = set_no_fall_through(address); !r) return std::unexpected(r.error());
      if (auto r = fix_calling_bodies(address); !r) return std::unexpected(r.error());
    }
    if (option_bool("Repair Flow Damage")) {
      for (const Address& address : found) {
        auto locations = repair_locations(address);
        if (!locations) return std::unexpected(locations.error());
        if (locations->empty()) continue;
        AddressSet keep = manager.protected_locations();
        keep.add(no_return);
        if (auto r = clear_flow_and_repair(manager, *locations, keep, true, false, true); !r) return std::unexpected(r.error());
      }
    }
    return true;
  }

 private:
  [[nodiscard]] bool is_call_to(const std::string& type) const { return program::flow_type_info(type).call; }

  /// Instruction.getFlows.
  [[nodiscard]] std::vector<Address> flows_of(Address at) const {
    std::vector<Address> flows;
    const auto& from = model_->references().from();
    if (const auto refs = from.find(at); refs != from.end()) {
      for (const program::Reference& ref : refs->second) {
        const std::string type = model_->ref_type_name(ref.type);
        if (program::is_flow_ref_type(type) && !program::is_indirect_ref_type(type) && std::ranges::find(flows, ref.to) == flows.end()) flows.push_back(ref.to);
      }
    }
    return program::java_hash_order(std::move(flows));
  }

  [[nodiscard]] bool detect(AddressSet& no_return, const AddressSet& check_set) {
    AddressSet checked;
    bool suspicious = false;
    const auto threshold = option_int("Function Non-return Threshold");
    const auto& from = model_->references().from();
    const auto& to = model_->references().to();
    for (const AddressSet::Range& r : check_set.ranges()) {
      for (auto it = from.lower_bound(r.first); it != from.end() && it->first <= r.last; ++it) {
        if (manager_->monitor().canceled()) return suspicious;
        const Address address = it->first;
        if (checked.contains(address)) continue;
        checked.add(address);
        const std::optional<std::string> flow = model_->flow_type_at(address);
        if (!flow) continue;
        const program::FlowTypeInfo info = program::flow_type_info(*flow);
        if (!info.call || !info.fall) continue;
        if (!indicates_no_return(address)) continue;
        // The other calls to the same place.
        for (const Address& target : flows_of(address)) {
          if (has_fall_through_fixup(target)) continue;
          std::int64_t count = 1;
          if (const auto callers = to.find(target); callers != to.end()) {
            for (const program::ReferenceTable::Source& s : callers->second) {
              if (!is_call_to(model_->ref_type_name(s.type))) continue;
              if (checked.contains(s.from)) continue;
              checked.add(s.from);
              if (no_return.contains(target)) continue;
              if (!model_->is_instruction(s.from) || !indicates_no_return(s.from)) continue;
              if (++count >= threshold) {
                no_return.add(target);
                break;
              }
            }
          }
          if (count < threshold) {
            if (only_calls_no_return(target, no_return)) {
              no_return.add(target);
              continue;
            }
            suspicious = true;
          }
        }
      }
    }
    return suspicious;
  }

  /// hasCallFixupWithFallThrough: such a fixup says what the function does after all.
  [[nodiscard]] bool has_fall_through_fixup(Address target) const {
    const program::Function* f = model_->function_at(target);
    if (f == nullptr || !f->call_fixup || f->call_fixup->empty()) return false;
    const decomp::InjectLibrary* library = manager_->inject();
    const auto* payload = library != nullptr ? library->find(decomp::Queries::Inject::CallFixup, *f->call_fixup) : nullptr;
    return payload != nullptr && payload->falls_through;
  }

  /// targetOnlyCallsNoReturn.
  [[nodiscard]] bool only_calls_no_return(Address target, const AddressSet& no_return) {
    SimpleBlockModel blocks(*model_);
    std::vector<Address> todo{target};
    AddressSet visited;
    bool hit = false;
    while (!todo.empty()) {
      const Address at = todo.back();
      todo.pop_back();
      const CodeBlock* block = blocks.block_at(at);
      if (block == nullptr) return false;
      if (visited.contains(at)) continue;
      visited.add(at);
      const CodeBlock here = *block;
      const program::FlowTypeInfo flow = program::flow_type_info(blocks.flow_type(here));
      if (flow.terminal && !flow.call) return false;  // a Call_Return's to be looked at
      const std::vector<BlockFlow> destinations = blocks.destinations(here);
      if (destinations.empty()) return false;
      for (const BlockFlow& destination : destinations) {
        const program::FlowTypeInfo info = program::flow_type_info(destination.type);
        if (info.call || info.jump) {
          if (no_return.contains(destination.to)) {
            hit = true;
            continue;
          }
          const program::Function* f = model_->function_at(destination.to);
          if (f != nullptr && model_->functions().resolved(*f).noreturn()) {
            hit = true;
            continue;
          }
          // Hit terminal with a call that returns (could be a jump as well).
          if (flow.terminal && (info.call || f != nullptr)) return false;
        }
        if (info.call || program::is_indirect_ref_type(destination.type)) continue;
        todo.push_back(destination.to);
      }
    }
    return hit;
  }

  /// checkNonReturningIndicators.
  [[nodiscard]] bool indicates_no_return(Address call) const {
    std::optional<Address> fall = model_->fall_through(call);
    const program::Function* calling = model_->function_containing(call);
    const auto& entries = model_->functions().entries();
    std::optional<Address> next_function;
    if (fall) {
      if (const auto next = entries.lower_bound(*fall); next != entries.end()) next_function = next->first;
    }
    while (fall) {
      if (next_function == fall) return true;  // a function's defined after the call
      if (!model_->is_instruction(*fall)) return true;  // falls into data
      const int length = model_->instruction_length(*fall);
      if (next_function && next_function->space == fall->space && *fall <= *next_function && next_function->offset < fall->offset + static_cast<std::uint64_t>(length)) return true;
      if (inconsistent_refs_to(*fall, calling)) return true;
      // INT3 after a call on x86 is alignment padding.
      if (x86_) {
        const program::InstructionReader::Stored* stored = model_->instruction_reader().find(*fall);
        auto in = stored != nullptr ? model_->instruction_reader().get(*stored) : std::unexpected(Error{});
        if (in && in->mnemonic == "INT3") return true;
      }
      const std::optional<std::string> flow = model_->flow_type_at(*fall);
      fall = flow == "FALL_THROUGH" ? model_->fall_through(*fall) : std::nullopt;
    }
    return false;
  }

  /// hasInconsistentRefsTo.
  [[nodiscard]] bool inconsistent_refs_to(Address addr, const program::Function* calling) const {
    const auto& to = model_->references().to();
    const auto sources = to.find(addr);
    if (sources == to.end()) return false;
    for (const program::ReferenceTable::Source& s : sources->second) {
      const std::string type = model_->ref_type_name(s.type);
      if (program::is_read_ref_type(type) || program::is_write_ref_type(type)) {
        // From the function the call's in, before this: that's the better indicator.
        if (calling == nullptr) return true;
        if (s.from < addr && calling == model_->function_containing(s.from)) return true;
      }
      if (is_call_to(type)) return true;
    }
    return false;
  }

  Result<void> set_non_returning(Address entry) {
    const program::Function* f = model_->function_at(entry);
    if (f == nullptr) {
      auto made = create_function(*manager_, entry);
      if (!made) return std::unexpected(made.error());
      f = model_->function_at(entry);
      if (f == nullptr) return {};
    }
    const std::int64_t id = f->symbol->id;
    return manager_->step("Set Function No Return", [&]() -> Result<void> { return manager_->editor().set_noreturn(id, true); });
  }

  [[nodiscard]] std::vector<Address> callers_of(Address entry) const {
    std::vector<Address> out;
    const auto& to = model_->references().to();
    if (const auto sources = to.find(entry); sources != to.end()) {
      for (const program::ReferenceTable::Source& s : sources->second) {
        if (is_call_to(model_->ref_type_name(s.type))) out.push_back(s.from);
      }
    }
    return out;
  }

  Result<void> set_no_fall_through(Address entry) {
    constexpr int kCallReturn = 3;
    for (const Address& from : callers_of(entry)) {
      if (!model_->is_instruction(from) || !model_->fall_through(from)) continue;
      auto r = manager_->step("Set Flow Override", [&]() -> Result<void> { return manager_->editor().set_flow_override(from, kCallReturn, *model_); });
      if (!r) return r;
    }
    return {};
  }

  /// fixCallingFunctionBody.
  Result<void> fix_calling_bodies(Address entry) {
    if (option_bool("Create Analysis Bookmarks")) {
      auto r = manager_->step("Set Bookmark", [&]() -> Result<void> { return manager_->editor().set_bookmark(entry, "Analysis", "Non-Returning Function", "Non-Returning Function Found"); });
      if (!r) return r;
    }
    AddressSet fixed;
    for (const Address& from : callers_of(entry)) {
      if (fixed.contains(from)) continue;
      const program::Function* f = model_->function_containing(from);
      if (f == nullptr) continue;
      AddressSet old_body;
      for (const auto& [first, last] : f->body) old_body.add(first, last);
      AddressSet fresh = function_body(*manager_, f->entry, true);  // getFunctionBody(cp, entry)
      if (old_body == fresh) {
        fixed.add(fresh);
        continue;
      }
      auto r = fixup_function_body(*manager_, f);
      if (!r) return std::unexpected(r.error());
      if (const program::Function* now = model_->function_containing(from)) {
        for (const auto& [first, last] : now->body) fixed.add(first, last);
      }
    }
    return {};
  }

  /// skipNOPS.
  [[nodiscard]] Address skip_nops(Address addr) {
    constexpr int kLoad = 2, kStore = 3, kCallOther = 11, kSegmentOp = 67;
    for (int count = 0; count < 16; ++count) {
      if (!model_->is_instruction(addr) || model_->flow_type_at(addr) != "FALL_THROUGH") return addr;
      auto ops = model_->pcode_ops(addr, false);
      if (ops) {
        for (const lang::PcodeOpData& op : *ops) {
          if (op.code == kLoad || op.code == kStore || op.code == kCallOther || op.code == kSegmentOp) return addr;
          if (op.output && op.output->space != "unique") return addr;
        }
      }
      const std::optional<Address> fall = model_->fall_through(addr);
      if (!fall) return addr;
      addr = *fall;
    }
    return addr;
  }

  [[nodiscard]] bool has_flow_into(Address a) const {
    const auto& to = model_->references().to();
    const auto sources = to.find(a);
    if (sources == to.end()) return false;
    return std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) { return program::is_flow_ref_type(model_->ref_type_name(s.type)); });
  }

  /// findRepairLocations.
  Result<AddressSet> repair_locations(Address entry) {
    AddressSet clear_instructions, clear_data;
    for (const Address& from : callers_of(entry)) {
      if (!model_->is_instruction(from)) continue;
      std::optional<Address> fall = model_->fall_through(from);
      if (!fall) fall = Address{from.space, from.offset + static_cast<std::uint64_t>(default_fall_offset(from))};
      if (*fall == entry) continue;  // never where it's marked
      // An entry point right below stays.
      const Address check = skip_nops(*fall);
      if (model_->is_entry_point(check) || model_->is_entry_point(*fall)) continue;
      if (has_flow_into(*fall) || has_flow_into(check)) continue;
      if (model_->is_instruction(*fall)) {
        clear_instructions.add(*fall);
      } else {
        clear_data.add(*fall);
      }
    }
    // Data's not cleared, only its bookmarks.
    if (!clear_data.empty()) {
      if (auto r = clear_bad_bookmarks(*manager_, clear_data); !r) return std::unexpected(r.error());
    }
    return clear_instructions;
  }

  /// getDefaultFallThroughOffset.
  [[nodiscard]] int default_fall_offset(Address at) const {
    const program::InstructionReader::Stored* stored = model_->instruction_reader().find(at);
    return stored != nullptr ? model_->instruction_reader().fall_offset(*stored) : model_->instruction_length(at);
  }

  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
  bool x86_ = false;
};

}  // namespace

void add_no_return_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<KnownNoReturn>());
  out.push_back(std::make_unique<DiscoveredNoReturn>());
}

}  // namespace geryon::analysis
