#include <algorithm>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <string_view>

#include "analyzers.hh"
#include "byte_patterns.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;
using program::FlowTypeInfo;

namespace {

constexpr std::string_view kPatternFile = "patternfile";

/// Patterns.findPatternFiles.
std::vector<std::filesystem::path> pattern_files(const std::filesystem::path& install, const program::Program& program, const char* constraints) {
  std::vector<std::filesystem::path> dirs;
  for (const std::filesystem::path& data : module_data_dirs(install)) {
    if (std::filesystem::is_directory(data / "patterns")) dirs.push_back(data / "patterns");
  }
  DecisionTree tree;
  for (const std::filesystem::path& dir : dirs) {
    if (std::filesystem::exists(dir / constraints)) (void)tree.load(dir / constraints, {std::string(kPatternFile)});
  }
  std::vector<std::filesystem::path> out;
  for (const std::string& name : tree.decisions(program, kPatternFile)) {
    if (auto file = find_data_file(dirs, name); !file.empty()) out.push_back(std::move(file));
  }
  return out;
}

/// PossibleDelayedFunctionCreator: what might start a function, once the dust has settled.
class DelayedFunctions final : public Analyzer {
 public:
  DelayedFunctions() : Analyzer("Function Start Search delayed", "", AnalyzerType::Byte) { set_priority(priority::kData + 1); }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    AddressSet starts;
    for (const AddressSet::Range& r : set.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        if (manager.monitor().canceled()) return false;
        const auto refs = model.references_to(a);
        const bool conditional = std::ranges::any_of(refs, [&](const listing::ListingModel::Xref& x) { return x.to == a && program::flow_type_info(x.type).conditional; });
        if (!conditional) {
          if (const program::Function* f = model.function_containing(a)) {
            if (f->entry != a) {
              auto done = manager.step("Set Bookmark", [&]() -> Result<void> {
                return manager.editor().set_bookmark(a, "Analysis", name() + " Overlap", "Function exists at probable good function start");
              });
              if (!done) return std::unexpected(done.error());
            }
          } else {
            starts.add(a);
          }
        }
        if (a == r.last) break;
      }
    }
    CreateFunctionCommand create(starts);
    if (auto r = create.apply(manager); !r) return std::unexpected(r.error());
    return true;
  }
};

/// FunctionStartAnalyzer: function starts by the byte patterns that are usual for the compiler.
class FunctionStart final : public Analyzer {
 public:
  enum class Variant { Search, PreSearch, AfterCode, AfterData, AtFunctions };

  explicit FunctionStart(Variant variant) : Analyzer(name_of(variant), description_of(variant), type_of(variant)), variant_(variant) {
    set_priority(priority_of(variant));
    set_default_enabled(true);
    if (variant == Variant::Search || variant == Variant::PreSearch) set_one_time();
    add_option({"Search Data Blocks", false, "Search for byte patterns in blocks that are not executable", {}});
    add_option({"Bookmark Functions", false, "Place a bookmark at functions that were discovered by a pattern", {}});
  }

  bool can_analyze(const program::Program& p) const override {
    return true;
    (void)p;
  }

  void prepare(Manager& manager) {
    if (prepared_) return;
    prepared_ = true;
    std::vector<BytePattern> patterns;
    const char* constraints = variant_ == Variant::PreSearch ? "prepatternconstraints.xml" : "patternconstraints.xml";
    for (const std::filesystem::path& file : pattern_files(manager.install(), manager.program(), constraints)) {
      if (auto r = read_patterns(file, patterns); !r) manager.log(name(), r.error().message);
    }
    for (const BytePattern& p : patterns) {
      for (const PatternAction& a : p.actions) {
        if (a.after.starts_with("func") || a.after.starts_with("inst") || a.after.starts_with("def")) has_code_ = true;
        if (a.after.starts_with("data") || a.after.starts_with("ptr") || a.after.starts_with("def")) has_data_ = true;
        if (a.valid_function) has_function_ = true;
      }
    }
    searcher_.emplace(std::move(patterns));
  }

  /// canAnalyze, which for these takes reading the patterns.
  [[nodiscard]] bool wanted(Manager& manager) {
    prepare(manager);
    if (searcher_->empty()) return false;
    switch (variant_) {
      case Variant::Search:
      case Variant::PreSearch: return true;
      case Variant::AfterCode: return has_code_ || has_data_;
      case Variant::AfterData: return has_data_;
      case Variant::AtFunctions: return has_function_;
    }
    return false;
  }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    if (!wanted(manager)) return true;
    AddressSet set = given;
    AddressSet& potential = manager.address_map("PreFunctionMatch");
    if (variant_ == Variant::AtFunctions) {
      set = set.intersection(potential);
      if (set.empty()) return true;
    }
    function_results_.clear();
    possible_results_.clear();
    disassembly_.clear();
    code_locations_.clear();
    failed_.clear();
    const program::Program& p = manager.program();
    const AddressSet execute = execute_set(p);
    if (!execute.empty() && !option_bool("Search Data Blocks")) set = set.intersection(execute);
    potential.remove(given);
    context_.clear();
    Result<void> problem{};
    searcher_->search(p, set, [&](const BytePattern& pattern, Address at) {
      if (manager.monitor().canceled()) return false;
      if (!pattern.check_post_rules(static_cast<std::int64_t>(at.offset) - pattern.mark)) return true;
      context_.clear();
      for (const PatternAction& action : pattern.actions) {
        if (auto r = apply(manager, action, at); !r) {
          problem = r;
          return false;
        }
      }
      if (!failed_.contains(at)) {
        if (auto r = set_context(manager, at); !r) {
          problem = r;
          return false;
        }
      }
      context_.clear();
      return true;
    });
    if (!problem) return std::unexpected(problem.error());
    if (!disassembly_.empty()) {
      // Known starts now, at this priority; what's only possible later.
      schedule_disassembly(manager, disassembly_.intersection(function_results_));
      AddressSet delayed = disassembly_;
      delayed.remove(function_results_);
      schedule_disassembly(manager, delayed, priority::kDisassembly);
    }
    manager.protect(code_locations_);
    if (!possible_results_.empty()) {
      possible_results_.remove(function_results_);
      manager.schedule_one_time(std::make_shared<DelayedFunctions>(), possible_results_);
    }
    if (!function_results_.empty()) schedule_function(manager, function_results_, false);
    return true;
  }

 private:
  static std::string name_of(Variant v) {
    switch (v) {
      case Variant::PreSearch: return "Function Start Pre Search";
      case Variant::AfterCode: return "Function Start Search After Code";
      case Variant::AfterData: return "Function Start Search After Data";
      default: return "Function Start Search";
    }
  }
  static std::string description_of(Variant v) {
    if (v == Variant::PreSearch) return "Search for architecture/compiler specific patterns that are better found before any code is disassembled, such as known patterns for ARM functions that handle switch tables and don't return.";
    return "Search for architecture specific byte patterns: typically starts of functions";
  }
  static AnalyzerType type_of(Variant v) {
    switch (v) {
      case Variant::AfterCode: return AnalyzerType::Instruction;
      case Variant::AfterData: return AnalyzerType::Data;
      case Variant::AtFunctions: return AnalyzerType::Function;
      default: return AnalyzerType::Byte;
    }
  }
  static int priority_of(Variant v) {
    switch (v) {
      case Variant::PreSearch: return priority::kBlock - 1;
      case Variant::AfterCode:
      case Variant::AfterData: return priority::kDataTypePropagation - 2;
      case Variant::AtFunctions: return priority::kFunction - 2;
      default: return priority::kCode + 2;
    }
  }

  /// setCurrentContext: what the pattern says of the context goes down here.
  Result<void> set_context(Manager& manager, Address at) {
    for (const auto& [reg, value] : context_) {
      const program::Register* r = manager.program().registers().find(reg);
      if (r == nullptr) continue;
      // Context conflicts cause problems: what's been laid down already wins.
      const std::string name = reg;
      const std::uint64_t v = value;
      (void)manager.step("Set Context", [&]() -> Result<void> { return manager.editor().set_register_value(name, at, at, v); });
    }
    context_.clear();
    return {};
  }

  Result<void> apply(Manager& manager, const PatternAction& action, Address at) {
    listing::ListingModel& model = manager.model();
    const auto undefined_here = [&] { return model.containing(at).has_value() && !model.defined_unit(at); };
    if (action.kind == "setcontext") {
      if (model.defined_unit(at)) return {};
      if (manager.program().registers().find(action.context_register) != nullptr) context_.emplace_back(action.context_register, action.context_value);
      return {};
    }
    if (action.kind == "codeboundary") {
      if (undefined_here()) {
        if (auto r = set_context(manager, at); !r) return r;
        disassembly_.add(at);
        code_locations_.add(at);
      } else if (model.is_instruction(*model.defined_unit(at).transform([](const auto& u) { return u.first; }).or_else([&] { return std::optional(at); }))) {
        code_locations_.add(at);
      }
      return {};
    }
    const bool possible = action.kind == "possiblefuncstart";
    if (!prerequisites(manager, action, at)) {
      if (!possible) context_.clear();
      return {};
    }
    auto r = apply_to_set(manager, action, at, possible ? possible_results_ : function_results_);
    if (!possible) context_.clear();
    return r;
  }

  bool prerequisites(Manager& manager, const PatternAction& action, Address at) {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    if (!action.section.empty()) {
      const program::MemoryBlock* block = p.block_at(at);
      const std::regex* pattern = section_pattern(action.section);
      if (block == nullptr || pattern == nullptr || !std::regex_match(block->name, *pattern)) return false;
    }
    if (action.valid_function && model.function_at(at) == nullptr) {
      failed_.add(at);
      manager.address_map("PreFunctionMatch").add(at);
      return false;
    }
    if (!after_check(manager, action, at)) {
      failed_.add(at);
      return false;
    }
    if (action.valid_min == 0) return true;
    PseudoDisassembler pseudo(model);
    PseudoContext context(model);
    for (const auto& [reg, value] : context_) {
      if (const program::Register* r = p.registers().find(reg)) context.set_value(*r, at, value);
    }
    if (action.valid_max > 0) pseudo.set_max_instructions(action.valid_max);
    if (action.valid_min == -1) return pseudo.check_valid_subroutine(at, context, true, true, action.contiguous);
    const bool valid = pseudo.check_valid_subroutine(at, context, true, false, action.contiguous);
    return valid && pseudo.last_check_count() >= action.valid_min;
  }

  static const program::Function* function_above(listing::ListingModel& model, Address at) {
    return at.offset == 0 ? nullptr : model.function_containing({at.space, at.offset - 1});
  }

  static bool in_function_above(listing::ListingModel& model, Address at, const program::Function* above) {
    if (at.offset == 0) return false;
    const Address before{at.space, at.offset - 1};
    if (above != nullptr) {
      const program::Function* mine = model.function_containing(at);
      return mine != nullptr && mine->entry == above->entry;
    }
    // No function above: an instruction falling here, or a reference, would make this part of
    // something.
    if (const auto instruction = model.instruction_over(before); instruction && model.fall_through(*instruction) == at) return true;
    for (const listing::ListingModel::Xref& x : model.references_to(at)) {
      if (x.to != at) continue;
      const bool data = program::is_data_ref_type(x.type);
      if (data && !program::is_read_ref_type(x.type) && !program::is_write_ref_type(x.type)) continue;
      return true;
    }
    return false;
  }

  static bool pure_data_references(listing::ListingModel& model, Address at) {
    bool any = false;
    for (const listing::ListingModel::Xref& x : model.references_to(at)) {
      if (x.to != at) continue;
      any = true;
      if (!program::is_data_ref_type(x.type) || program::is_read_ref_type(x.type) || program::is_write_ref_type(x.type)) return false;
    }
    return any;
  }

  /// checkAfterName.
  bool after_check(Manager& manager, const PatternAction& action, Address at) {
    if (action.after.empty()) return true;
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    if (at.offset == 0 || p.block_at({at.space, at.offset - 1}) == nullptr) return true;
    const Address check{at.space, at.offset - 1};
    if (p.block_at(at)->start == at) return true;
    const std::string& name = action.after;
    if (name.starts_with("func")) {
      const program::Function* above = function_above(model, at);
      return above != nullptr && !in_function_above(model, at, above);
    }
    if (name.starts_with("inst")) return model.instruction_over(check).has_value();
    if (name.starts_with("data")) return model.defined_data_containing(check) != nullptr;
    if (name.starts_with("ptr")) return pure_data_references(model, at);
    if (name.starts_with("def")) {
      if (model.instruction_over(check)) return !in_function_above(model, at, function_above(model, at));
      if (model.defined_data_containing(check) != nullptr) return true;
      return pure_data_references(model, at);
    }
    return true;
  }

  void bookmark(Manager& manager, const PatternAction& action, Address at, int pattern) {
    if (!option_bool("Bookmark Functions")) return;
    const std::string category = (action.kind == "possiblefuncstart" ? "Possible " : "") + name();
    (void)manager.step("Set Bookmark", [&]() -> Result<void> { return manager.editor().set_bookmark(at, "Analysis", category, "Match pattern " + std::to_string(pattern)); });
  }

  /// applyActionToSet.
  Result<void> apply_to_set(Manager& manager, const PatternAction& action, Address at, AddressSet& results) {
    listing::ListingModel& model = manager.model();
    const auto alignment = static_cast<std::uint64_t>(model.instruction_reader().alignment());
    if (at.offset % alignment != 0) return {};
    const program::Function* function = model.function_containing(at);
    if (model.containing(at)) {
      const auto unit = model.defined_unit(at);
      if (!unit) {
        if (auto r = set_context(manager, at); !r) return r;
        disassembly_.add(at);
        code_locations_.add(at);
        results.add(at);
        bookmark(manager, action, at, 0);
      } else if (unit->instruction) {
        if (function == nullptr && !in_function_above(model, at, function_above(model, at))) {
          results.add(at);
          bookmark(manager, action, at, 0);
        }
        code_locations_.add(at);
      }
    }
    if (function != nullptr && action.no_return) {
      const std::int64_t id = function->symbol->id;
      auto r = manager.step("Set No Return", [&]() -> Result<void> { return manager.editor().set_noreturn(id, true); });
      if (!r) return r;
    }
    if (function != nullptr && action.thunk && !function->thunked) {
      if (auto r = create_thunk(manager, at); !r) return r;
    }
    if (action.label) {
      // setFunctionLabel: once.
      const bool named = std::ranges::any_of(model.symbols_at(at), [&](const listing::ListingModel::StoredSymbol& s) { return s.name.find(*action.label) != std::string::npos; });
      if (!named) {
        bool made = false;
        auto r = manager.step("Create Label", [&]() -> Result<void> {
          auto id = manager.editor().create_label(at, *action.label, 0, model.symbols().analysis_source);
          if (!id) return {};  // should not happen, unless there are bad characters in the name
          made = true;
          (void)manager.editor().set_primary(*id);
          return {};
        });
        if (!r) return r;
        if (made && model.function_containing(at) != nullptr) {
          AddressSet here;
          here.add(at);
          manager.function_defined(here);
        }
      }
    }
    return {};
  }

  Variant variant_;
  bool prepared_ = false, has_code_ = false, has_data_ = false, has_function_ = false;
  std::optional<PatternSearcher> searcher_;
  AddressSet function_results_, possible_results_, disassembly_, code_locations_, failed_;
  std::map<std::string, std::optional<std::regex>> section_patterns_;

  /// The "section" attribute as Pattern.compile reads it, compiled once: a leading "(?i)", Java's
  /// inline flag (the x86 gcc patterns' "(?i)(\.plt(\.sec)?)"), is ECMAScript's icase. One that
  /// doesn't compile here matches nothing.
  const std::regex* section_pattern(const std::string& text) {
    auto [it, added] = section_patterns_.try_emplace(text);
    if (added) {
      std::string_view body = text;
      auto flags = std::regex::ECMAScript;
      if (body.starts_with("(?i)")) {
        body.remove_prefix(4);
        flags |= std::regex::icase;
      }
      try {
        it->second.emplace(std::string(body), flags);
      } catch (const std::regex_error&) {
      }
    }
    return it->second ? &*it->second : nullptr;
  }
  std::vector<std::pair<std::string, std::uint64_t>> context_;
};

}  // namespace

void add_function_start_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<FunctionStart>(FunctionStart::Variant::PreSearch));
  out.push_back(std::make_unique<FunctionStart>(FunctionStart::Variant::Search));
  out.push_back(std::make_unique<FunctionStart>(FunctionStart::Variant::AtFunctions));
  out.push_back(std::make_unique<FunctionStart>(FunctionStart::Variant::AfterCode));
  out.push_back(std::make_unique<FunctionStart>(FunctionStart::Variant::AfterData));
}

}  // namespace geryon::analysis
