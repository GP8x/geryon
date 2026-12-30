#include <algorithm>
#include <array>
#include <cstdio>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <tuple>

#include "address_table.hh"
#include "analyzers.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kCBranch = 5;
constexpr std::int32_t kDefaultCase = static_cast<std::int32_t>(0xbad1abe1);
constexpr std::int64_t kConstant = 2;  // MutabilitySettingsDefinition.CONSTANT

/// resolveComputableFlow's evaluator: how many computed flows a block's constants lead to.
class BlockConstants final : public ContextEvaluator {
 public:
  explicit BlockConstants(Manager& manager) : manager_(manager) {}
  [[nodiscard]] int found() const { return found_; }
  bool evaluate_context_before(VarnodeContext&, const FlowInstruction& instruction) override {
    // A branch would split the block, but the basic block model can't see those inside instructions.
    return std::ranges::any_of(instruction.ops, [](const Op& op) { return op.code == kCBranch; });
  }
  bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int, Address address, int, const std::string& type) override {
    if (program::flow_type_info(type).computed && program::is_flow_ref_type(type) && manager_.program().block_at(address) != nullptr) ++found_;
    return false;
  }
  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }
  bool follow_false_conditional_branches() override { return false; }

 private:
  Manager& manager_;
  int found_ = 0;
};

/// DecompilerSwitchAnalyzer and DecompilerSwitchAnalysisCmd: computed jumps with nothing known of
/// where they go are given to the decompiler, and what it finds of a switch is marked up.
class SwitchAnalysis final : public Analyzer {
 public:
  SwitchAnalysis() : Analyzer("Decompiler Switch Analysis", "Creates switch statements for dynamic instructions using Decompiler.", AnalyzerType::Instruction) {
    set_priority(priority::kCode);
    set_default_enabled(true);
    set_one_time();
    add_option({"Analysis Decompiler Timeout (sec)", std::int64_t{60}, "Set timeout in seconds for analyzer decompiler calls.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program&) const override { return true; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (manager.decompiler().binary.empty()) return false;
    manager_ = &manager;
    model_ = &manager.model();
    const std::vector<Address> locations = find_locations(set);
    if (locations.empty()) return true;
    std::set<Address> functions, undefined;
    bool non_returning_thunk = false;
    for (const Address& location : locations) {
      if (manager.monitor().canceled()) return false;
      auto found = find_function(location);
      if (!found) return std::unexpected(found.error());
      if (!*found) continue;
      if ((*found)->undefined) {
        undefined.insert((*found)->entry);
        continue;
      }
      const program::Function* f = model_->function_at((*found)->entry);
      if (f == nullptr) continue;
      if (f->thunked) {
        // Thunks are left alone, but one that doesn't return says the code needs fixing up first.
        if (model_->functions().resolved(*f).noreturn()) non_returning_thunk = true;
        continue;
      }
      functions.insert((*found)->entry);
    }
    if (non_returning_thunk) {
      AddressSet again;
      for (const Address& entry : functions) {
        for (const auto& [first, last] : model_->function_at(entry)->body) again.add(first, last);
      }
      for (const Address& entry : undefined) again.add(entry, entry);
      manager.schedule_one_time(this, again);
      return true;
    }
    if (auto r = decompile(functions, false); !r) return std::unexpected(r.error());
    if (auto r = decompile(undefined, true); !r) return std::unexpected(r.error());
    return true;
  }

 private:
  /// findLocations.
  [[nodiscard]] std::vector<Address> find_locations(const AddressSet& set) {
    std::vector<Address> out;
    for (const AddressSet::Range& range : set.ranges()) {
      std::optional<Address> at = model_->is_instruction(range.first) ? std::optional(range.first) : model_->next_instruction(range.first);
      for (; at && *at <= range.last; at = model_->next_instruction(*at)) {
        const program::FlowTypeInfo flow = program::flow_type_info(model_->flow_type_at(*at).value_or(""));
        if ((!flow.jump || !flow.computed) && !is_call_fixup(*at, flow)) continue;
        if (has_unrecoverable_call_other(*at)) continue;
        out.push_back(*at);
      }
    }
    return out;
  }

  /// isCallFixup.
  [[nodiscard]] bool is_call_fixup(Address at, const program::FlowTypeInfo& flow) const {
    if (!flow.call) return false;
    const auto& from = model_->references().from();
    const auto refs = from.find(at);
    if (refs == from.end()) return false;
    return std::ranges::any_of(refs->second, [&](const program::Reference& ref) {
      if (!program::flow_type_info(model_->ref_type_name(ref.type)).call) return false;
      const program::Function* f = model_->function_at(ref.to);
      return f != nullptr && f->call_fixup.has_value();
    });
  }

  /// hasPcodeInject.
  [[nodiscard]] bool has_inject(std::uint64_t index) const {
    const std::vector<std::string>& names = model_->user_op_names();
    if (index >= names.size()) return false;
    const std::string& name = names[static_cast<std::size_t>(index)];
    const decomp::InjectLibrary* library = manager_->inject();
    if (library == nullptr) return false;
    return name == "segment" ? library->find(decomp::Queries::Inject::Executable, "segment_pcode") != nullptr : library->find(decomp::Queries::Inject::CallOtherFixup, name) != nullptr;
  }

  /// hasUnrecoverableCallOther: a branch to what a user op gave, which nothing can follow.
  [[nodiscard]] bool has_unrecoverable_call_other(Address at) {
    program::InstructionReader& reader = model_->instruction_reader();
    const program::InstructionReader::Stored* stored = reader.find(at);
    if (stored == nullptr) return false;
    auto ops = reader.pcode(*stored, true);
    if (!ops) return false;
    using Key = std::tuple<std::string, std::uint64_t, int>;
    const auto key = [](const lang::PcodeVarnode& v) { return Key{v.space, v.offset, v.size}; };
    std::set<Key> outputs;
    for (const lang::PcodeOpData& op : *ops) {
      if (op.opcode == "CALLOTHER") {
        if (!has_inject(op.inputs.front().offset) && op.output) outputs.insert(key(*op.output));
        continue;
      }
      if (outputs.empty()) continue;
      if (op.opcode == "BRANCHIND") {
        if (outputs.contains(key(op.inputs.front()))) return true;
        continue;
      }
      if (std::ranges::any_of(op.inputs, [&](const lang::PcodeVarnode& in) { return outputs.contains(key(in)); }) && op.output) outputs.insert(key(*op.output));
    }
    return false;
  }

  /// resolveComputableFlow: a target this block alone gives can't be a switch.
  Result<bool> computable(Address location) {
    SimpleBlockModel blocks(*model_);
    const CodeBlock* block = blocks.first_containing(location);
    if (block == nullptr) return false;
    AddressSet set;
    set.add(block->first, block->last);
    BlockConstants evaluator(*manager_);
    SymbolicPropagator propagator(*manager_, &evaluator);
    auto flowed = propagator.flow_constants(block->starts.front(), &set);
    if (!flowed) return std::unexpected(flowed.error());
    if (auto r = propagator.flush(); !r) return std::unexpected(r.error());
    return evaluator.found() == 1;
  }

  /// A function to decompile, which may not be one the program has.
  struct Found {
    Address entry;
    bool undefined = false;
  };

  /// FindFunctionCallback: the function to decompile for a location, if any.
  Result<std::optional<Found>> find_function(Address location) {
    const auto& from = model_->references().from();
    if (const auto refs = from.find(location); refs != from.end()) {
      for (const program::Reference& ref : refs->second) {
        if (program::flow_type_info(model_->ref_type_name(ref.type)).computed) return std::optional<Found>{};
      }
    }
    auto simple = computable(location);
    if (!simple) return std::unexpected(simple.error());
    if (*simple) {
      const program::FlowTypeInfo flow = program::flow_type_info(model_->flow_type_at(location).value_or(""));
      if (!model_->is_instruction(location) || !is_call_fixup(location, flow)) {
        if (const program::Function* f = model_->function_containing(location)) {
          const Address entry = f->entry;
          auto fixed = fixup_function_body(*manager_, f);
          if (!fixed) return std::unexpected(fixed.error());
          // Back it goes, for its not returning to be noticed.
          if (const program::Function* now = model_->function_at(entry); now != nullptr && model_->functions().resolved(*now).noreturn()) return std::optional(Found{entry});
        }
        return std::optional<Found>{};
      }
    }
    if (const program::Function* f = model_->function_containing(location)) return std::optional(Found{f->entry});
    if (const auto entry = simple_undefined_entry(*model_, location)) return std::optional(Found{*entry, true});
    return std::optional<Found>{};
  }

  /// runDecompilerAnalysis, with the results applied in order once they're all in.
  Result<void> decompile(const std::set<Address>& functions, bool undefined) {
    if (functions.empty()) return {};
    auto pool = decomp::DecompilerPool::open(*model_, analysis_pool_options(*manager_));
    if (!pool) return std::unexpected(pool.error());
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::analysis_decompile_options(false);
    setup->syntax_tree = false;
    setup->c_code = false;
    setup->jump_loads = true;
    setup->timeout = std::chrono::seconds(option_int("Analysis Decompiler Timeout (sec)"));
    std::mutex mutex;
    std::map<Address, decomp::Decompiled> results;
    // UndefinedFunction: at its entry only, with nothing known of it.
    std::map<Address, program::Function> made_up;
    for (const Address& entry : functions) {
      const program::Function* f = model_->function_at(entry);
      if (undefined) f = &(made_up[entry] = undefined_function(*model_, entry));
      (*pool)->submit(*f, decomp::DecompilerPool::Priority::Batch,
                      [&, entry](const program::Function&, Result<decomp::Decompiled> done) {
                        if (!done) return;
                        const std::lock_guard<std::mutex> lock(mutex);
                        results.emplace(entry, std::move(*done));
                      },
                      setup);
    }
    (*pool)->wait();
    pool->reset();
    const decomp::Ids ids(manager_->program().profile());
    for (const auto& [entry, result] : results) {
      if (manager_->monitor().canceled()) return {};
      if (result.status != decomp::Decompiled::Status::Ok) continue;
      auto tables = decomp::decode_jump_tables(ids, manager_->program().addresses(), result.output);
      if (!tables) {
        manager_->log(name(), tables.error().message);
        continue;
      }
      for (const decomp::JumpTable& table : *tables) {
        if (auto r = process_table(entry, table, undefined); !r) return r;
      }
    }
    return {};
  }

  [[nodiscard]] static bool is_default_case(const decomp::JumpTable& table, std::size_t index) {
    return index == table.labels.size() || (index < table.labels.size() && table.labels[index] == kDefaultCase);
  }

  /// hasAllReferences: every case on the instruction, but the default, and in its function.
  [[nodiscard]] bool has_all_references(const decomp::JumpTable& table, const program::Function* containing) const {
    AddressSet body;
    if (containing != nullptr) {
      for (const auto& [first, last] : containing->body) body.add(first, last);
    }
    const auto& from = model_->references().from();
    const auto refs = from.find(table.branch);
    for (std::size_t i = 0; i < table.cases.size(); ++i) {
      if (containing != nullptr && !body.contains(table.cases[i])) return false;  // a case its owner doesn't have
      const bool found = refs != from.end() && std::ranges::any_of(refs->second, [&](const program::Reference& ref) { return ref.to == table.cases[i]; });
      if (is_default_case(table, i) ? found : !found) return false;
    }
    return true;
  }

  /// processBranchIND, for one table.
  Result<void> process_table(Address entry, const decomp::JumpTable& table, bool undefined) {
    if (!model_->is_instruction(table.branch)) return {};
    const program::Function* containing = model_->function_containing(table.branch);
    if (containing != nullptr && (undefined || containing->entry != entry)) return {};  // another function's
    if (has_all_references(table, containing)) return {};
    std::string flow = model_->flow_type_at(table.branch).value_or("");
    if (program::flow_type_info(flow).call) {
      flow = "COMPUTED_JUMP";
    } else {
      auto r = manager_->step("Remove References", [&]() -> Result<void> { return manager_->editor().remove_references_from(table.branch); });
      if (!r) return r;
    }
    if (auto r = label_switch(table); !r) return r;
    if (auto r = disassemble_table(table, flow); !r) return r;
    // fixupFunction: a real one may have turned up, for an undefined one.
    const program::Function* fix = undefined ? model_->function_containing(table.branch) : model_->function_at(entry);
    if (fix == nullptr) fix = model_->function_containing(entry);
    if (fix == nullptr) return {};
    auto fixed = fixup_function_body(*manager_, fix);
    if (!fixed) return std::unexpected(fixed.error());
    return {};
  }

  /// disassembleTable.
  Result<void> disassemble_table(const decomp::JumpTable& table, const std::string& flow) {
    edit::Editor& editor = manager_->editor();
    const program::Register* base = model_->instruction_reader().context_register();
    program::ContextFlow context(manager_->program(), base, model_->register_context());
    std::optional<program::ContextValue> switch_context;
    if (base != nullptr) {
      if (const auto here = context.value(table.branch)) switch_context = context.flow_part(*here);
    }
    AddressSet starts;
    for (std::size_t i = 0; i < table.cases.size(); ++i) {
      const Address to = table.cases[i];
      if (!is_default_case(table, i)) {
        auto r = manager_->step("Add Reference", [&]() -> Result<void> { return editor.add_memory_reference(table.branch, to, editor.ref_type(flow), model_->symbols().analysis_source, -1); });
        if (!r) return r;
      }
      if (model_->defined_unit(to) || manager_->program().block_at(to) == nullptr) continue;  // a conflict
      if (starts.contains(to)) continue;
      if (switch_context) {
        // setSwitchTargetContext: what flows, over what's there.
        program::ContextValue value = *switch_context;
        if (const auto there = context.stored_value(to)) value = there->under(value);
        if (value.has_any()) {
          auto r = manager_->step("Set Context", [&]() -> Result<void> { return editor.set_context_value(*base, to, to, value); });
          if (!r) return r;
        }
      }
      starts.add(to);
    }
    if (starts.empty()) return {};
    DisassembleCommand command(std::move(starts), std::nullopt, true, true);
    return command.apply(*manager_);
  }

  [[nodiscard]] bool labeled(Address at, std::string_view prefix) const {
    return std::ranges::any_of(model_->symbols_at(at), [&](const listing::ListingModel::StoredSymbol& s) { return s.name.starts_with(prefix); });
  }

  /// labelSwitch.
  Result<void> label_switch(const decomp::JumpTable& table) {
    edit::Editor& editor = manager_->editor();
    const program::SymbolTable& symbols = model_->symbols();
    const int source = symbols.analysis_source;
    if (labeled(table.branch, "switchD")) return {};
    // The cases go in a namespace of the switch's own.
    const std::string space_name = "switchD_" + program::ghidra_address_string(table.branch);
    std::int64_t space = 0;
    auto made = manager_->step("Create Namespace", [&]() -> Result<void> {
      auto existing = editor.find_namespace(0, space_name);
      if (!existing) return std::unexpected(existing.error());
      if (*existing) {
        space = **existing;
        return {};
      }
      auto id = editor.create_namespace(0, space_name, source);
      if (id) space = *id;  // a bad name stays in the global one
      return {};
    });
    if (!made) return made;
    const auto label = [&](Address at, const std::string& name) {
      return manager_->step("Add Label", [&]() -> Result<void> {
        auto id = editor.create_label(at, name, space, source);
        if (!id) return std::unexpected(id.error());
        return {};
      });
    };
    if (auto r = label(table.branch, "switchD"); !r) return r;
    for (std::size_t i = 0; i < table.cases.size(); ++i) {
      const std::int32_t value = i < table.labels.size() ? table.labels[i] : static_cast<std::int32_t>(i);
      char hex[16];
      std::snprintf(hex, sizeof hex, "%x", static_cast<std::uint32_t>(value));
      const std::string name = is_default_case(table, i) ? std::string("default") : "caseD_" + std::string(hex);
      // What address tables left there goes.
      if (const program::Symbol* old = model_->primary_symbol(table.cases[i]); old != nullptr && old->source == source && symbols.name(*old).starts_with("Addr")) {
        const std::int64_t id = old->id;
        auto r = manager_->step("Remove Label", [&]() -> Result<void> {
          auto gone = editor.remove_symbol(id);
          if (!gone) return std::unexpected(gone.error());
          return {};
        });
        if (!r) return r;
      }
      if (auto r = label(table.cases[i], name); !r) return r;
    }
    for (const decomp::JumpTable::Load& load : table.loads) {
      if (auto r = label_load_table(load, table, space, label); !r) return r;
    }
    return {};
  }

  /// getPointerTable: the cases, if that's what a table's entries are.
  [[nodiscard]] std::optional<std::vector<Address>> pointer_table(const decomp::JumpTable::Load& load, const decomp::JumpTable& table) const {
    if (load.size > 8 || table.cases.empty()) return std::nullopt;
    const std::uint64_t word = table.cases.front().space->word_size;
    const bool big_endian = manager_->program().big_endian();
    std::vector<Address> out;
    for (int i = 0; i < load.count; ++i) {
      const std::vector<std::uint8_t> bytes = model_->bytes(Address{load.at.space, load.at.offset + static_cast<std::uint64_t>(i * load.size)}, load.size);
      if (static_cast<int>(bytes.size()) != load.size) return std::nullopt;
      std::uint64_t value = 0;
      for (int b = 0; b < load.size; ++b) value |= std::uint64_t{bytes[static_cast<std::size_t>(b)]} << ((big_endian ? load.size - 1 - b : b) * 8);
      std::uint64_t extended = value;
      if (load.size < 8 && (value >> (load.size * 8 - 1)) != 0) extended |= ~std::uint64_t{0} << (load.size * 8);
      const auto found = std::ranges::find_if(table.cases, [&](const Address& a) { return a.offset == value * word || a.offset == extended * word; });
      if (found == table.cases.end()) return std::nullopt;
      out.push_back(*found);
    }
    return out;
  }

  /// AbstractIntegerDataType.getUnsignedDataType.
  [[nodiscard]] std::string unsigned_type(int size) const {
    const auto& organization = model_->types().organization();
    if (size == organization.int_size) return "uint";
    if (size == organization.short_size) return "ushort";
    if (size == organization.long_size) return "ulong";
    if (size == organization.long_long_size) return "ulonglong";
    static constexpr std::array<const char*, 8> kFixed = {"byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"};
    return size >= 1 && size <= 8 ? kFixed[static_cast<std::size_t>(size - 1)] : "undefined" + std::to_string(size);
  }

  /// labelLoadTable.
  template <typename Label>
  Result<void> label_load_table(const decomp::JumpTable::Load& load, const decomp::JumpTable& table, std::int64_t space, const Label& label) {
    (void)space;
    edit::Editor& editor = manager_->editor();
    const std::optional<std::vector<Address>> pointers = pointer_table(load, table);
    const program::Program& p = manager_->program();
    const bool using_pointers = pointers && p.pointer_size() == load.size && table.cases.front().space->pointer_size() == load.size;
    auto type = using_pointers ? Result<edit::TypeSpec>(pointer_type(*manager_, load.size, false)) : editor.parse_type(unsigned_type(load.size));
    if (!type) return std::unexpected(type.error());
    for (int i = 0; i < load.count; ++i) {
      const Address at{load.at.space, (load.at.offset + static_cast<std::uint64_t>(i * load.size)) & load.at.space->max_offset()};
      const auto defined = [&]() {
        const program::DefinedData* data = model_->defined_data_containing(at);
        return data != nullptr && data->address == at ? data : nullptr;
      };
      if (const program::DefinedData* data = defined(); data != nullptr && !program::is_undefined_type(model_->types(), data->type)) continue;
      // CreateDataCmd(addr, true, ...): CLEAR_ALL_CONFLICT_DATA, so what an entry runs into goes, as a
      // Go slice laid over the table does; whether it's made or not doesn't matter.
      (void)manager_->step("Create Data", [&]() -> Result<void> { return editor.apply_data(at, *type, *model_, edit::ClearData::All); });
      if (defined() == nullptr) continue;
      auto r = manager_->step("Set Mutability", [&]() -> Result<void> { return editor.set_data_setting(at, "mutability", kConstant); });
      if (!r) return r;
    }
    if (pointers && !using_pointers) {
      auto r = manager_->step("Add References", [&]() -> Result<void> {
        for (int i = 0; i < load.count; ++i) {
          const Address at{load.at.space, load.at.offset + static_cast<std::uint64_t>(i * load.size)};
          if (auto w = editor.add_memory_reference(at, table.cases[static_cast<std::size_t>(i)], editor.ref_type("DATA"), model_->symbols().analysis_source, 0); !w) return w;
        }
        return {};
      });
      if (!r) return r;
    }
    const std::string name = "switchdataD_" + program::ghidra_address_string(load.at);
    if (labeled(load.at, name)) return {};
    return label(load.at, name);
  }

  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};


/// AcyclicCallGraphBuilder, thunks skipped: what each function calls, with what's on a cycle cut
/// where it's come back to.
class CallGraph {
 public:
  CallGraph(listing::ListingModel& model, const AddressSet& set) : model_(model) {
    std::vector<Address> starts;
    for (const program::Function* f : edit::Editor::functions_overlapping(set, model)) {
      const Address entry = model_.functions().resolved(*f).entry;
      if (std::ranges::find(starts, entry) == starts.end()) starts.push_back(entry);
    }
    order_ = program::java_hash_order(std::move(starts));
    functions_.insert(order_.begin(), order_.end());
  }

  /// getDependencyGraph.
  void build() {
    std::deque<Address> starts;
    for (const Address& a : order_) {
      if (is_start(a)) starts.push_back(a);
    }
    std::set<Address> unprocessed = functions_;
    while (!unprocessed.empty()) {
      std::optional<Address> next;
      while (!starts.empty()) {
        const Address a = starts.front();
        starts.pop_front();
        if (unprocessed.contains(a)) {
          next = a;
          break;
        }
      }
      process_forward(unprocessed, next.value_or(*unprocessed.begin()));
    }
  }

  /// What's in the graph, and what each depends on.
  [[nodiscard]] const std::map<Address, std::set<Address>>& dependencies() const { return dependencies_; }

 private:
  struct Node {
    Address address;
    std::vector<Address> children;
    std::size_t next = 0;
  };

  [[nodiscard]] bool is_start(Address a) const {
    if (model_.is_entry_point(a)) return true;
    const auto& to = model_.references().to();
    const auto sources = to.find(a);
    if (sources == to.end()) return true;
    return std::ranges::none_of(sources->second, [&](const program::ReferenceTable::Source& s) { return program::flow_type_info(model_.ref_type_name(s.type)).call; });
  }

  [[nodiscard]] Node node(Address a) const {
    Node out{a, {}, 0};
    const program::Function* f = model_.function_at(a);
    if (f == nullptr) return out;
    if (f->thunked) {
      if (const program::Function* thunked = model_.functions().find(*f->thunked)) out.children.push_back(thunked->entry);
      return out;
    }
    const auto& from = model_.references().from();
    for (const auto& [first, last] : f->body) {
      for (auto it = from.lower_bound(first); it != from.end() && it->first <= last; ++it) {
        for (const program::Reference& ref : it->second) {
          if (!program::flow_type_info(model_.ref_type_name(ref.type)).call) continue;
          Address to = ref.to;
          if (const program::Function* child = model_.function_at(to)) to = model_.functions().resolved(*child).entry;
          if (functions_.contains(to)) out.children.push_back(to);
        }
      }
    }
    return out;
  }

  void process_forward(std::set<Address>& unprocessed, Address start) {
    std::vector<Node> stack;
    std::set<Address> on_stack{start};
    stack.push_back(node(start));
    dependencies_[start];
    while (!stack.empty()) {
      Node& current = stack.back();
      if (current.next >= current.children.size()) {
        unprocessed.erase(current.address);
        on_stack.erase(current.address);
        stack.pop_back();
        continue;
      }
      const Address child = current.children[current.next++];
      if (on_stack.contains(child)) continue;
      const Address parent = current.address;
      if (unprocessed.contains(child)) {
        on_stack.insert(child);
        stack.push_back(node(child));  // `current` is no more
        dependencies_[child];
      }
      dependencies_[parent].insert(child);
    }
  }

  listing::ListingModel& model_;
  std::vector<Address> order_;
  std::set<Address> functions_;
  std::map<Address, std::set<Address>> dependencies_;
};

/// DecompilerFunctionAnalyzer and DecompilerParameterIdCmd: what the decompiler makes of each
/// function's parameters goes into it, those called going first.
class ParameterId final : public Analyzer {
 public:
  ParameterId()
      : Analyzer("Decompiler Parameter ID",
                 "Creates parameter and local variables for a Function using Decompiler.\nWARNING: This can take a SIGNIFICANT Amount of Time!\n         Turned off by default for large programs\nYou can run this later using \"Analysis->Decompiler Parameter ID\"",
                 AnalyzerType::Function) {
    set_priority(priority::kDataTypePropagation + 2);
    set_one_time();
    add_option({"Analysis Clear Level", std::string("ANALYSIS"), "Set level for amount of existing parameter data to clear", {"ANALYSIS", "USER_DEFINED", "IMPORTED", "DEFAULT"}, "ghidra.program.model.symbol.SourceType"});
    add_option({"Commit Data Types", true, "Turn on to commit data types", {}});
    add_option({"Commit Void Return Values", false, "Turn on to lock in 'void' return values", {}});
    add_option({"Analysis Decompiler Timeout (sec)", std::int64_t{60}, "Set timeout in seconds for analyzer decompiler calls.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program&) const override { return true; }

  [[nodiscard]] bool default_enabled(const program::Program& program) const override {
    // Windows has good type info, and it's slow on anything big.
    std::uint64_t addresses = 0;
    for (const program::MemoryBlock& b : program.blocks()) addresses += b.length;
    return addresses < kMediumProgram && program.option("Program Information", "Executable Format") == "Portable Executable (PE)";
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (manager.decompiler().binary.empty()) return false;
    manager_ = &manager;
    model_ = &manager.model();
    CallGraph graph(*model_, set);
    graph.build();
    if (graph.dependencies().empty()) return true;
    if (auto r = reset_sources(graph.dependencies()); !r) return std::unexpected(r.error());
    auto pool = decomp::DecompilerPool::open(*model_, analysis_pool_options(manager));
    if (!pool) return std::unexpected(pool.error());
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::analysis_decompile_options(false);
    setup->syntax_tree = false;
    setup->c_code = false;
    setup->timeout = std::chrono::seconds(option_int("Analysis Decompiler Timeout (sec)"));
    // Whatever's waiting on nothing goes at once; what they commit goes in between, in order.
    std::map<Address, std::set<Address>> waiting = graph.dependencies();
    std::map<Address, std::vector<Address>> waited_on;
    for (const auto& [function, needs] : waiting) {
      for (const Address& need : needs) waited_on[need].push_back(function);
    }
    std::vector<Address> ready;
    for (const auto& [function, needs] : waiting) {
      if (needs.empty()) ready.push_back(function);
    }
    const decomp::Ids ids(manager.program().profile());
    std::uint64_t finished = 0;
    while (!ready.empty()) {
      if (manager.monitor().canceled()) return false;
      std::mutex mutex;
      std::map<Address, decomp::Decompiled> results;
      for (const Address& entry : ready) {
        const program::Function* f = model_->function_at(entry);
        if (!wanted(f)) continue;
        (*pool)->submit(*f, decomp::DecompilerPool::Priority::Batch,
                        [&, entry](const program::Function&, Result<decomp::Decompiled> done) {
                          if (!done) return;
                          const std::lock_guard<std::mutex> lock(mutex);
                          results.emplace(entry, std::move(*done));
                        },
                        setup);
      }
      (*pool)->wait();
      for (const auto& [entry, result] : results) {
        if (result.status != decomp::Decompiled::Status::Ok) continue;
        auto decoded = decomp::decode_function(ids, manager.program().addresses(), result.output);
        if (!decoded) {
          manager.log(name(), decoded.error().message);
          continue;
        }
        if (auto r = commit(entry, *decoded); !r) return std::unexpected(r.error());
      }
      finished += ready.size();
      manager.monitor().set_progress(finished, waiting.size());
      std::vector<Address> next;
      for (const Address& done : ready) {
        const auto parents = waited_on.find(done);
        if (parents == waited_on.end()) continue;
        for (const Address& parent : parents->second) {
          std::set<Address>& needs = waiting.at(parent);
          needs.erase(done);
          if (needs.empty()) next.push_back(parent);
        }
      }
      std::ranges::sort(next);
      ready = std::move(next);
    }
    return true;
  }

 private:
  static constexpr std::uint64_t kMediumProgram = 2 * 1024 * 1024;

  /// funcIsExternalGlue.
  [[nodiscard]] bool is_glue(const program::Function& f) const {
    const program::MemoryBlock* block = manager_->program().block_at(f.entry);
    return block != nullptr && (block->name == "EXTERNAL" || block->name == ".plt" || block->name == "__stub_helper");
  }

  [[nodiscard]] bool wanted(const program::Function* f) const {
    return f != nullptr && !f->thunked && !f->external && f->signature_source() == model_->symbols().default_source && !is_glue(*f);
  }

  /// SourceType's priority.
  [[nodiscard]] int rank(int source) const {
    const program::SymbolTable& symbols = model_->symbols();
    if (source == symbols.default_source) return 1;
    if (source == symbols.analysis_source) return 2;
    if (source == symbols.imported_source) return 3;
    return 4;
  }

  /// resetFunctionSourceTypes: what analysis said before says nothing now.
  Result<void> reset_sources(const std::map<Address, std::set<Address>>& functions) {
    const program::SymbolTable& symbols = model_->symbols();
    const std::string level = option_text("Analysis Clear Level");
    const int clear = rank(level == "DEFAULT" ? symbols.default_source : level == "ANALYSIS" ? symbols.analysis_source : level == "IMPORTED" ? symbols.imported_source : symbols.user_source);
    std::vector<std::int64_t> reset;
    for (const auto& [entry, needs] : functions) {
      const program::Function* f = model_->function_at(entry);
      if (f == nullptr || f->external || is_glue(*f)) continue;
      // getSignatureSource: a thunk's is its thunked function's.
      const int source = model_->functions().signature_source(*f);
      if (source != symbols.default_source && rank(source) <= clear) reset.push_back(f->symbol->id);
    }
    if (reset.empty()) return {};
    return manager_->step("Reset Signature Source", [&]() -> Result<void> {
      for (const std::int64_t id : reset) {
        if (auto r = manager_->editor().set_signature_source(id, symbols.default_source); !r) return r;
      }
      return {};
    });
  }

  /// analyzeFunction, from what came back.
  Result<void> commit(Address entry, const decomp::DecodedFunction& decoded) {
    const program::Function* f = model_->function_at(entry);
    if (f == nullptr) return {};
    const std::int64_t id = f->symbol->id;
    const bool commit_void = option_bool("Commit Void Return Values");
    bool committed = true;
    auto r = manager_->step("Commit Parameters", [&]() -> Result<void> {
      if (auto done = manager_->editor().commit_analyzed_parameters(id, decoded, commit_void); !done) {
        committed = false;
        manager_->log(name(), done.error().message);
      }
      return {};
    });
    if (!r) return r;
    if (!committed) return {};
    // checkModelNameConsistency: __stdcall that cleans up nothing it was passed isn't.
    f = model_->function_at(entry);
    if (f == nullptr || f->purge != 0 || model_->functions().parameters(*f).empty()) return {};
    const program::PrototypeModel* convention = model_->functions().convention(*f);
    if (convention == nullptr || convention->name() != "__stdcall") return {};
    return manager_->step("Set Convention", [&]() -> Result<void> { return manager_->editor().set_calling_convention(id, "__cdecl"); });
  }

  Manager* manager_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};

/// DecompilerCallConventionAnalyzer and DecompilerParallelConventionAnalysisCmd.
class CallConventionId final : public Analyzer {
 public:
  CallConventionId() : Analyzer("Call Convention ID", "Uses decompiler to figure out unknown calling conventions.", AnalyzerType::FunctionSignatures) {
    set_priority(priority::kFunctionId + 3);
    set_default_enabled(true);
    set_one_time();
    add_option({"Analysis Decompiler Timeout (sec)", std::int64_t{60}, "Set timeout in seconds for analyzer decompiler calls."});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    if (manager.decompiler().binary.empty() || model.functions().conventions().names().size() < 2) return false;
    const bool ignore_bookmarks = set.count() == model.memory().count() && set.intersection(model.memory()).count() == set.count();
    AddressSet entries;
    for (const auto& [entry, function] : model.functions().entries()) {
      if (!set.contains(entry)) continue;
      if (!ignore_bookmarks && std::ranges::any_of(model.marks(entry, entry), [](const listing::ListingModel::Mark& m) { return m.category == kCouldNotRecover; })) continue;
      if (function->thunked || function->is_inline() || function->external || function->call_fixup) continue;
      if (model.functions().convention_name(*function) != "unknown" || function->custom_storage()) continue;
      const bool in_namespace = function->signature_source() != model.symbols().default_source && model.symbols().parent_namespace(*function->symbol) != 0;
      if (in_namespace || has_defined_parameter_types(model, *function)) entries.add(entry);
    }
    if (entries.empty()) return true;
    CallGraph graph(model, entries);
    graph.build();
    if (graph.dependencies().empty()) return true;
    auto pool = decomp::DecompilerPool::open(model, analysis_pool_options(manager));
    if (!pool) return std::unexpected(pool.error());
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::analysis_decompile_options(false, "paramid");
    setup->syntax_tree = false;
    setup->c_code = false;
    setup->style = "paramid";
    setup->default_signature = true;
    setup->timeout = std::chrono::seconds(option_int("Analysis Decompiler Timeout (sec)"));
    std::map<Address, std::set<Address>> waiting = graph.dependencies();
    std::map<Address, std::vector<Address>> waited_on;
    std::vector<Address> ready;
    for (const auto& [function, needs] : waiting) {
      for (const Address& need : needs) waited_on[need].push_back(function);
      if (needs.empty()) ready.push_back(function);
    }
    const decomp::Ids ids(manager.program().profile());
    std::uint64_t finished = 0;
    while (!ready.empty()) {
      if (manager.monitor().canceled()) return false;
      // Ghidra resets a function's signature source while it's decompiled, which is what
      // default_signature does, leaving the others as they are while they're all going.
      std::map<Address, int> sources;
      for (const Address& entry : ready) {
        const program::Function* f = model.function_at(entry);
        if (wanted(manager, f)) sources.emplace(entry, f->signature_source());
      }
      std::mutex mutex;
      std::map<Address, Result<decomp::Decompiled>> results;
      for (const auto& [entry, source] : sources) {
        (*pool)->submit(*model.function_at(entry), decomp::DecompilerPool::Priority::Batch,
                        [&, entry](const program::Function&, Result<decomp::Decompiled> done) {
                          const std::lock_guard<std::mutex> lock(mutex);
                          results.emplace(entry, std::move(done));
                        },
                        setup);
      }
      (*pool)->wait();
      for (auto& [entry, result] : results) {
        if (auto r = finish(manager, ids, entry, result, sources.at(entry)); !r) return std::unexpected(r.error());
      }
      finished += ready.size();
      manager.monitor().set_progress(finished, waiting.size());
      std::vector<Address> next;
      for (const Address& done : ready) {
        const auto parents = waited_on.find(done);
        if (parents == waited_on.end()) continue;
        for (const Address& parent : parents->second) {
          std::set<Address>& needs = waiting.at(parent);
          needs.erase(done);
          if (needs.empty()) next.push_back(parent);
        }
      }
      std::ranges::sort(next);
      ready = std::move(next);
    }
    return true;
  }

 private:
  static constexpr std::string_view kCouldNotRecover = "Could not recover calling convention";

  [[nodiscard]] static bool has_defined_parameter_types(listing::ListingModel& model, const program::Function& f) {
    for (const program::Variable& p : model.functions().parameters(f)) {
      const program::VarType type = model.functions().data_type(p);
      if (type.kind == program::VarType::Kind::Undefined) continue;
      if (type.kind == program::VarType::Kind::Stored && program::is_undefined_type(model.types(), type.id)) continue;
      return true;
    }
    return false;
  }

  // analyzeFunction's checks.
  [[nodiscard]] static bool wanted(Manager& manager, const program::Function* f) {
    listing::ListingModel& model = manager.model();
    if (f == nullptr || f->thunked || f->external || f->custom_storage() || model.functions().convention_name(*f) != "unknown") return false;
    const program::Symbol* parent = model.symbols().find(model.symbols().parent_namespace(*f->symbol));
    if (parent != nullptr && model.symbols().name(*parent) == "std" && model.symbols().parent_namespace(*parent) == 0) return false;
    const program::MemoryBlock* block = manager.program().block_at(f->entry);
    return block == nullptr || (block->name != "EXTERNAL" && block->name != ".plt" && block->name != "__stub_helper");
  }

  // updateCallingConvention, and the rest of analyzeFunction.
  Result<void> finish(Manager& manager, const decomp::Ids& ids, Address entry, Result<decomp::Decompiled>& result, int source) {
    listing::ListingModel& model = manager.model();
    const program::Function* f = model.function_at(entry);
    if (f == nullptr) return {};
    const std::int64_t id = f->symbol->id;
    int final_source = source;
    std::string convention;
    bool convert = false;
    std::int64_t parent_id = model.symbols().parent_namespace(*f->symbol);
    std::string failure;
    if (!result) {
      failure = result.error().message;
    } else if (result->status != decomp::Decompiled::Status::Ok) {
      failure = result->error;
    } else if (auto decoded = decomp::decode_function(ids, manager.program().addresses(), result->output); decoded) {
      std::string name_of_model = decoded->locals.convention;
      if (name_of_model != "default") {
        const program::Symbol* parent = model.symbols().find(parent_id);
        const auto existing = model.functions().parameters(*f).size();
        if (existing + 1 == decoded->locals.params.size() && parent_id != 0 && parent != nullptr && model.symbols().name(*parent) != "std" &&
            model.functions().conventions().find("__thiscall") != nullptr) {
          name_of_model = "__thiscall";
        }
        if (name_of_model == "__stdcall" && f->purge == 0 && existing > 0 && manager.program().language_id().starts_with("x86:LE:32")) name_of_model = "__cdecl";
        convert = parent != nullptr && parent->type == model.symbols().namespace_type && name_of_model == "__thiscall";
        convention = std::move(name_of_model);
        if (source == model.symbols().default_source) final_source = model.symbols().analysis_source;
      }
    } else {
      failure = decoded.error().message;
    }
    if (convert) {
      // A step of its own: the class structure is made from the model, which needs to see it.
      auto converted = manager.step("Identify Calling Convention", [&]() -> Result<void> {
        auto made = manager.editor().convert_to_class(parent_id);
        if (!made) return std::unexpected(made.error());
        return {};
      });
      if (!converted) return converted;
    }
    return manager.step("Identify Calling Convention", [&]() -> Result<void> {
      if (!convention.empty()) {
        if (auto r = manager.editor().set_calling_convention(id, convention); !r) return r;
      }
      if (auto r = manager.editor().set_signature_source(id, final_source); !r) return r;
      if (failure.empty()) return {};
      return manager.editor().set_bookmark(entry, "Warning", kCouldNotRecover, failure);
    });
  }
};

}  // namespace

decomp::DecompilerPool::Options analysis_pool_options(Manager& manager) {
  decomp::DecompilerPool::Options options = manager.decompiler();
  options.syntax_tree = false;
  options.cache_dir.clear();
  options.cache_key.clear();
  return options;
}

program::Function undefined_function(const listing::ListingModel& model, Address entry) {
  program::Function out;
  out.entry = entry;
  out.body = {{entry, entry}};
  out.purge = 0x7fffffff;  // Function.UNKNOWN_STACK_DEPTH_CHANGE: isStackPurgeSizeValid is false
  out.flags = model.symbols().default_source << 4;
  return out;
}

void add_decompiler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<SwitchAnalysis>());
  out.push_back(std::make_unique<ParameterId>());
  out.push_back(std::make_unique<CallConventionId>());
}

}  // namespace geryon::analysis
