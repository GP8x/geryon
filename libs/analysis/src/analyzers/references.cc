#include <algorithm>
#include <cstring>
#include <set>

#include "address_table.hh"
#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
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

constexpr int kLoad = 2, kStore = 3, kCopy = 1;
constexpr int kMinimumPotentialTableSize = 3;
constexpr std::string_view kElf = "Executable and Linking Format (ELF)";
constexpr std::string_view kPe = "Portable Executable (PE)";

bool is_elf(const program::Program& p) { return p.option("Program Information", "Executable Format") == kElf; }

/// Several disassemblies, one after the other (CompoundBackgroundCommand).
class DisassembleEach final : public Command {
 public:
  explicit DisassembleEach(std::vector<Address> targets) : targets_(std::move(targets)) {}
  [[nodiscard]] std::string_view name() const override { return "Subroutine References"; }
  [[nodiscard]] Result<void> apply(Manager& manager) override {
    for (const Address& a : targets_) {
      AddressSet start;
      start.add(a);
      DisassembleCommand command(std::move(start), std::nullopt, true, true);
      command.set_low_bit_mode((a.offset & 1) != 0);
      if (auto r = command.apply(manager); !r) return r;
    }
    return {};
  }

 private:
  std::vector<Address> targets_;
};

/// Subroutine References, again, for what a computed call turned up (FunctionAnalyzer).
bool reference_to_inside(listing::ListingModel& model, Address a, std::uint64_t distance) {
  if (a.offset == a.space->max_offset()) return false;
  const auto& to = model.references().to();
  const auto next = to.lower_bound(Address{a.space, a.offset + 1});
  return next != to.end() && next->first.space == a.space && static_cast<std::int64_t>(next->first.offset - a.offset) < static_cast<std::int64_t>(distance);
}

/// OperandReferenceAnalyzer: what references lead to: strings, pointers, tables and code.
class OperandReferences : public Analyzer {
 public:
  OperandReferences(std::string name, std::string description, AnalyzerType type, int run_priority) : Analyzer(std::move(name), std::move(description), type) {
    set_priority(run_priority);
    set_default_enabled(true);
    add_option({"Ascii String References", true, "Select this check box to create an ascii string if there is a reference to it.", {}});
    add_option({"Unicode String References", true, "Select this check box to create a unicode string if there is a reference to it.", {}});
    add_option({"Align End of Strings", false, "Select this check box to align string length to the processors alignment if the trailing bytes are 00.", {}});
    add_option({"Minimum String Length", std::int64_t{5}, "Minimum number of bytes for a string to be valid.", {}});
    add_option({"References to Pointers", true, "Select this check box to create pointers if there is a reference to it.", {}});
    add_option({"Relocation Table Guide", true, "Select this check box to use relocation table entries to guide pointer analysis.", {}});
    add_option({"Subroutine References", true, "Select this check box to bookmark code that is a valid subroutine code flow and disassemble there.", {}});
    add_option({"Create Address Tables", true, "Select this check box to create an address table if there is a reference to it.", {}});
    add_option({"Switch Table References", false, "Select this check box to create a switch table if there is a reference to it.", {}});
    add_option({"Address Table Alignment", std::int64_t{1}, "Align Address Tables on this number of bytes.", {}});
    add_option({"Address Table Minimum Size", std::int64_t{2}, "Minimum run of valid pointers to be considered an address table.", {}});
    add_option({"Respect Execute Flag", true, "Respect Execute flag on memory blocks when checking entry points for code.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    // Segmented addresses can't tell the segment from just the two byte offset.
    return program.addresses().default_space()->bits > 16;
  }

  void prepare(Manager& manager) override {
    const program::Program& program = manager.program();
    const bool wanted = !program.addresses().default_space()->segmented && program.language().processor != "ARM";
    set_option("References to Pointers", wanted);
    set_option("Create Address Tables", wanted && program.option("Program Information", "Executable Format") == kPe);
    set_option("Address Table Minimum Size", std::int64_t{std::max(AddressTable::threshold_run(program, AddressTable::kBillionCases), 2)});
  }

  void options_changed(const program::Program&) override {
    pointers_ = option_bool("References to Pointers");
    tables_ = option_bool("Create Address Tables");
    minimum_table_ = static_cast<int>(option_int("Address Table Minimum Size"));
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (!option_bool("Ascii String References") && !option_bool("Unicode String References") && !option_bool("Subroutine References")) return false;
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    alignment_ = model.instruction_reader().alignment();
    new_code_ = false;
    const bool respect_execute = option_bool("Respect Execute Flag");
    const AddressSet execute = execute_set(p);
    const bool have_execute = respect_execute && !execute.empty();
    AddressSet ignore_new_pointers, dis_targets, found_code, done_sub_test, checked, left = set;
    PseudoDisassembler pseudo(model);
    pseudo.set_respect_execute(respect_execute);
    const auto& from = model.references().from();
    bool stop = false;
    for (const AddressSet::Range& range : set.ranges()) {
      if (stop) break;
      std::optional<Address> cursor = range.first;
      while (cursor && !new_code_) {
        if (manager.monitor().canceled()) return false;
        const auto found = from.lower_bound(*cursor);
        if (found == from.end() || found->first > range.last) break;
        const Address addr = found->first;
        cursor = addr.offset == addr.space->max_offset() ? std::nullopt : std::optional(Address{addr.space, addr.offset + 1});
        if (ignore_new_pointers.contains(addr)) continue;
        const auto unit_start = model.containing(addr);
        if (!unit_start) continue;
        const auto unit = model.defined_unit(addr);
        const Address cu_min = unit ? unit->first : addr;
        const Address cu_max = unit ? unit->last : addr;
        const bool cu_is_instruction = unit && unit->instruction;
        // getReferencesFrom: of all the unit covers.
        std::vector<program::Reference> refs;
        for (auto it = from.lower_bound(cu_min); it != from.end() && it->first <= cu_max; ++it) refs.insert(refs.end(), it->second.begin(), it->second.end());
        ignore_new_pointers.add(cu_min, cu_max);
        for (const program::Reference& reference : refs) {
          if (manager.monitor().canceled()) return false;
          const Address target = reference.to;
          const std::string type = model.ref_type_name(reference.type);
          const program::FlowTypeInfo info = program::flow_type_info(type);
          if (program::is_flow_ref_type(type) && !program::is_indirect_ref_type(type) && cu_is_instruction) {
            if (info.call && info.computed && model.function_at(target) == nullptr) {
              // Better make sure the function analyzer sees this.
              AddressSet from_set;
              from_set.add(reference.from);
              manager.schedule_one_time(subroutine_references(), from_set);
            }
            if (info.jump) {
              if (auto r = check_external_jump(manager, reference); !r) return std::unexpected(r.error());
            }
            // A computed jump could be a thunk.
            if (info.computed && refs.size() <= 2) {
              if (info.call && model.flow_type_at(cu_min) != "COMPUTED_CALL_TERMINATOR") continue;
              const program::Function* func = model.function_containing(reference.from);
              if (func != nullptr && !func->thunked && manager.editor().is_thunk(func->entry, model)) {
                const Address entry = func->entry;
                auto made = create_function(manager, entry, false, true);
                if (!made) return std::unexpected(made.error());
                if (*made) {
                  AddressSet here;
                  here.add(entry);
                  manager.function_defined(here);
                  checked.remove(target, target);
                }
              }
            }
            continue;
          }
          // Checked here, so a location more pointers are found to is looked at once.
          if (checked.contains(target)) continue;
          checked.add(target);
          if (!target.space->is_memory()) continue;
          if (p.block_at(target) == nullptr) continue;
          if (ignore_new_pointers.contains(target)) continue;
          // What's there? A string goes through.
          bool stuff_defined = false, undefined_stuff = false;
          if (const program::DefinedData* data = model.defined_data_containing(target)) {
            stuff_defined = true;
            const program::DataTypeRecord* t = model.types().find(data->type);
            const bool is_string = model.types().display_name(data->type) == "string" && t != nullptr;
            if (!is_string && !program::is_pointer(model.types(), data->type)) {
              if (!program::is_undefined_type(model.types(), data->type)) continue;
              undefined_stuff = true;
            }
          } else if (const auto target_instruction = model.instruction_over(target)) {
            done_sub_test.add(*target_instruction, Address{target_instruction->space, target_instruction->offset + static_cast<std::uint64_t>(model.instruction_length(*target_instruction)) - 1});
            // A computed instruction goes on being looked at.
            const bool computed = cu_is_instruction && program::flow_type_info(model.flow_type_at(cu_min).value_or("")).computed;
            if (!computed) {
              if (should_be_function(model, *target_instruction)) dis_targets.add(target);
              continue;
            }
          }
          // Could it be code?
          if (cu_is_instruction) {
            auto table = address_table(manager, cu_min, reference.op, target);
            if (table && table->entries() >= minimum_table_) {
              if (auto r = create_flow_table(manager, cu_min, *table); !r) return std::unexpected(r.error());
              if (new_code_) {
                left = set;
                left.remove(set.first(), addr);
                left.add(addr, addr);
                break;
              }
              continue;
            }
          }
          if (option_bool("Subroutine References") && !undefined_stuff && !done_sub_test.contains(target)) {
            if (!program::is_read_ref_type(type) && !program::is_write_ref_type(type) && !has_data_access(model, target)) {
              const std::optional<std::string> flow = cu_is_instruction ? model.flow_type_at(cu_min) : std::nullopt;
              if (flow && (program::flow_type_info(*flow).jump || program::flow_type_info(*flow).call)) continue;  // someone else's
              if (!cu_is_instruction || !used_for_calculation(model, cu_min, target)) {
                if (!have_execute || execute.contains(target) || is_function_pointer(model, reference.from)) {
                  done_sub_test.add(target, target);
                  // Only code on a data item may fall into other code.
                  if (pseudo.is_valid_subroutine(target, !cu_is_instruction)) {
                    if (cu_is_instruction) found_code.add(target);
                    const program::Symbol* symbol = reference.symbol_id ? model.symbols().find(*reference.symbol_id) : nullptr;
                    if (symbol == nullptr || !symbol->stored_name.starts_with("AddrTable")) dis_targets.add(target);
                  }
                }
              }
            }
          }
          if (stuff_defined && !undefined_stuff) continue;
          if (option_bool("Ascii String References")) {
            auto done = check_for_ascii(manager, target);
            if (!done) return std::unexpected(done.error());
            if (*done) continue;
          }
          if (option_bool("Unicode String References")) {
            auto done = check_for_unicode(manager, target);
            if (!done) return std::unexpected(done.error());
            if (*done) continue;
          }
          if (pointers_ && !dis_targets.contains(target)) {
            auto done = check_for_pointer(manager, target);
            if (!done) return std::unexpected(done.error());
            if (*done) {
              const auto at = model.defined_data().find(target);
              if (at != model.defined_data().end() && program::is_pointer(model.types(), at->second.type)) {
                if (const auto to = model.pointer_value(target)) ignore_new_pointers.add(*to, *to);
              }
              continue;
            }
          }
        }
      }
      if (new_code_) stop = true;
    }
    // No functions where there's data.
    AddressSet throw_out, done_dis;
    for (const AddressSet::Range& r : dis_targets.ranges()) {
      for (Address a = r.first;; ++a.offset) {
        if (model.defined_data_containing(a) != nullptr) {
          throw_out.add(a);
        } else if (model.instruction_over(a)) {
          done_dis.add(a);
        }
        if (a == r.last) break;
      }
    }
    dis_targets.remove(throw_out);
    if (!dis_targets.empty()) {
      AddressSet to_do = dis_targets;
      to_do.remove(done_dis);
      if (!to_do.empty()) {
        std::vector<Address> targets;
        const auto align = static_cast<std::uint64_t>(alignment_);
        for (const AddressSet::Range& r : to_do.ranges()) {
          for (Address a = r.first;; ++a.offset) {
            const Address normal = PseudoDisassembler::normalized(p, a);
            if (normal.offset % align == 0 && !model.defined_unit(normal)) targets.push_back(a);
            if (a == r.last) break;
          }
        }
        manager.schedule(std::make_unique<DisassembleEach>(std::move(targets)), priority::kReference + 2);
      }
      found_code.remove(throw_out);
      for (const AddressSet::Range& r : found_code.ranges()) {
        for (Address a = r.first;; ++a.offset) {
          auto done = manager.step("Set Bookmark", [&]() -> Result<void> { return manager.editor().set_bookmark(a, "Analysis", "Found Code", "Found code from operand reference"); });
          if (!done) return std::unexpected(done.error());
          if (a == r.last) break;
        }
      }
    }
    // Back in here for what's left.
    if (new_code_ && !left.empty()) manager.schedule_one_time(this, left);
    return true;
  }

 private:
  /// getReferencesFrom, of a code unit.
  static std::vector<program::Reference> references_of(listing::ListingModel& model, Address a) {
    const auto& from = model.references().from();
    const auto it = from.find(a);
    return it != from.end() ? it->second : std::vector<program::Reference>{};
  }

  static bool has_data_access(listing::ListingModel& model, Address target) {
    const auto& to = model.references().to();
    const auto sources = to.find(target);
    if (sources == to.end()) return false;
    return std::ranges::any_of(sources->second, [&](const program::ReferenceTable::Source& s) {
      const std::string type = model.ref_type_name(s.type);
      return program::is_read_ref_type(type) || program::is_write_ref_type(type);
    });
  }

  /// checkForExternalJump: direct jumps into the EXTERNAL section don't return.
  static Result<void> check_external_jump(Manager& manager, const program::Reference& reference) {
    listing::ListingModel& model = manager.model();
    const Address to = reference.to;
    const program::MemoryBlock* block = manager.program().block_at(to);
    if (block == nullptr || block->name != "EXTERNAL") return {};
    const Address from = reference.from;
    const std::optional<std::string> flow = model.flow_type_at(from);
    if (flow && program::flow_type_info(*flow).jump) {
      auto r = manager.step("Set Flow Override", [&]() -> Result<void> {
        if (auto w = manager.editor().set_flow_override(from, 3, model); !w) return w;
        (void)manager.editor().remove_bookmark(to, "Error", "Bad Instruction");
        return {};
      });
      if (!r) return r;
    }
    if (model.function_at(to) == nullptr) {
      auto made = create_function(manager, to);
      if (!made) return std::unexpected(made.error());
    }
    return {};
  }

  static bool should_be_function(listing::ListingModel& model, Address at) {
    if (model.function_containing(at) != nullptr) return false;
    const auto& to = model.references().to();
    const auto sources = to.find(at);
    if (sources == to.end()) return true;
    return std::ranges::none_of(sources->second, [&](const program::ReferenceTable::Source& s) {
      const std::string type = model.ref_type_name(s.type);
      return program::is_flow_ref_type(type) || program::is_read_ref_type(type) || program::is_write_ref_type(type);
    });
  }

  static bool used_for_calculation(listing::ListingModel& model, Address instruction, Address value) {
    auto ops = model.pcode_ops(instruction, false);
    if (!ops) return false;
    std::optional<lang::PcodeVarnode> target;
    const auto same = [](const lang::PcodeVarnode& a, const lang::PcodeVarnode& b) { return a.space == b.space && a.offset == b.offset && a.size == b.size; };
    for (const lang::PcodeOpData& op : *ops) {
      if ((op.code == kLoad || op.code == kStore) && target && same(op.inputs.at(1), *target)) return true;
      for (const lang::PcodeVarnode& input : op.inputs) {
        if ((target && same(*target, input)) || (input.space == "const" && input.offset == value.offset)) {
          if (op.code == kLoad || op.code == kStore) continue;
          if (op.code != kCopy) return true;
          if (op.output) target = *op.output;
        }
      }
    }
    return false;
  }

  static bool is_function_pointer(listing::ListingModel& model, Address from) {
    const program::DefinedData* data = model.defined_data_containing(from);
    if (data == nullptr) return false;
    const program::DataTypeManager& types = model.types();
    const program::DataTypeRecord* t = types.find(data->type);
    if (t == nullptr || t->kind != program::TypeKind::Pointer) return false;
    const program::DataTypeRecord* to = types.find(t->target);
    return to != nullptr && to->kind == program::TypeKind::FunctionDef;
  }

  std::optional<AddressTable> address_table(Manager& manager, Address instruction, int op, Address target) {
    listing::ListingModel& model = manager.model();
    const program::FlowTypeInfo flow = program::flow_type_info(model.flow_type_at(instruction).value_or(""));
    auto in = model.instruction_reader().find(instruction);
    if (in == nullptr) return std::nullopt;
    auto parsed = model.instruction_reader().get(*in);
    if (!parsed) return std::nullopt;
    // A computed flow with just one address operand can't be a table. getAddress(0) is its
    // primary reference's address, before anything the operand says.
    if ((flow.jump || flow.call) && flow.computed && parsed->operands.size() == 1) {
      const auto refs = references_of(model, instruction);
      const bool primary = std::ranges::any_of(refs, [](const program::Reference& ref) { return ref.op == 0 && ref.primary; });
      if (primary || (!parsed->op_address.empty() && parsed->op_address[0])) return std::nullopt;
    }
    const bool relocations = option_bool("Relocation Table Guide");
    auto table = AddressTable::get_entry(manager, target, true, kMinimumPotentialTableSize, static_cast<int>(option_int("Address Table Alignment")), 0, AddressTable::kMinimumSafeAddress, true, false, relocations);
    if (table) {
      for (const program::Reference& ref : references_of(model, instruction)) {
        if (ref.op == op && ref.offset && ref.offset_or_shift < -4) table->set_negative(true);
      }
    }
    return table;
  }

  Result<void> create_flow_table(Manager& manager, Address instruction, AddressTable& table) {
    const program::FlowTypeInfo flow = program::flow_type_info(manager.model().flow_type_at(instruction).value_or(""));
    if (flow.jump || flow.call) return {};  // switch tables are for the option that's off
    if (!tables_) return {};
    auto cleared = clear_all_undefined(manager, table.top(), table.byte_length());
    if (!cleared) return std::unexpected(cleared.error());
    if (*cleared) {
      auto made = table.make_table(manager, 0, table.entries(), true, false);
      if (!made) return std::unexpected(made.error());
    }
    return {};
  }

  [[nodiscard]] int string_length(listing::ListingModel& model, Address start) const {
    const std::vector<std::uint8_t> bytes = model.bytes(start, 1000);
    const auto count = static_cast<int>(bytes.size());
    int null_offset = -1;
    for (int i = 0; i < count; ++i) {
      const auto b = static_cast<std::int8_t>(bytes[static_cast<std::size_t>(i)]);
      if (b == 0) {
        null_offset = i;
        break;
      }
      if (b >= 0x7f || (b < 0x20 && b != 0x09 && b != 0x0a && b != 0x0d)) return -1;
    }
    if (null_offset < 0 || null_offset < option_int("Minimum String Length")) return -1;
    int length = null_offset + 1;
    if (option_bool("Align End of Strings")) {
      if (const int mod = length % alignment_; mod != 0) {
        length += alignment_ - mod;
        if (length > count) return -1;
      }
    }
    return length;
  }

  Result<bool> check_for_ascii(Manager& manager, Address target) {
    listing::ListingModel& model = manager.model();
    const int length = string_length(model, target);
    if (length <= 0) return false;
    if (reference_to_inside(model, target, static_cast<std::uint64_t>(length))) return length > 4;  // not made, but as if it was
    auto cleared = clear_all_undefined(manager, target, length);
    if (!cleared) return std::unexpected(cleared.error());
    if (*cleared) (void)create_string(manager, target, length, false);
    return true;
  }

  static int wide_string_length(listing::ListingModel& model, Address at) {
    const bool big = model.program().big_endian();
    for (int i = 0; i < 1000; ++i) {
      const std::vector<std::uint8_t> bytes = model.bytes(Address{at.space, (at.offset + static_cast<std::uint64_t>(2 * i)) & at.space->max_offset()}, 2);
      if (bytes.size() != 2) return -1;
      const auto value = static_cast<std::int16_t>(big ? (bytes[0] << 8) | bytes[1] : (bytes[1] << 8) | bytes[0]);
      if (value == 0) return i;
      if (value != 0x09 && value != 0x0a && value != 0x0d && (value < 0x20 || value >= 0x7f)) return -1;
    }
    return -1;
  }

  static Result<bool> check_for_unicode(Manager& manager, Address target) {
    listing::ListingModel& model = manager.model();
    const int length = wide_string_length(model, target);
    if (length <= 0) return false;
    const int before = wide_string_length(model, Address{target.space, (target.offset - 8) & target.space->max_offset()});
    if (before > length + 2 || length <= 3) return false;
    if (reference_to_inside(model, target, static_cast<std::uint64_t>(length))) return false;
    auto cleared = clear_all_undefined(manager, target, length);
    if (!cleared) return std::unexpected(cleared.error());
    if (*cleared) (void)create_string(manager, target, 2 * (length + 1), true);
    return true;
  }

  Result<bool> check_for_pointer(Manager& manager, Address target) {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    if (option_bool("Relocation Table Guide") && !valid_relocation_address(manager, target)) return false;
    const int size = p.pointer_size();
    const std::vector<std::uint8_t> bytes = model.bytes(target, size);
    if (static_cast<int>(bytes.size()) != size) return false;
    std::uint64_t stored = 0;
    for (int i = 0; i < size; ++i) stored |= std::uint64_t{bytes[static_cast<std::size_t>(i)]} << ((p.big_endian() ? size - 1 - i : i) * 8);
    const std::optional<Address> test = program::pointer_address(p, target, stored, size);
    if (!test || (static_cast<std::int64_t>(test->offset) >= 0 && test->offset < 4096)) return false;
    if (test->offset % static_cast<std::uint64_t>(option_int("Address Table Alignment")) != 0) return false;
    // Not in memory or to a well known location, and it's not known to be right.
    if (p.block_at(*test) == nullptr) {
      const program::Symbol* symbol = model.primary_symbol(*test);
      if (symbol == nullptr || symbol->source == model.symbols().default_source) return false;
    }
    if (reference_to_inside(model, target, static_cast<std::uint64_t>(target.space->pointer_size()))) return false;
    // Not offcut, nor into the middle of code.
    if (const auto unit = model.defined_unit(*test)) {
      if (unit->first != *test) return false;
      if (unit->instruction) {
        if (model.in_delay_slot(*test)) return false;
        if (model.fall_from(*test)) {
          if (model.function_at(*test) == nullptr) return false;
        } else if (const program::Function* func = model.function_containing(*test); func != nullptr && func->entry != *test) {
          return false;
        }
      }
    }
    auto cleared = clear_all_undefined(manager, target, size);
    if (!cleared) return std::unexpected(cleared.error());
    if (*cleared) (void)create_pointer(manager, target, size);
    return true;
  }

  bool new_code_ = false, pointers_ = true, tables_ = true;
  int alignment_ = 1, minimum_table_ = 2;
};

/// ScalarOperandAnalyzer: operands that are the address of something.
class ScalarOperands : public Analyzer {
 public:
  ScalarOperands(std::string name, std::string description, bool elf) : Analyzer(std::move(name), std::move(description), AnalyzerType::Instruction), elf_(elf) {
    set_priority(priority::kReference - 2);
    add_option({"Relocation Table Guide", true, "Select this check box to use relocation table entries to guide pointer analysis.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return is_elf(program) == elf_; }
  void prepare(Manager& manager) override { alignment_ = manager.model().instruction_reader().alignment(); }

  [[nodiscard]] bool default_enabled(const program::Program& program) const override {
    if (is_elf(program) != elf_) return false;
    // Not risc processors: their addresses don't appear directly in code.
    const auto& properties = program.language_properties();
    if (const auto it = properties.find("addressesDoNotAppearDirectlyInCode"); it != properties.end() && it->second == "true") return false;
    // Not programs starting at 0.
    std::optional<Address> lowest;
    for (const program::MemoryBlock& b : program.blocks()) {
      if (!lowest || b.start < *lowest) lowest = b.start;
    }
    if (!lowest || lowest->offset == 0) return false;
    // Aligned languages tend not to have direct addresses.
    if (alignment_ != 1) return false;
    return program.addresses().default_space()->bits >= 32;
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    program::InstructionReader& reader = model.instruction_reader();
    const auto& all = reader.all();
    for (const AddressSet::Range& r : set.ranges()) {
      std::vector<const program::InstructionReader::Stored*> list;
      for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last; ++it) list.push_back(&it->second);
      std::uint64_t done = 0;
      for (const program::InstructionReader::Stored* stored : list) {
        if (manager.monitor().canceled()) return false;
        if ((++done & 0xFF) == 0) manager.monitor().set_progress(done, list.size());
        auto in = reader.get(*stored);
        if (!in) continue;
        if (auto done = check_operands(manager, *in); !done) return std::unexpected(done.error());
      }
    }
    return true;
  }

 private:
  Result<void> check_operands(Manager& manager, const program::Instruction& in) {
    const program::Program& p = manager.program();
    listing::ListingModel& model = manager.model();
    const std::set<Address>& relocations = manager.relocations();
    for (std::size_t i = 0; i < in.operands.size(); ++i) {
      for (const program::OpObject& object : in.operands[i]) {
        if (object.kind != program::OpObject::Kind::Scalar) continue;
        const program::Scalar& scalar = object.scalar;
        // A relocation with this value says it's an address.
        bool found = false;
        for (int r = 0; r < in.length; ++r) {
          const Address a{in.address.space, in.address.offset + static_cast<std::uint64_t>(r)};
          if (!relocations.contains(a)) continue;
          const int size = scalar.bits / 8;
          if (scalar.bits != 8 && scalar.bits != 16 && scalar.bits != 32 && scalar.bits != 64) continue;
          const std::vector<std::uint8_t> bytes = model.bytes(a, size);
          if (static_cast<int>(bytes.size()) != size) continue;
          std::uint64_t stored = 0;
          for (int b = 0; b < size; ++b) stored |= std::uint64_t{bytes[static_cast<std::size_t>(b)]} << ((p.big_endian() ? size - 1 - b : b) * 8);
          if (program::Scalar(scalar.bits, stored, true).signed_value() == scalar.signed_value()) found = true;
        }
        if (!found) {
          // Nothing that could be a number, even in the address space.
          const std::uint64_t v = scalar.value;
          if (v < 4096 || v == 0xffff || v == 0xff00 || v == 0xffffff || v == 0xff0000 || v == 0xff00ff || v == 0xffffffff || v == 0xffffff00 || v == 0xffff0000 || v == 0xff000000) continue;
        }
        auto added = add_reference(manager, in, static_cast<int>(i), in.address.space, scalar);
        if (!added) return std::unexpected(added.error());
        if (*added) continue;
        for (const auto& space : p.addresses().spaces()) {
          if (!space->is_memory()) continue;
          auto again = add_reference(manager, in, static_cast<int>(i), space.get(), scalar);
          if (!again) return std::unexpected(again.error());
          if (*again) break;
        }
      }
    }
    return {};
  }

  /// addReference, with the ELF analyzer's check first.
  Result<bool> add_reference(Manager& manager, const program::Instruction& in, int op, const program::AddressSpace* space, const program::Scalar& scalar) {
    const program::Program& p = manager.program();
    listing::ListingModel& model = manager.model();
    if (elf_) {
      const std::string mnemonic = lower(in.mnemonic);
      if (mnemonic == "add") {
        const program::MemoryBlock* block = p.block_at(Address{in.address.space, in.address.offset + scalar.value});
        if (block != nullptr && block->name.find(".got") != std::string::npos) return false;
      } else if (mnemonic == "push") {
        const program::MemoryBlock* block = p.block_at(in.address);
        if (block != nullptr && block->name.find(".plt") != std::string::npos) return false;
      }
    }
    if (space->is_overlay()) return false;
    if (space->bits < 64 && scalar.value > space->max_offset() / space->word_size) return false;
    const Address addr{space, scalar.value * space->word_size};
    if (p.block_at(addr) == nullptr) {
      const program::Symbol* symbol = model.primary_symbol(addr);
      if (symbol == nullptr || symbol->source == model.symbols().default_source) return false;
    }
    if (offcut_function_ref(model, addr)) {
      if (auto r = check_for_jump_table(manager, in, op, addr); !r) return std::unexpected(r.error());
      return false;
    }
    // Anything already on the operand knew better.
    const auto& from = model.references().from();
    if (const auto refs = from.find(in.address); refs != from.end() && std::ranges::any_of(refs->second, [&](const program::Reference& r) { return r.op == op; })) return false;
    auto type = manager.editor().default_memory_ref_type(in.address, op, addr, model);
    if (!type) return std::unexpected(type.error());
    auto r = manager.step("Add Reference", [&]() -> Result<void> { return manager.editor().add_memory_reference(in.address, addr, *type, model.symbols().analysis_source, op); });
    if (!r) return std::unexpected(r.error());
    return true;
  }

  static std::string lower(std::string text) {
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
  }

  static bool offcut_function_ref(listing::ListingModel& model, Address a) {
    const auto instruction = model.instruction_over(a);
    if (!instruction) return false;
    if (*instruction != a) return true;
    const program::Function* func = model.function_containing(a);
    return func != nullptr && func->entry != a;
  }

  Result<void> check_for_jump_table(Manager& manager, const program::Instruction& ref_instruction, int op, Address addr) {
    constexpr int kMaxNegEntries = 32, kAlignment = 4;
    listing::ListingModel& model = manager.model();
    const auto instruction = model.instruction_over(addr);
    if (!instruction) return {};
    const program::FlowTypeInfo flow = program::flow_type_info(model.flow_type_at(*instruction).value_or(""));
    if (!flow.jump || !flow.computed) return {};
    std::int64_t entry = 0;
    for (const program::OpObject& object : ref_instruction.operands[static_cast<std::size_t>(op)]) {
      if (object.kind == program::OpObject::Kind::Scalar && (object.scalar.value == 4 || object.scalar.value == 2 || object.scalar.value == 8)) {
        entry = static_cast<std::int64_t>(object.scalar.value);
        break;
      }
    }
    if (entry == 0) return {};
    const bool relocations = option_bool("Relocation Table Guide");
    const Address off{addr.space, addr.offset + static_cast<std::uint64_t>(entry)};
    if (model.instruction_over(off)) return {};
    const int source = model.symbols().analysis_source;
    const int data_type = manager.editor().ref_type("DATA");
    if (AddressTable::get_entry(manager, off, false, 3, kAlignment, 0, AddressTable::kMinimumSafeAddress, true, false, relocations)) {
      return manager.step("Add Reference", [&]() -> Result<void> { return manager.editor().add_offset_reference(ref_instruction.address, off, false, -entry, data_type, source, op); });
    }
    std::optional<AddressTable> last_good;
    int i = 0;
    for (; i < kMaxNegEntries; ++i) {
      const auto back = static_cast<std::uint64_t>((entry + 3) * entry);
      if (addr.offset < back) break;
      const Address neg{addr.space, addr.offset - back};
      if (model.instruction_over(neg)) return {};
      if (auto table = AddressTable::get_entry(manager, neg, false, 3, kAlignment, 0, AddressTable::kMinimumSafeAddress, true, false, relocations)) last_good = std::move(table);
    }
    if (i == kMaxNegEntries || !last_good) return {};
    const Address top = last_good->top();
    const Address from = *instruction;
    return manager.step("Add Reference", [&]() -> Result<void> { return manager.editor().add_offset_reference(from, top, false, (i + 3) * entry, data_type, source, op); });
  }

  bool elf_ = false;
  int alignment_ = 1;
};

/// AddressTableAnalyzer: runs of pointers in what's undefined.
class AddressTables final : public Analyzer {
 public:
  AddressTables() : Analyzer("Create Address Tables", "Analyzes undefined data for address tables.", AnalyzerType::Byte) {
    set_priority(priority::kDataTypePropagation - 1);
    set_one_time();
    add_option({"Minimum Table Size", std::int64_t{-1}, "The minimum number of consecutive addresses that constitute an address table", {}});
    add_option({"Table Alignment", std::int64_t{4}, "Only check for tables aligned to this number of bytes.", {}});
    add_option({"Pointer Alignment", std::int64_t{1}, "Only check for ptr table entries aligned to this number of bytes.", {}});
    add_option({"Auto Label Table", false, "Label the start of the table and each entry as part of the table.", {}});
    add_option({"Minimum Pointer Address", std::int64_t{0x1024}, "Minimum Address that any value is considered a pointer", {}});
    add_option({"Maxmimum Pointer Distance", std::int64_t{0xffffff}, "Maximum distance between pointers in a table", {}});
    add_option({"Relocation Table Guide", true, "Select this check box to use relocation table entries to guide pointer analysis.", {}});
    add_option({"Allow Offcut References", false, "Allow pointers to the middle of what's there", {}});
    add_option({"Create Analysis Bookmarks", true, "If checked, an analysis bookmark will be created at each location where an address table is constructed.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    const int bits = program.addresses().default_space()->bits;
    return bits == 32 || bits == 64;
  }

  /// A probability from the bytes of the memory blocks (getDefaultEnablement).
  [[nodiscard]] bool default_enabled(const program::Program& program) const override {
    return std::max(AddressTable::threshold_run(program, AddressTable::kBillionCases), 2) != AddressTable::kTooManyEntries;
  }

  void options_changed(const program::Program& program) override {
    low_bit_ = PseudoDisassembler::has_low_bit_mode(program);
    minimum_ = static_cast<int>(option_int("Minimum Table Size"));
    if (minimum_ == -1) minimum_ = std::max(AddressTable::threshold_run(program, AddressTable::kBillionCases), 2);
  }

  Result<bool> added(Manager& manager, const AddressSet& given) override {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    // removeNonSearchableMemory: loaded and initialized memory (a mapped block's view of it too),
    // less the blocks with no permissions.
    AddressSet set = given.intersection(p.loaded_and_initialized());
    for (const program::MemoryBlock& b : p.blocks()) {
      if ((b.flags & (program::MemoryBlock::Read | program::MemoryBlock::Write | program::MemoryBlock::Execute)) == 0) set.remove(b.start, b.end());
    }
    if (!first_done_) {
      first_done_ = true;
      remove_defined(model, set);
    }
    if (set.empty()) return true;
    const Address min = set.first();
    Address max = min;
    const auto alignment = static_cast<std::uint64_t>(option_int("Table Alignment"));
    bool did_table = false;
    std::optional<Address> next = min;
    for (const AddressSet::Range& range : set.ranges()) {
      if (did_table) break;
      Address a = range.first;
      if (next && *next > a) a = *next;
      while (!did_table && a <= range.last) {
        if (manager.monitor().canceled()) return false;
        const Address start = a;
        max = start;
        ++a.offset;
        if (start.offset % alignment != 0) continue;
        auto table = AddressTable::get_entry(manager, start, true, minimum_, static_cast<int>(option_int("Pointer Alignment")), 0, AddressTable::kMinimumSafeAddress, true, false, option_bool("Relocation Table Guide"));
        if (!table) continue;
        const int length = table->byte_length();
        auto done = process(manager, std::move(*table));
        if (!done) return std::unexpected(done.error());
        did_table = *done;
        max = {start.space, start.offset + static_cast<std::uint64_t>(length) - 1};
        a = {start.space, start.offset + static_cast<std::uint64_t>(length)};
        next = a;
      }
    }
    AddressSet rest = set;
    rest.remove(min, max);
    if (!rest.empty()) manager.schedule_one_time(this, rest);
    return true;
  }

 private:
  static void remove_defined(listing::ListingModel& model, AddressSet& set) {
    AddressSet out;
    for (const AddressSet::Range& r : set.ranges()) {
      for (const listing::ListingModel::DefinedUnit& u : model.defined_units(r.first, r.last)) {
        if (!u.instruction) {
          const program::DefinedData* data = model.defined_data_containing(u.first);
          if (data != nullptr && (program::is_undefined_type(model.types(), data->type) || program::is_pointer(model.types(), data->type))) continue;
        }
        out.add(u.first, u.last);
      }
    }
    set.remove(out);
  }

  Result<bool> process(Manager& manager, AddressTable given) {
    listing::ListingModel& model = manager.model();
    bool did_table = false;
    std::optional<AddressTable> table = std::move(given);
    while (table) {
      const Address start = table->top();
      const int length = check_table(manager, *table);
      const bool marked = std::ranges::any_of(model.marks(start, start), [](const listing::ListingModel::Mark& m) { return m.type == "Analysis" && m.category == "Address Table"; });
      if (marked || length < minimum_) {
        table = table->remaining(length + 1);
        continue;
      }
      auto made = table->make_table(manager, 0, length - 1, option_bool("Auto Label Table"), false);
      if (!made) return std::unexpected(made.error());
      const int bytes = table->byte_length(0, length - 1, false);
      AddressSet defined;
      defined.add(start, Address{start.space, start.offset + static_cast<std::uint64_t>(bytes) - 1});
      manager.code_defined(defined);
      if (option_bool("Create Analysis Bookmarks")) {
        auto r = manager.step("Set Bookmark", [&]() -> Result<void> { return manager.editor().set_bookmark(start, "Analysis", "Address Table", "Address table[" + std::to_string(length) + "] created"); });
        if (!r) return std::unexpected(r.error());
      }
      const std::vector<Address> valid = table->function_entries(manager, 0);
      if (static_cast<int>(valid.size()) >= table->entries()) {
        AddressSet code;
        for (const Address& a : valid) {
          if (auto r = set_target_context(manager, a); !r) return std::unexpected(r.error());
          if (!model.containing(a)) code.add(a);
        }
        if (!code.empty()) schedule_disassembly(manager, code, priority::kDataTypePropagation - 1);
      }
      table = table->remaining(length + 1);
      did_table = true;
    }
    return did_table;
  }

  /// checkTable: how much of the table holds up.
  int check_table(Manager& manager, const AddressTable& table) {
    listing::ListingModel& model = manager.model();
    AddressSet body;
    body.add(table.top(), Address{table.top().space, table.top().offset + static_cast<std::uint64_t>(table.byte_length()) - 1});
    const AddressSet strings = possible_strings(model, body);
    const Address start = table.top();
    const auto& elements = table.elements();
    const auto min_pointer = static_cast<std::uint64_t>(option_int("Minimum Pointer Address"));
    for (int i = 0; i < table.entries(); ++i) {
      const Address entry{start.space, start.offset + static_cast<std::uint64_t>(i) * 4};
      const Address target = elements[static_cast<std::size_t>(i)];
      if (strings.contains(entry) || strings.contains(Address{entry.space, entry.offset + 3})) return i;
      if (entry.offset > 0 && entry.offset < min_pointer) return i;
      if (i > 0) {
        const auto diff = static_cast<std::int64_t>(elements[static_cast<std::size_t>(i - 1)].offset - target.offset);
        if (std::abs(diff) > option_int("Maxmimum Pointer Distance")) return i;
      }
      const auto unit = model.containing(target);
      if (!unit) continue;
      if (!option_bool("Allow Offcut References") && *unit != target && (!low_bit_ || !model.is_instruction(*unit))) return i;
    }
    return table.entries();
  }

  /// findPossibleStrings: what smells like a unicode string.
  static AddressSet possible_strings(listing::ListingModel& model, const AddressSet& set) {
    AddressSet out;
    const std::uint64_t max_bytes = set.count();
    const int max = static_cast<int>(max_bytes / 2);
    const bool big = model.program().big_endian();
    for (const AddressSet::Range& r : set.ranges()) {
      for (Address a = r.first; a <= r.last;) {
        int length = 0;
        for (; length < max; ++length) {
          const std::vector<std::uint8_t> bytes = model.bytes(Address{a.space, a.offset + static_cast<std::uint64_t>(2 * length)}, 2);
          if (bytes.size() != 2) break;
          const auto value = static_cast<std::int16_t>(big ? (bytes[0] << 8) | bytes[1] : (bytes[1] << 8) | bytes[0]);
          if (value == 0) {
            ++length;
            break;
          }
          if (value != 0x09 && value != 0x0a && value != 0x0d && (value < 0x20 || value >= 0x7f)) break;
        }
        if (length > 4) {
          const auto bytes = static_cast<std::uint64_t>(length) * 2;
          out.add(a, Address{a.space, a.offset + bytes});
          a.offset += bytes;
        } else {
          ++a.offset;
        }
      }
    }
    return out;
  }

  bool low_bit_ = false, first_done_ = false;
  int minimum_ = 2;
};

}  // namespace

void add_reference_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<OperandReferences>("Reference", "Analyzes data referenced by instructions.", AnalyzerType::Instruction, priority::kReference));
  out.push_back(std::make_unique<OperandReferences>("Data Reference", "Analyzes data referenced by data.", AnalyzerType::Data, priority::kReference + 2));
  out.push_back(std::make_unique<ScalarOperands>("Scalar Operand References", "Analyzes scalar operands for references to valid addresses.", false));
  out.push_back(std::make_unique<ScalarOperands>("ELF Scalar Operand References", "For ELF shared objects (.so) files that are based at zero, offsets relative to the .got offsets appear to be valid addresses and therefore invalid memory references get created by the analyzer. This analyzer will remove those bad references.", true));
  out.push_back(std::make_unique<AddressTables>());
}

}  // namespace geryon::analysis
