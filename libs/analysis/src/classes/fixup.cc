// The script's FIXUP_PROGRAM: RTTIWindowsClassRecoverer.fixUpProgram makes functions where code
// outside any function refers to a vftable, and finds the functions registered with _atexit; then,
// where Java re-analyzes everything it changed with Decompiler Parameter ID switched on for the
// program, only the new functions are analyzed (the program's analyzers, then Decompiler Parameter
// ID over them), the program's options untouched. Java's endless retry where no function can be
// made before a reference is fixed here.

#include <algorithm>

#include "classes/recovery.hh"
#include "geryon/analysis/block_models.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

constexpr int kCallOp = 7;
constexpr int kFunctionsToCheck = 30;

/// ProgramMemoryUtil.getDirectAddressBytes: the address as memory holds a pointer to it.
std::vector<std::uint8_t> direct_bytes(Address a, bool big_endian) {
  const int size = (a.space->bits + 7) / 8;
  std::vector<std::uint8_t> out(static_cast<std::size_t>(size));
  for (int i = 0; i < size; ++i) {
    const auto byte = static_cast<std::uint8_t>(a.offset >> (8 * i));
    out[static_cast<std::size_t>(big_endian ? size - 1 - i : i)] = byte;
  }
  return out;
}

}  // namespace

std::optional<Address> Recovery::instruction_containing(Address a) {
  const std::optional<Address> start = m_.model().containing(a);
  if (!start || !m_.model().is_instruction(*start)) return std::nullopt;
  return start;
}

bool Recovery::create_function_at_subroutine(Address a) {
  // ExtendedFlatProgramAPI.createFunction(program, address): CreateFunctionCmd at the start of the
  // IsolatedEntrySubModel subroutines holding it.
  std::unique_ptr<BlockModel> model = make_block_model(m_.model(), kIsolatedEntryModel);
  if (model == nullptr) return false;
  program::AddressSet subroutines;
  for (const ModelBlock* b : model->blocks_containing(a)) subroutines.add(b->body);
  if (subroutines.empty()) return false;
  ++writes_;
  auto made = analysis::create_function(m_, subroutines.first());
  if (!made) throw JavaException("java.lang.RuntimeException", made.error().message);
  return *made;
}

std::vector<Address> Recovery::find_vftable_references_not_in_function(const std::vector<const program::Symbol*>& vftables) {
  // The vftables' addresses as pointers in executable memory (MemoryBytePatternSearcher, matches
  // acted on in address order): where that's in no function and no data, a function is made if
  // it's code, else it's listed for createUndefinedFunctions.
  std::vector<Address> not_in_function;
  const program::Program& p = m_.program();
  std::vector<std::pair<Address, std::size_t>> matches;
  std::vector<std::vector<std::uint8_t>> patterns;
  std::vector<Address> vftable_addresses;
  for (const program::Symbol* s : vftables) {
    vftable_addresses.push_back(s->address);
    patterns.push_back(direct_bytes(s->address, p.big_endian()));
  }
  for (const program::MemoryBlock& b : p.blocks()) {
    check_canceled();
    if (!code_block(b) || !b.initialized()) continue;
    const std::vector<std::uint8_t> bytes = m_.model().bytes(b.start, static_cast<int>(std::min<std::uint64_t>(b.length, INT32_MAX)));
    for (std::size_t k = 0; k < patterns.size(); ++k) {
      const std::vector<std::uint8_t>& pattern = patterns[k];
      if (pattern.empty()) continue;
      for (auto it = bytes.begin(); (it = std::search(it, bytes.end(), pattern.begin(), pattern.end())) != bytes.end(); ++it) {
        matches.emplace_back(Address{b.start.space, b.start.offset + static_cast<std::uint64_t>(it - bytes.begin())}, k);
      }
    }
  }
  std::ranges::sort(matches);
  for (const auto& [at, k] : matches) {
    check_canceled();
    if (m_.model().function_containing(at) != nullptr || m_.model().defined_data_containing(at) != nullptr) continue;
    if (!instruction_containing(at)) {
      not_in_function.push_back(at);
    } else if (!create_function_at_subroutine(at)) {
      not_in_function.push_back(at);
    }
  }
  // References already there, from code that no function holds.
  for (const Address vftable : vftable_addresses) {
    check_canceled();
    for (const Address from : references_to(vftable)) {
      if (from.space == nullptr) continue;  // EXT_FROM_ADDRESS: in no function, no instruction
      if (m_.model().function_containing(from) != nullptr) continue;
      if (!instruction_containing(from)) continue;
      if (!create_function_at_subroutine(from)) not_in_function.push_back(from);
    }
  }
  return not_in_function;
}

std::optional<std::uint8_t> Recovery::determine_filler_byte() {
  // ExtendedFlatProgramAPI.determineFillerByte: the byte between functions, the same each time,
  // over up to 30 gaps; none where two differ.
  const program::FunctionManager& functions = m_.model().functions();
  const auto function_after = [&](Address a) -> const program::Function* {
    // FlatProgramAPI.getFunctionAfter: the first at or after it, not one starting there.
    const auto& entries = functions.entries();
    auto it = entries.lower_bound(a);
    if (it == entries.end()) return nullptr;
    if (it->first == a) ++it;
    return it == entries.end() ? nullptr : it->second;
  };
  const auto body_max = [](const program::Function& f) {
    Address max = f.entry;
    for (const auto& [first, last] : f.body) max = std::max(max, last);
    return max;
  };
  const program::AddressSet valid = m_.program().loaded_and_initialized();
  const auto byte_at = [&](Address a) -> std::optional<std::uint8_t> {
    const std::vector<std::uint8_t> b = m_.model().bytes(a, 1);
    if (b.empty()) return std::nullopt;
    return b[0];
  };
  std::optional<std::uint8_t> filler;
  int to_check = kFunctionsToCheck;
  const std::vector<program::MemoryBlock>& blocks = m_.program().blocks();
  if (blocks.empty()) return std::nullopt;
  Address min = blocks.front().start;
  for (const program::MemoryBlock& b : blocks) min = std::min(min, b.start);
  const program::Function* current = function_after(min);
  while (current != nullptr && to_check != 0) {
    check_canceled();
    const Address max = body_max(*current);
    const Address filler_at{max.space, max.offset + 1};
    // getAddress: none past the end of the space.
    if (max.offset == UINT64_MAX || m_.model().function_containing(filler_at) != nullptr) {
      current = function_after(max);
      continue;
    }
    // getNumberOfSameFillerBytesStartingAtAddress.
    int count = 0;
    {
      const std::optional<std::uint8_t> first = byte_at(filler_at);
      if (!first) throw JavaException("ghidra.program.model.mem.MemoryAccessException", "no byte at " + program::ghidra_address_string(filler_at));
      Address a = filler_at;
      while (valid.contains(a) && m_.model().function_containing(a) == nullptr) {
        ++count;
        a = {filler_at.space, filler_at.offset + static_cast<std::uint64_t>(count)};
        const std::optional<std::uint8_t> next = byte_at(a);
        if (!next) throw JavaException("ghidra.program.model.mem.MemoryAccessException", "no byte at " + program::ghidra_address_string(a));
        if (*next != *first) break;
      }
    }
    if (count == 0) {
      current = function_after(max);
      continue;
    }
    --to_check;
    const Address after{filler_at.space, filler_at.offset + static_cast<std::uint64_t>(count)};
    if (functions.entries().find(after) == functions.entries().end()) {
      current = function_after(max);
      continue;
    }
    const std::optional<std::uint8_t> value = byte_at(filler_at);
    if (!filler) {
      filler = value;
      current = function_after(max);
      continue;
    }
    // Java doesn't move on here: the same gap counts again until the checks run out.
    if (filler != value) return std::nullopt;
  }
  return filler;
}

std::optional<Address> Recovery::create_function_before(Address a, std::uint8_t filler) {
  // ExtendedFlatProgramAPI.createFunctionBefore: past the filler after the instruction before the
  // undefined bytes, a valid subroutine is disassembled and made a function.
  const std::optional<Address> before = m_.model().before(a);
  std::optional<Address> instruction;
  for (std::optional<Address> at = before; at; at = m_.model().before(*at)) {
    if (m_.model().is_instruction(*at)) {
      instruction = at;
      break;
    }
    if (at->offset + 2000 < a.offset) break;
  }
  if (!instruction) return std::nullopt;
  const program::MemoryBlock* block_a = m_.program().block_at(a);
  const program::MemoryBlock* block_i = m_.program().block_at(*instruction);
  if (block_a == nullptr || block_a != block_i) return std::nullopt;
  if (a.offset - instruction->offset > 2000) return std::nullopt;
  const std::optional<std::string> flow = m_.model().flow_type_at(*instruction);
  if (!flow) return std::nullopt;
  const program::FlowTypeInfo info = program::flow_type_info(*flow);
  if (!info.terminal && !info.jump) return std::nullopt;
  const Address max{instruction->space, instruction->offset + static_cast<std::uint64_t>(m_.model().instruction_length(*instruction)) - 1};
  const std::int64_t max_len = static_cast<std::int64_t>(a.offset) - static_cast<std::int64_t>(max.offset);
  if (max_len <= 0) return std::nullopt;
  std::int64_t offset = 1;
  while (true) {
    const std::vector<std::uint8_t> b = m_.model().bytes({max.space, max.offset + static_cast<std::uint64_t>(offset)}, 1);
    if (b.empty()) return std::nullopt;  // MemoryAccessException
    if (b[0] != filler || offset > max_len) break;
    ++offset;
  }
  const Address start{max.space, max.offset + static_cast<std::uint64_t>(offset)};
  PseudoDisassembler pseudo(m_.model());
  if (!pseudo.is_valid_subroutine(start, true)) return std::nullopt;
  if (!m_.model().is_instruction(start)) {
    ++writes_;
    program::AddressSet starts;
    starts.add(start, start);
    auto r = analysis::disassemble(m_, starts);
    if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
    m_.code_defined(*r);  // CODE_ADDED, for the analysis that follows
  }
  ++writes_;
  auto made = analysis::create_function(m_, start);
  if (!made) throw JavaException("java.lang.RuntimeException", made.error().message);
  if (!*made) return std::nullopt;
  return function_at(start);
}

void Recovery::create_undefined_functions(const std::vector<Address>& addresses) {
  const std::optional<std::uint8_t> filler = determine_filler_byte();
  if (!filler) return;
  for (const Address a : addresses) {
    check_canceled();
    if (m_.model().function_containing(a) != nullptr) continue;
    std::optional<Address> made = create_function_before(a, *filler);
    if (!made) continue;
    while (true) {
      const program::Function* f = function_record(*made);
      if (f == nullptr) break;
      bool contains = false;
      for (const auto& [first, last] : f->body) contains = contains || (first.space == a.space && first.offset <= a.offset && a.offset <= last.offset);
      if (contains) break;
      const std::optional<Address> next = create_function_before(a, *filler);
      // Java retries for ever where no function can be made, or the same one again.
      if (!next || *next == *made) break;
      made = next;
    }
  }
}

void Recovery::find_functions_using_atexit() {
  // RecoveredClassHelper.findFunctionsUsingAtexit: the functions passed to the one global _atexit.
  std::vector<Address> named;
  const program::SymbolTable& table = m_.model().symbols();
  for (const program::Function& f : m_.model().functions().all()) {
    if (f.symbol != nullptr && table.parent_namespace(*f.symbol) == 0 && table.name(*f.symbol) == "_atexit") named.push_back(f.entry);
  }
  if (named.size() != 1) return;
  atexit_ = named[0];
  for (const Address from : references_to(*atexit_)) {
    check_canceled();
    std::optional<Address> function = function_containing(from);
    if (!function) {
      std::unique_ptr<BlockModel> model = make_block_model(m_.model(), kIsolatedEntryModel);
      program::AddressSet subroutines;
      if (model != nullptr) {
        for (const ModelBlock* b : model->blocks_containing(from)) subroutines.add(b->body);
      }
      if (subroutines.empty()) throw JavaException("java.lang.NullPointerException", "no subroutine at " + program::ghidra_address_string(from));
      function = create_function(subroutines.first());
      if (!function) continue;
    }
    const std::shared_ptr<const decomp::DecodedFunction> high = decompile(*function);
    if (high == nullptr || !high->tree) continue;
    const decomp::HighTree& tree = *high->tree;
    // HighFunction.getPcodeOps(from): the ops at that address, by their order.
    std::vector<const decomp::HighOp*> ops;
    for (const decomp::HighOp& op : tree.ops) {
      if (op.address == from) ops.push_back(&op);
    }
    std::ranges::sort(ops, {}, &decomp::HighOp::uniq);
    std::vector<Address> called_list;
    for (const decomp::HighOp* op : ops) {
      if (op->code != kCallOp || op->inputs.size() < 2) continue;
      const decomp::HighVarnode& input = tree.varnodes[static_cast<std::size_t>(op->inputs[1])];
      if (input.def < 0) continue;  // getPCAddress: NO_ADDRESS
      // getCalledAddressFromCallingPcodeOp: the second input of what writes it, as an address.
      const decomp::HighOp& def = tree.ops[static_cast<std::size_t>(input.def)];
      if (def.inputs.size() < 2) continue;
      const decomp::HighVarnode& value = tree.varnodes[static_cast<std::size_t>(def.inputs[1])];
      if (value.space == nullptr) continue;
      called_list.push_back({m_.program().addresses().default_space(), value.offset});
    }
    for (const Address called : called_list) {
      check_canceled();
      if (function_record(called) == nullptr) {
        const std::optional<Address> made = create_function(called);
        if (!made) continue;
        if (std::ranges::find(atexit_called_functions_, *made) == atexit_called_functions_.end()) atexit_called_functions_.push_back(*made);
        const program::Function* f = function_record(*made);
        if (f != nullptr && f->symbol != nullptr) {
          const std::int64_t id = f->symbol->id;
          const std::optional<edit::TypeSpec> void_type = spec_of_var(program::VarType::void_type());
          if (void_type) {
            auto r = write("Set Return Type", [&]() -> Result<void> { return m_.editor().set_return_type(id, *void_type, m_.editor().analysis_source()); });
            if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
          }
        }
      } else if (std::ranges::find(atexit_called_functions_, called) == atexit_called_functions_.end()) {
        atexit_called_functions_.push_back(called);
      }
    }
  }
}

void Recovery::fix_up_program() {
  // fixUpRttiAnalysis is for programs Ghidra before 10.0 analyzed; a program of today's has none of
  // what it repairs.
  std::set<Address> before;
  for (const auto& [entry, f] : m_.model().functions().entries()) before.insert(entry);
  // AnalysisMode.ENABLED while it runs: what it makes is analyzed.
  const bool ignoring = m_.set_ignore_changes(false);
  const std::vector<Address> not_in_function = find_vftable_references_not_in_function(list_of_vftable_symbols());
  if (!not_in_function.empty()) create_undefined_functions(not_in_function);
  find_functions_using_atexit();
  // analyzeProgramChanges: the analysis what it did started, then Decompiler Parameter ID over the
  // new functions alone.
  program::AddressSet made;
  for (const auto& [entry, f] : m_.model().functions().entries()) {
    if (before.contains(entry)) continue;
    made.add(entry, entry);
    made_functions_.push_back(entry);
  }
  if (!made.empty()) {
    ++writes_;
    if (auto r = m_.run_waiting(); !r) throw JavaException("java.lang.RuntimeException", r.error().message);
    if (const Analyzer* dpid = m_.analyzer("Decompiler Parameter ID")) {
      m_.schedule_one_time(dpid, made);
      if (auto r = m_.run_waiting(); !r) throw JavaException("java.lang.RuntimeException", r.error().message);
    }
    ++writes_;
  }
  (void)m_.set_ignore_changes(ignoring);
}

}  // namespace geryon::analysis::classes
