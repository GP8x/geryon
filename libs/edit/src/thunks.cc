#include <algorithm>
#include <set>
#include <tuple>

#include "geryon/edit/editor.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "function_records.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;  // NOLINT: the record layouts
using db::Record;
using program::Address;

namespace {

constexpr int kMaxThunkingInstructions = 8;
constexpr int kCopy = 1, kStore = 3;

using Varnode = std::tuple<const program::AddressSpace*, std::uint64_t, int>;

Varnode varnode_of(const lang::PcodeVarnode& v, const program::Program& program) {
  return {program.addresses().find(v.space), v.offset, v.size};
}

// The instruction at an address: what it's stored as, read through.
struct Read {
  program::Instruction instruction;
  std::vector<Address> flows;
  std::vector<lang::PcodeOpData> pcode;
};

std::optional<Read> read_at(Address a, listing::ListingModel& model) {
  program::InstructionReader& reader = model.instruction_reader();
  const program::InstructionReader::Stored* it = reader.find(a);
  if (it == nullptr) return std::nullopt;
  auto instruction = reader.get(*it);
  if (!instruction) return std::nullopt;
  // InstructionDB.getFlows.
  std::vector<Address> flows;
  const auto& from = model.references().from();
  if (const auto refs = from.find(a); refs != from.end()) {
    for (const program::Reference& ref : refs->second) {
      const std::string type = model.ref_type_name(ref.type);
      if (program::is_flow_ref_type(type) && !program::is_indirect_ref_type(type) && std::ranges::find(flows, ref.to) == flows.end()) flows.push_back(ref.to);
    }
  }
  if (instruction->flow_override() == 4 && flows.size() == 1) flows.clear();
  auto pcode = reader.pcode(*it, false);
  return Read{std::move(*instruction), std::move(flows), pcode ? std::move(*pcode) : std::vector<lang::PcodeOpData>{}};
}

bool is_data_ref(std::string_view type) {
  return type == "DATA" || type == "DATA_IND" || type == "READ" || type == "WRITE" || type == "READ_WRITE" || type == "READ_IND" || type == "WRITE_IND" ||
         type == "READ_WRITE_IND" || type == "PARAM" || type == "THUNK" || type == "EXTERNAL_REF";
}

// getSimpleFlow.
std::optional<Address> simple_flow(const Read& read) {
  const program::FlowTypeInfo flow = program::flow_type_info(read.instruction.flow_type());
  if (read.instruction.delay_slot_bytes == 0 && !flow.conditional && (flow.jump || (flow.call && flow.terminal)) && read.flows.size() == 1) return read.flows.front();
  return std::nullopt;
}

// containsRegister.
bool holds_register(const std::set<Varnode>& registers, const Varnode& v, const program::RegisterModel& model) {
  if (registers.contains(v)) return true;
  const program::Register* r = model.at(std::get<0>(v), std::get<1>(v), std::get<2>(v));
  if (r == nullptr || r->parent < 0) return false;
  const program::Register& parent = model.all()[static_cast<std::size_t>(r->parent)];
  return registers.contains({parent.space, parent.offset, parent.bit_length / 8});
}

// addRegisterUsage.
bool add_register_usage(const program::Program& program, const std::set<Varnode>& at_start, std::set<Varnode>& set, std::set<Varnode>& used, const lang::PcodeOpData& op, bool allow_8bit) {
  const auto is_register = [&](const lang::PcodeVarnode& v) {
    const program::AddressSpace* space = program.addresses().find(v.space);
    return space != nullptr && space->type == program::SpaceType::Register;
  };
  if (op.code == kCopy && op.output) {
    const program::AddressSpace* space = program.addresses().find(op.output->space);
    if (space != nullptr && space->type == program::SpaceType::Ram) return false;
    const lang::PcodeVarnode& in = op.inputs.front();
    if (op.output->space == in.space && op.output->offset == in.offset && op.output->size == in.size) return true;
  }
  for (const lang::PcodeVarnode& in : op.inputs) {
    if (in.space_ref || !is_register(in)) continue;
    const Varnode v = varnode_of(in, program);
    if ((!allow_8bit || in.size > 1) && !holds_register(set, v, program.registers()) && !holds_register(at_start, v, program.registers())) return false;
    if (!op.output || op.output->size >= in.size) used.insert(v);
  }
  if (op.output && is_register(*op.output) && (!allow_8bit || op.output->size > 1)) {
    const Varnode v = varnode_of(*op.output, program);
    set.insert(v);
    used.erase(v);
  }
  return true;
}

// getFlowingAddress. A flow with no reference to it is Address.NO_ADDRESS, here no address at all,
// which leaves whoever's making the thunk to work out where it goes.
std::optional<Address> flowing_address(Address at, listing::ListingModel& model) {
  const auto& from = model.references().from();
  const program::Reference* flow = nullptr;
  const program::Reference* data = nullptr;
  if (const auto refs = from.find(at); refs != from.end()) {
    for (const program::Reference& ref : refs->second) {
      if (is_data_ref(model.ref_type_name(ref.type))) {
        data = &ref;
        continue;
      }
      if (flow != nullptr) return std::nullopt;  // can't handle multiple flow-refs
      flow = &ref;
    }
  }
  if (flow == nullptr) flow = data;
  if (flow == nullptr) return Address{};
  const std::string type = model.ref_type_name(flow->type);
  if (!is_data_ref(type) && type != "INDIRECTION") return flow->to;
  const auto onward = from.find(flow->to);
  if (onward == from.end() || onward->second.size() != 1) return std::nullopt;
  const program::Reference& only = onward->second.front();
  if (model.ref_type_name(only.type) == "DATA" || only.to.space->type == program::SpaceType::External) return only.to;
  return std::nullopt;
}

}  // namespace

const decomp::InjectLibrary* Editor::injects(listing::ListingModel& model) {
  // A payload is a snippet in the disassembler that compiled it: another model's has none of them.
  const lang::SleighDisassembler& sleigh = model.sleigh();
  const auto kept = std::ranges::find_if(injects_, [&](const Injects& i) { return i.sleigh == sleigh.id(); });
  if (kept != injects_.end()) return kept->library ? &*kept->library : nullptr;
  constexpr std::size_t kModels = 4;  // the document's, an analysis run's, and the ones before them
  if (injects_.size() >= kModels) injects_.erase(injects_.begin());
  Injects& made = injects_.emplace_back();
  made.sleigh = sleigh.id();
  if (auto library = decomp::InjectLibrary::load(*program_, sleigh)) made.library = std::move(*library);
  return made.library ? &*made.library : nullptr;
}

std::optional<Address> Editor::thunked_address(Address entry, listing::ListingModel& model, bool side_effects_matter) {
  std::optional<Read> read = read_at(entry, model);
  if (read && read->pcode.empty()) {
    const auto next = model.next_instruction(entry);
    read = next ? read_at(*next, model) : std::nullopt;
  }
  if (!read) return std::nullopt;
  if (const auto simple = simple_flow(*read)) return simple;
  const bool allow_8bit = program_->addresses().default_space()->bits > 16;
  std::set<Varnode> at_start, set, used;
  // addSetRegisters.
  const program::ProgramContext& context = model.register_context();
  for (const program::Register* reg : context.with_values()) {
    if (reg->context) continue;
    const auto value = context.value(*reg, entry);
    if (value && value->has_value()) at_start.insert({reg->space, reg->offset, reg->min_bytes()});
  }
  for (int count = 1; read && count <= kMaxThunkingInstructions; ++count) {
    const std::string flow_name = read->instruction.flow_type();
    const program::FlowTypeInfo flow = program::flow_type_info(flow_name);
    if (side_effects_matter) {
      for (const lang::PcodeOpData& op : read->pcode) {
        if (op.code == kStore || !add_register_usage(*program_, at_start, set, used, op, allow_8bit)) return std::nullopt;
      }
    }
    const Address at = read->instruction.address;
    // isFallthrough and getFallThrough, by what's stored.
    if (flow_name == "FALL_THROUGH" && read->instruction.delay_slot_bytes == 0) {
      read = read_at({at.space, at.offset + static_cast<std::uint64_t>(read->instruction.length)}, model);
      continue;
    }
    // isLocalBranch.
    if (flow.jump && !flow.conditional && read->flows.size() == 1 && read->flows.front().space == at.space) {
      const Address to = read->flows.front();
      const std::uint64_t distance = to.offset > at.offset ? to.offset - at.offset : at.offset - to.offset;
      if (distance <= 8) {
        read = read_at(to, model);
        continue;
      }
    }
    // getFlowingAddrFromFinalState.
    if (!flow.jump && !flow.call) return std::nullopt;
    if (flow.jump && flow.conditional) return std::nullopt;
    if (side_effects_matter && flow.call && (flow.conditional || (!flow.terminal && (flow_name == "COMPUTED_CALL" || flow_name == "UNCONDITIONAL_CALL")))) return std::nullopt;
    if (const program::Register* pc = program_->registers().program_counter()) used.insert({pc->space, pc->offset, pc->min_bytes()});
    for (const Varnode& v : used) set.erase(v);
    std::erase_if(set, [&](const Varnode& v) {
      const program::Register* r = program_->registers().at(std::get<0>(v), std::get<1>(v), std::get<2>(v));
      return r != nullptr && r->hidden;
    });
    return !side_effects_matter || set.empty() ? flowing_address(at, model) : std::nullopt;
  }
  return std::nullopt;
}

// CreateThunkFunctionCmd.getThunkedExternalFunctionAddress: a label alone in the EXTERNAL block
// goes over to the external of its name.
Result<std::optional<Address>> Editor::thunked_external_address(Address entry, listing::ListingModel& model) {
  const std::optional<Address> none;
  const program::MemoryBlock* block = program_->block_at(entry);
  if (block == nullptr || block->name != "EXTERNAL") return none;
  const auto& by_address = model.symbols_by_address();
  const auto here = by_address.find(entry);
  if (here == by_address.end() || here->second.size() != 1) return none;
  const program::Symbol& label = *here->second.front();
  if (label.type != label_type_ || label.parent != 0) return none;
  const program::Symbol* external = nullptr;
  for (const program::Symbol& s : model.symbols().all()) {
    if (s.stored_name != label.stored_name || !model.symbols().external(s)) continue;
    const program::Symbol* parent = model.symbols().find(s.parent);
    if (parent == nullptr || parent->type != library_type_) continue;
    if (external != nullptr) return none;
    external = &s;
  }
  Address target;
  if (external != nullptr) {
    target = external->address;
  } else {
    auto made = add_external_function(label.stored_name, label.source);
    if (!made) return std::unexpected(made.error());
    if (!*made) return none;
    target = **made;
  }
  auto record = symbol(label.id);
  if (!record) return std::unexpected(record.error());
  if (auto r = delete_symbol(*record); !r) return std::unexpected(r.error());
  return target;
}

// ExternalManagerDB.addExtFunction(Library.UNKNOWN, name, memory, source), where the library's there.
Result<std::optional<Address>> Editor::add_external_function(std::string_view name, int source, std::optional<Address> memory) {
  const program::AddressSpace* space = program_->addresses().find("EXTERNAL");
  if (space == nullptr) return std::optional<Address>{};
  auto library = external_library(source);
  if (!library) return std::unexpected(library.error());
  // getNextExternalSymbolAddress.
  std::uint64_t highest = 0;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    const std::int64_t key = r.values[kAddress].integer;
    if (key != kNoAddress) {
      const Address at = program_->decode(key);
      if (at.space == space) highest = std::max(highest, at.offset);
    }
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  const Address at{space, highest + 1};
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto made = new_symbol(name, *library, *key, function_type_, true, source);
  if (!made) return std::unexpected(made.error());
  if (auto r = add_label_history(*key, kHistoryAdd, name); !r) return std::unexpected(r.error());  // symbolAdded
  if (memory) {
    made->values[kProgramAddress] = string_value(program::ghidra_address_string(*memory));
    if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
  }
  if (auto r = add_external_function_data(made->key.integer); !r) return std::unexpected(r.error());
  return std::optional<Address>{at};
}

// ExternalManagerDB.addExtFunction(library name, label, null, source): the library (its source
// ANALYSIS for a default one), then the location of that label there made a function, or a new
// function location.
Result<Address> Editor::add_library_function(std::string_view library, std::string_view label, int source) {
  const program::AddressSpace* space = program_->addresses().find("EXTERNAL");
  if (space == nullptr) return fail(Errc::Unsupported, "the program has no EXTERNAL space");
  if (label.empty()) return fail(Errc::InvalidArgument, "Either an external label or address is required");
  auto lib = external_library_named(library, source != default_source_ ? source : analysis_source_);
  if (!lib) return std::unexpected(lib.error());
  // findMatchingLocationByName with reuseExisting: one of that label with no address.
  std::optional<Record> unplaced;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (r.values[kParent].integer != *lib || symbol_name(r) != label) return true;
    if (program_->decode(r.values[kAddress].integer).space != space || !r.values[kProgramAddress].null) return true;
    unplaced = r;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (unplaced) {
    if (auto made = create_external_function(unplaced->key.integer); !made) return std::unexpected(made.error());
    return program_->decode(unplaced->values[kAddress].integer);
  }
  std::uint64_t highest = 0;
  auto all = writer_->scan(kSymbols, [&](const Record& r) {
    const std::int64_t key = r.values[kAddress].integer;
    if (key != kNoAddress) {
      const Address at = program_->decode(key);
      if (at.space == space) highest = std::max(highest, at.offset);
    }
    return true;
  });
  if (!all) return std::unexpected(all.error());
  const Address at{space, highest + 1};
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto made = new_symbol(label, *lib, *key, function_type_, true, source);
  if (!made) return std::unexpected(made.error());
  if (auto r = add_label_history(*key, kHistoryAdd, label); !r) return std::unexpected(r.error());  // symbolAdded
  if (auto r = add_external_function_data(made->key.integer); !r) return std::unexpected(r.error());
  return at;
}

Result<Address> Editor::add_external_reference(Address from, std::string_view library, std::string_view label, std::optional<Address> location, int source,
                                               int op, int type) {
  auto found = add_external_location(library, label, location, source);
  if (!found) return std::unexpected(found.error());
  const Address to = found->first;
  // removeAllFrom the operand, then the reference to the location.
  auto from_key = address_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  if (auto r = remove_refs_from_op(*from_key, op, false); !r) return std::unexpected(r.error());
  if (auto r = add_ref(from, to, type, source, op, false, false, 0); !r) return std::unexpected(r.error());
  return to;
}

Result<std::pair<Address, std::int64_t>> Editor::add_external_location(std::string_view library, std::string_view label, std::optional<Address> location,
                                                                     int source) {
  const program::AddressSpace* space = program_->addresses().find("EXTERNAL");
  if (space == nullptr) return fail(Errc::Unsupported, "the program has no EXTERNAL space");
  // ExternalManagerDB.addExtLocation(library name, ...): the library (addExternalLibraryName, which
  // leaves one that's there as it is), then a location in it.
  auto lib = external_library_named(library, source);
  if (!lib) return std::unexpected(lib.error());
  const std::string wanted = location ? program::ghidra_address_string(*location) : std::string();
  // findMatchingLocationByName: the label at that address, else one with no address (reuseExisting).
  std::optional<Record> exact, unplaced;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (r.values[kParent].integer != *lib || symbol_name(r) != label) return true;
    const Address at = program_->decode(r.values[kAddress].integer);
    if (at.space != space) return true;
    const bool placed = !r.values[kProgramAddress].null;
    if (location && placed && r.values[kProgramAddress].bytes == wanted) exact = r;
    if (!placed && !unplaced) unplaced = r;
    return !exact;
  });
  if (!scanned) return std::unexpected(scanned.error());
  Address to{space, 0};
  std::int64_t id = 0;
  if (exact || unplaced) {
    to = program_->decode((exact ? *exact : *unplaced).values[kAddress].integer);
    id = (exact ? *exact : *unplaced).key.integer;
  } else {
    // getNextExternalSymbolAddress, and createExternalCodeSymbol there.
    std::uint64_t highest = 0;
    auto all = writer_->scan(kSymbols, [&](const Record& r) {
      const std::int64_t key = r.values[kAddress].integer;
      if (key != kNoAddress) {
        const Address at = program_->decode(key);
        if (at.space == space) highest = std::max(highest, at.offset);
      }
      return true;
    });
    if (!all) return std::unexpected(all.error());
    to = Address{space, highest + 1};
    auto key = address_key(to);
    if (!key) return std::unexpected(key.error());
    auto made = new_symbol(label, *lib, *key, label_type_, true, source);
    if (!made) return std::unexpected(made.error());
    if (auto r = add_label_history(*key, kHistoryAdd, label); !r) return std::unexpected(r.error());  // symbolAdded
    if (location) {
      made->values[kProgramAddress] = string_value(wanted);
      if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
    }
    id = made->key.integer;
  }
  return std::pair{to, id};
}

// ExternalManagerDB.addExternalLibraryName: the library of that name as it is, else a new one.
Result<std::int64_t> Editor::external_library_named(std::string_view name, int source) {
  std::optional<std::int64_t> found;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (static_cast<int>(r.values[kType].integer) != library_type_ || symbol_name(r) != name) return true;
    found = r.key.integer;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (found) return *found;
  return add_external_library(name, std::nullopt, source);
}

Result<void> Editor::edit_external_location(Address at, std::string_view library, const std::optional<std::string>& path, std::optional<std::string> label,
                                            const std::optional<std::vector<std::string>>& label_namespaces, std::optional<Address> location, int source) {
  if (library.empty()) return fail(Errc::InvalidArgument, "An external program 'Name' must be specified.");
  if (label && label->empty()) label.reset();
  if (!label && !location) return fail(Errc::InvalidArgument, "Either (or both) an external 'Label' and/or 'Address' must be specified.");
  if (location && (location->space == nullptr || !location->space->is_loaded())) return fail(Errc::InvalidArgument, "Invalid memory address");
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  const auto it = std::ranges::find_if(*here, [&](const Record& r) {
    const int type = static_cast<int>(r.values[kType].integer);
    return type == label_type_ || type == function_type_;
  });
  if (at.space == nullptr || at.space->type != program::SpaceType::External || it == here->end()) {
    return fail(Errc::NotFound, "no external location at " + program::ghidra_address_string(at));
  }
  const std::int64_t id = it->key.integer;
  // getOrCreateExternalLibrary: the library of that name, else addExternalLibraryName; its path
  // set (setExternalPath) only where one's given.
  const bool with_path = path && !path->empty();
  auto made = with_path ? add_external_library(library, path, source) : external_library_named(library, source);
  if (!made) return std::unexpected(made.error());
  const std::int64_t lib = *made;
  // Not in the library chosen (in it directly): moved there (Symbol.setNamespace).
  auto record = symbol(id);
  if (!record) return std::unexpected(record.error());
  if (parent_of(*record) != lib) {
    if (auto r = move_symbol(id, lib); !r) return r;
  }
  // ExternalLocationDB.setLocation: setLabel, then setAddress.
  record = symbol(id);
  if (!record) return std::unexpected(record.error());
  std::int64_t parent = parent_of(*record);
  std::string name;
  int name_source = source;
  if (!label) {
    parent = lib;  // getLibrary(): it was just moved into it
    name_source = default_source_;
  } else if (label_namespaces) {
    // NamespaceUtils.createNamespaceHierarchy under the library: each found (not a function), or made.
    parent = lib;
    for (const std::string& part : *label_namespaces) {
      auto ns = find_namespace(parent, part, false);
      if (!ns) return std::unexpected(ns.error());
      if (ns->has_value()) {
        parent = **ns;
        continue;
      }
      auto made = create_namespace(parent, part, source);
      if (!made) return std::unexpected(made.error());
      parent = *made;
    }
    name = *label;
  } else {
    name = *label;
  }
  // ExternalLocationDB.setName.
  const db::Value& original = record->values[kOriginalName];
  const auto is_library = [&](std::int64_t ns) -> Result<bool> {
    if (ns == 0) return false;
    auto r = symbol(ns);
    if (!r) return std::unexpected(r.error());
    return static_cast<int>(r->values[kType].integer) == library_type_;
  };
  if (name.empty()) {
    name_source = default_source_;
    if (!original.null) {
      name = std::string(original.bytes.begin(), original.bytes.end());
      parent = lib;  // NamespaceUtils.getLibrary(namespace)
      name_source = imported_source_;
    } else if (record->values[kProgramAddress].null) {
      return fail(Errc::InvalidArgument, "Either an external label or address is required");
    }
  } else if (!original.null && name == std::string(original.bytes.begin(), original.bytes.end())) {
    auto library_parent = is_library(parent);
    if (!library_parent) return std::unexpected(library_parent.error());
    if (*library_parent) name_source = imported_source_;  // the original name keeps its source
  }
  if (auto r = rename_and_move_symbol(id, name, parent, name_source); !r) return r;
  // ExternalLocationDB.setAddress: none only for a location with a name of its own.
  record = symbol(id);
  if (!record) return std::unexpected(record.error());
  if (!location && source_of(*record) == default_source_) return fail(Errc::InvalidArgument, "Either an external label or address is required");
  const db::Value wanted = location ? string_value(program::ghidra_address_string(*location)) : null_of(FieldKind::String);
  if (record->values[kProgramAddress].null != wanted.null || record->values[kProgramAddress].bytes != wanted.bytes) {
    record->values[kProgramAddress] = wanted;
    if (auto r = write_symbol(*record); !r) return r;
  }
  return {};
}

Result<std::int64_t> Editor::external_location_function(Address at) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  std::optional<std::int64_t> found;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (r.values[kAddress].integer != *key) return true;
    found = r.key.integer;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (!found) return fail(Errc::NotFound, "no external location at " + program::ghidra_address_string(at));
  return create_external_function(*found);
}

// CreateThunkFunctionCmd.getExternalFunction: what stands for an address with no memory.
Result<std::optional<std::int64_t>> Editor::external_function_at(Address memory) {
  const std::string wanted = program::ghidra_address_string(memory);
  std::optional<std::int64_t> found;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (r.values[kProgramAddress].null || r.values[kProgramAddress].bytes != wanted) return true;
    found = r.key.integer;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (found) {
    auto made = create_external_function(*found);
    if (!made) return std::unexpected(made.error());
    return std::optional<std::int64_t>{*made};
  }
  auto added = add_external_function("", default_source_, memory);
  if (!added) return std::unexpected(added.error());
  if (!*added) return std::optional<std::int64_t>{};
  return function_at(**added);
}

// addExternalLibraryName(Library.UNKNOWN, ...): it's always the first of them.
Result<std::int64_t> Editor::external_library(int source) {
  std::vector<Record> libraries;
  std::optional<std::int64_t> found;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (static_cast<int>(r.values[kType].integer) != library_type_) return true;
    if (symbol_name(r) == "<EXTERNAL>") found = r.key.integer;
    libraries.push_back(r);
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (found) return *found;
  auto made = new_symbol("<EXTERNAL>", 0, kNoAddress, library_type_, false, source != default_source_ ? source : analysis_source_);
  if (!made) return std::unexpected(made.error());
  made->values[kLibraryOrdinal] = int_value(0);
  if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
  // assignLibraryOrdinals: the rest move up, in their order.
  std::ranges::stable_sort(libraries, {}, [](const Record& r) { return r.values[kLibraryOrdinal].integer; });
  int ordinal = 1;
  for (Record& library : libraries) {
    library.values[kLibraryOrdinal] = int_value(ordinal++);
    if (auto r = write_symbol(library); !r) return std::unexpected(r.error());
  }
  // symbolAdded: its label history, at no address.
  if (auto r = add_label_history(kNoAddress, kHistoryAdd, "<EXTERNAL>"); !r) return std::unexpected(r.error());
  return made->key.integer;
}

Result<void> Editor::add_external_function_data(std::int64_t id) {
  Record data;
  data.key = long_value(id);
  data.values = {long_value(0),          int_value(kUnknownStackChange), int_value(0), int_value(0),
                 byte_value(default_source_ << kSignatureShift), byte_value(kUnknownConvention), null_of(db::FieldKind::String)};
  return writer_->put(kFunctionData, data);
}

// CreateFunctionCmd.resolveThunk and CreateThunkFunctionCmd.applyTo, given what it thunks.
Result<std::optional<std::int64_t>> Editor::resolve_thunk(Address entry, const program::AddressSet* given, listing::ListingModel& model, std::vector<Address>& referring, bool side_effects_matter) {
  const std::optional<std::int64_t> none;
  auto external = thunked_external_address(entry, model);
  if (!external) return std::unexpected(external.error());
  std::optional<Address> thunked = external->has_value() ? *external : thunked_address(entry, model, side_effects_matter);
  // Worked out by now, if it could be.
  if (thunk_hint_ && thunk_hint_->first == entry) {
    thunked = thunk_hint_->second;
  } else if (thunked && !thunked->valid()) {
    thunked.reset();
  }
  if (!thunked || *thunked == entry) return none;
  if (std::ranges::find(referring, entry) != referring.end()) return fail(Errc::InvalidArgument, "Invalid referenced function: circular thunk reference at " + program::ghidra_address_string(entry));
  auto existing = function_at(entry);
  if (!existing) return std::unexpected(existing.error());
  // A function already in the body stops it. getFunctions(body, true): those that start in it, as
  // this step has them.
  if (given != nullptr) {
    auto holding = functions_holding(*given);
    if (!holding) return std::unexpected(holding.error());
    for (const std::int64_t id : *holding) {
      if (given->contains(entry_of(id)) && (!existing->has_value() || id != **existing)) return none;
    }
  }
  // getReferencedFunction.
  auto target = function_at(*thunked);
  if (!target) return std::unexpected(target.error());
  std::int64_t referenced = target->value_or(0);
  const program::MemoryBlock* target_block = thunked->space->is_memory() ? program_->block_at(*thunked) : nullptr;
  if (!target->has_value() && target_block != nullptr && target_block->name == "EXTERNAL") {
    // What's in the EXTERNAL block gets to be a thunk itself.
    auto made = resolve_thunk(*thunked, nullptr, model, referring, false);
    if (!made) return std::unexpected(made.error());
    if (*made) referenced = **made;
  }
  if (referenced == 0) {
    const auto external_symbol = [&]() -> std::optional<std::int64_t> {
      const program::Symbol* s = model.primary_symbol(*thunked);
      return s != nullptr ? std::optional(s->id) : std::nullopt;
    };
    if (thunked->space->type == program::SpaceType::External) {
      const auto symbol = external_symbol();
      if (!symbol) return none;
      auto made = create_external_function(*symbol);
      if (!made) return std::unexpected(made.error());
      referenced = *made;
    } else if (thunked->space->is_memory() && program_->block_at(*thunked) == nullptr) {
      auto made = external_function_at(*thunked);
      if (!made) return std::unexpected(made.error());
      if (!*made) return none;
      referenced = **made;
    } else {
      if (!thunked->space->is_memory() || program_->block_at(*thunked) == nullptr || !model.is_instruction(*thunked)) return none;
      // getFunctionContaining, as this step has it: a body cut earlier in it leaves the way open.
      auto holding = function_holding(*thunked);
      if (!holding) return std::unexpected(holding.error());
      if (holding->has_value()) return none;
      if (*thunked == entry || std::ranges::find(referring, *thunked) != referring.end()) return none;
      referring.push_back(entry);
      auto made = create_function_at(*thunked, model, referring);
      referring.pop_back();
      if (!made) return none;
      referenced = *made;
    }
  }
  if (referenced == existing->value_or(-1)) return none;
  if (existing->has_value()) {
    if (auto r = set_thunked_function(**existing, referenced); !r) return none;
    if (given != nullptr) {
      Ranges ranges;
      for (const auto& r : given->ranges()) ranges.emplace_back(r.first, r.last);
      if (auto r = set_function_body(**existing, ranges); !r) return none;
    }
    return *existing;
  }
  auto holding = function_holding(entry);  // what's been taken away from it in this step is gone
  if (!holding) return std::unexpected(holding.error());
  if (holding->has_value()) return none;
  program::AddressSet kept;
  if (given == nullptr) {
    // computeThunkBody.
    const program::MemoryBlock* block = program_->block_at(entry);
    if (block != nullptr && block->name == "EXTERNAL") {
      kept.add(entry);
    } else {
      const std::optional<std::string> flow = model.flow_type_at(entry);
      if (!flow) return none;
      if (*flow != "UNCONDITIONAL_JUMP" && *flow != "COMPUTED_JUMP" && *flow != "COMPUTED_CALL_TERMINATOR" && *flow != "CALL_TERMINATOR") return none;
      kept.add(entry, Address{entry.space, entry.offset + static_cast<std::uint64_t>(model.instruction_length(entry)) - 1});
    }
  } else {
    kept = *given;
    if (kept.contains(*thunked)) {
      auto theirs = body_of(referenced);
      if (!theirs) return std::unexpected(theirs.error());
      for (const auto& [first, last] : *theirs) kept.remove(first, last);
      if (kept.ranges().size() != 1 || !kept.contains(entry)) return none;
    }
  }
  std::string name;
  std::int64_t parent = 0;
  int source = default_source_;
  const program::Symbol* primary = external->has_value() ? nullptr : model.primary_symbol(entry);
  if (primary != nullptr) {
    source = primary->source;
    if (source != default_source_) name = primary->stored_name;
    parent = model.symbols().parent_namespace(*primary);
  }
  Ranges ranges;
  for (const auto& r : kept.ranges()) ranges.emplace_back(r.first, r.last);
  auto made = create_function(entry, ranges, name, parent, source, referenced);
  // CreateThunkFunctionCmd.applyTo: an OverlappingFunctionException is its status, and no thunk.
  if (!made && is_overlapping_function(made.error())) return none;
  if (!made) return std::unexpected(made.error());
  return std::optional<std::int64_t>{*made};
}

Result<bool> Editor::make_thunk(Address entry, const program::AddressSet* body, listing::ListingModel& model, bool side_effects_matter) {
  std::vector<Address> referring;
  auto made = resolve_thunk(entry, body, model, referring, side_effects_matter);
  if (!made) return std::unexpected(made.error());
  return made->has_value();
}

// ExternalManagerDB.createFunction and FunctionManagerDB.createExternalFunction.
Result<std::int64_t> Editor::create_external_function(std::int64_t id) {
  auto found = symbol(id);
  if (!found) return std::unexpected(found.error());
  Record label = *found;
  if (static_cast<int>(label.values[kType].integer) == function_type_) return id;
  const std::string name = symbol_name(label);
  const std::int64_t parent = label.values[kParent].integer;
  const std::int64_t key = label.values[kAddress].integer;
  const int source = source_of(label);
  // CodeSymbol.delete(true): the references to it stay, for the function; with symbolRemoved's history.
  if (auto r = release_references(label); !r) return std::unexpected(r.error());
  if (auto r = writer_->erase(kSymbols, label.key); !r) return std::unexpected(r.error());
  if (auto r = add_label_history(key, kHistoryRemove, name); !r) return std::unexpected(r.error());
  auto made = new_symbol(name, parent, key, function_type_, true, source);
  if (!made) return std::unexpected(made.error());
  if (auto r = add_label_history(key, kHistoryAdd, name); !r) return std::unexpected(r.error());  // symbolAdded
  for (const std::size_t column : {std::size_t{kOriginalName}, std::size_t{kProgramAddress}}) made->values[column] = label.values[column];
  if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
  if (auto r = add_external_function_data(made->key.integer); !r) return std::unexpected(r.error());
  return made->key.integer;
}

}  // namespace geryon::edit
