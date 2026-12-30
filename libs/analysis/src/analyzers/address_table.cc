#include "address_table.hh"

#include <algorithm>
#include <cmath>
#include <set>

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

/// checkForCollisionAtTarget: what's at the target doesn't go with being pointed to.
bool collision_at_target(listing::ListingModel& model, Address a) {
  const bool low_bit = PseudoDisassembler::has_low_bit_mode(model.program());
  const auto instruction = model.instruction_over(a);
  if (!instruction) return false;
  const auto offcut = [&](Address target) { return a != target && !(low_bit && a.space == target.space && a.offset == target.offset + 1); };
  if (offcut(*instruction)) return true;
  if (model.fall_from(*instruction)) return true;
  // In the middle of a function: only data pointers and plain jumps let it through, as a shared return.
  const program::Function* func = model.function_containing(a);
  if (func == nullptr || !offcut(func->entry)) return false;
  const auto& to = model.references().to();
  const auto sources = to.find(a);
  if (sources == to.end()) return true;
  for (const program::ReferenceTable::Source& s : sources->second) {
    const std::string type = model.ref_type_name(s.type);
    if (program::is_data_ref_type(type)) return false;
    const program::FlowTypeInfo info = program::flow_type_info(type);
    if (info.jump && !info.computed) return false;
  }
  return true;
}

std::optional<std::uint64_t> read_unsigned(listing::ListingModel& model, Address a, int size) {
  const std::vector<std::uint8_t> bytes = model.bytes(a, size);
  if (static_cast<int>(bytes.size()) != size) return std::nullopt;
  const bool big = model.program().big_endian();
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) v |= std::uint64_t{bytes[static_cast<std::size_t>(i)]} << ((big ? size - 1 - i : i) * 8);
  return v;
}

}  // namespace

bool valid_relocation_address(Manager& manager, Address target) {
  if (!manager.relocatable()) return true;
  const std::set<Address>& relocations = manager.relocations();
  return relocations.empty() || relocations.contains(target);
}

edit::TypeSpec pointer_type(const Manager& manager, int size, bool to_undefined) {
  edit::TypeSpec pointer;
  pointer.kind = edit::TypeSpec::Kind::Pointer;
  if (size != manager.program().pointer_size()) pointer.count = size;
  if (to_undefined) pointer.target = std::make_shared<const edit::TypeSpec>(edit::TypeSpec::stored(0));
  return pointer;
}

bool is_undefined(listing::ListingModel& model, Address first, Address last) {
  if (model.defined_unit(first)) return false;
  return model.defined_units(first, last).empty();
}

Result<bool> clear_all_undefined(Manager& manager, Address start, int length) {
  if (length < 1) return false;
  listing::ListingModel& model = manager.model();
  const Address last{start.space, start.offset + static_cast<std::uint64_t>(length) - 1};
  if (is_undefined(model, start, last)) return true;
  std::vector<listing::ListingModel::DefinedUnit> units;
  if (const auto holding = model.defined_unit(start); holding && holding->first != start) units.push_back(*holding);
  for (const listing::ListingModel::DefinedUnit& u : model.defined_units(start, last)) units.push_back(u);
  for (const listing::ListingModel::DefinedUnit& u : units) {
    if (u.instruction) return false;
    const program::DefinedData* data = model.defined_data_containing(u.first);
    if (data == nullptr || !program::is_undefined_type(model.types(), data->type)) return false;
  }
  auto r = manager.step("Clear Data", [&]() -> Result<void> { return manager.editor().clear_code_units(start, last, false, model); });
  if (!r) return std::unexpected(r.error());
  return true;
}

Result<void> create_pointer(Manager& manager, Address at, int size, bool to_undefined) {
  const edit::TypeSpec pointer = pointer_type(manager, size, to_undefined);
  return manager.step("Create Data", [&]() -> Result<void> { return manager.editor().create_data(at, pointer, manager.model(), true); });
}

Result<void> create_string(Manager& manager, Address at, int length, bool unicode) {
  auto type = manager.editor().builtin_type(unicode ? "unicode" : "string");
  if (!type) return std::unexpected(type.error());
  return manager.step("Create String", [&]() -> Result<void> { return manager.editor().create_data(at, *type, manager.model(), true, length); });
}

AddressTable::AddressTable(Address top, std::vector<Address> elements, std::optional<Address> top_index, int index_length, int pointer_size, int skip, bool shifted)
    : top_(top), elements_(std::move(elements)), top_index_(top_index), index_length_(index_length), pointer_size_(pointer_size), skip_(skip), shifted_(shifted) {}

int AddressTable::byte_length() const { return entries() * pointer_size_ + (top_index_ ? index_length_ : 0); }

int AddressTable::byte_length(int start, int end, bool include_index) const { return (end - start + 1) * pointer_size_ + (include_index && top_index_ ? index_length_ : 0); }

std::optional<AddressTable> AddressTable::remaining(int start) const {
  if (top_index_ || start <= 0 || start >= entries()) return std::nullopt;
  const Address top{top_.space, top_.offset + static_cast<std::uint64_t>(byte_length(0, start - 1, false))};
  return AddressTable(top, {elements_.begin() + start, elements_.end()}, std::nullopt, 0, pointer_size_, skip_, shifted_);
}

bool AddressTable::contains(Address a) const { return a.space == top_.space && a.offset >= top_.offset && a.offset - top_.offset <= static_cast<std::uint64_t>(byte_length()); }

int AddressTable::threshold_run(const program::Program& program, std::int64_t one_in) {
  double bytes = 0;
  for (const program::MemoryBlock& b : program.blocks()) {
    if (!b.start.space->is_overlay()) bytes += static_cast<double>(b.length);
  }
  const double byte_size = std::ceil(std::pow(2.0, program.pointer_size() * 8));
  if (bytes >= byte_size) return kTooManyEntries;
  const double threshold = 1.0 / static_cast<double>(one_in);
  return static_cast<int>(std::ceil(std::log(threshold) / std::log(bytes / byte_size)));
}

std::optional<AddressTable> AddressTable::get_entry(Manager& manager, Address top, bool check_existing, int minimum_size, int alignment, int skip, std::int64_t minimum_address, bool shifted_if_necessary, bool check_for_index,
                                                    bool use_relocations) {
  std::function<bool(Address)> relocation_ok;
  if (use_relocations) relocation_ok = [&manager](Address a) { return valid_relocation_address(manager, a); };
  return get_entry(manager.model(), top, check_existing, minimum_size, alignment, skip, minimum_address, shifted_if_necessary, check_for_index, relocation_ok);
}

std::optional<AddressTable> AddressTable::get_entry(listing::ListingModel& model, Address top, bool check_existing, int minimum_size, int alignment, int skip, std::int64_t minimum_address,
                                                    bool shifted_if_necessary, bool check_for_index, const std::function<bool(Address)>& relocation_ok) {
  const program::Program& p = model.program();
  const int shift = shifted_if_necessary ? p.pointer_shift() : 0;
  const bool shifted = shift != 0;
  const int language_alignment = model.instruction_reader().alignment();
  if (alignment < 1 && language_alignment != 1) alignment = language_alignment;
  if (alignment < 1 || alignment > 8) alignment = 1;
  const auto align = static_cast<std::uint64_t>(alignment);
  if (top.offset % align != 0) return std::nullopt;
  // Memory.getRangeContaining: blocks that touch run together.
  const program::MemoryBlock* block = p.block_at(top);
  if (block == nullptr) return std::nullopt;
  Address range_end = block->end();
  while (const program::MemoryBlock* next = range_end.offset == range_end.space->max_offset() ? nullptr : p.block_at(Address{range_end.space, range_end.offset + 1})) range_end = next->end();
  std::vector<Address> elements;
  std::set<Address> entries;
  AddressSet pointers;
  int count = 0;
  Address current = top;
  const int size = p.pointer_size();
  const auto step = static_cast<std::uint64_t>(size + skip);
  while (current <= range_end) {
    std::uint64_t value = 0;
    if (size == 3 || size == 4) {
      const auto v = read_unsigned(model, current, 4);
      if (!v) break;
      value = size == 4 && shifted ? (*v << shift) & 0xffffffff : *v;
    } else if (size == 8) {
      const auto v = read_unsigned(model, current, 8);
      if (!v) break;
      value = *v;
    }
    const Address test{current.space, value};
    if (current.space->bits < 64 && value > current.space->max_offset()) break;
    const auto signed_value = static_cast<std::int64_t>(value);
    if (signed_value > 0 && signed_value < minimum_address) break;  // too low in memory
    if (value == 0) break;
    if (test.offset % align != 0) break;
    if (p.block_at(test) == nullptr) break;
    if (relocation_ok && !relocation_ok(current)) break;
    // A reference in the middle stops it.
    if (count > 1 && model.reference_count(current) > 0) break;
    if (check_existing && collision_at_target(model, test)) break;
    elements.push_back(test);
    entries.insert(current);
    pointers.add(current, Address{current.space, current.offset + static_cast<std::uint64_t>(size) - 1});
    if (current.offset + step < current.offset) break;
    current.offset += step;
    ++count;
  }
  if (count < minimum_size) return std::nullopt;
  // Any reference breaks the table.
  const auto& to = model.references().to();
  const auto next_ref = top.offset == top.space->max_offset() ? to.end() : to.lower_bound(Address{top.space, top.offset + 1});
  Address end{top.space, top.offset + static_cast<std::uint64_t>(count) * step};
  if (next_ref != to.end() && next_ref->first < end) count = static_cast<int>((next_ref->first.offset - top.offset) / step);
  if (count < minimum_size) return std::nullopt;
  if (check_existing) {
    if (const auto holding = model.defined_unit(top)) {
      if (holding->first != top || holding->instruction) return std::nullopt;
    }
    end = {top.space, top.offset + static_cast<std::uint64_t>(count) * step};
    if (const auto next = model.next_instruction(top); next && *next < end) count = static_cast<int>((next->offset - top.offset) / step);
    if (count < minimum_size) return std::nullopt;
    // Defined data that isn't already a pointer, out of step with the table's.
    const Address last{top.space, top.offset + static_cast<std::uint64_t>(count) * step - 1};
    const auto& data = model.defined_data();
    for (auto it = data.lower_bound(top); it != data.end() && it->first <= last; ++it) {
      const program::DefinedData& d = it->second;
      if (entries.contains(d.address) && program::is_pointer(model.types(), d.type)) continue;
      if (program::is_undefined_type(model.types(), d.type)) continue;
      if (pointers.intersects(d.address, Address{d.address.space, d.address.offset + static_cast<std::uint64_t>(d.length) - 1})) {
        count = static_cast<int>((d.address.offset - top.offset) / step);
        break;
      }
    }
  }
  if (count < minimum_size) return std::nullopt;
  current = {top.space, top.offset + static_cast<std::uint64_t>(count) * step};
  elements.resize(static_cast<std::size_t>(count));
  if (check_for_index && count < 128) {
    const Address top_index = current;
    std::int64_t max_size = 100000;
    for (const Address& element : elements) {
      auto length = static_cast<std::int64_t>(element.offset - top_index.offset);
      if (length < 0) {
        const program::MemoryBlock* in = p.block_at(top_index);
        length = in == nullptr ? 0 : static_cast<std::int64_t>(in->end().offset - top_index.offset);
      }
      max_size = std::min(max_size, length);
    }
    int index_bytes = 0, zero_bytes = 0;
    bool is_index = max_size != 0;
    while (is_index && index_bytes < max_size) {
      const std::vector<std::uint8_t> byte = model.bytes(current, 1);
      if (byte.empty()) break;
      const auto b = static_cast<std::int8_t>(byte[0]);
      if (b >= 0 && b < count) {
        ++index_bytes;
        if (b == 0) ++zero_bytes;
      } else {
        is_index = false;
      }
      ++current.offset;
    }
    if (index_bytes >= count && zero_bytes < index_bytes && zero_bytes < 100) return AddressTable(top, std::move(elements), top_index, index_bytes, size, skip, shifted);
  }
  return AddressTable(top, std::move(elements), std::nullopt, 0, size, skip, shifted);
}

Result<void> AddressTable::create_index(Manager& manager) {
  if (!top_index_) return {};
  auto byte = manager.editor().builtin_type("byte");
  if (!byte) return std::unexpected(byte.error());
  const edit::TypeSpec array = edit::TypeSpec::array(*byte, index_length_);
  (void)manager.step("Create Data", [&]() -> Result<void> { return manager.editor().create_data(*top_index_, array, manager.model()); });
  return {};
}

Result<void> AddressTable::set_labels(Manager& manager, Address at, int offset) {
  listing::ListingModel& model = manager.model();
  const auto label = [&](Address where, const char* prefix, std::string_view keep) -> Result<void> {
    const std::string name = prefix + program::ghidra_address_string({top_.space, top_.offset + static_cast<std::uint64_t>(offset * pointer_size_)});
    const int source = model.symbols().analysis_source;
    const program::Symbol* symbol = model.primary_symbol(where);
    return manager.step("Create Label", [&]() -> Result<void> {
      if (symbol == nullptr) {
        (void)manager.editor().create_label(where, name, 0, source);
      } else if (symbol->stored_name.starts_with(keep)) {
        (void)manager.editor().rename_symbol(symbol->id, name, source);
      }
      return {};
    });
  };
  if (auto r = label(at, "AddrTable", "AddrTable"); !r) return r;
  if (top_index_) {
    if (auto r = label(*top_index_, "IndexToAddrTable", "Index"); !r) return r;
  }
  return {};
}

Result<bool> AddressTable::make_table(Manager& manager, int start, int end, bool create_table_index, bool auto_label) {
  listing::ListingModel& model = manager.model();
  if (end > entries() - 1) end = entries() - 1;
  if (end < start) end = start;
  const int count = end - start + 1;
  const Address first{top_.space, top_.offset + static_cast<std::uint64_t>(start * pointer_size_)};
  int total = count * pointer_size_ + skip_;
  if (create_table_index) total += index_length_;
  const Address last{first.space, first.offset + static_cast<std::uint64_t>(total) - 1};
  // The type's there from here on, table or not.
  auto typed = manager.step("Create Data", [&]() -> Result<void> {
    auto id = manager.editor().resolve_type(pointer_type(manager, pointer_size_, true));
    if (!id) return std::unexpected(id.error());
    return {};
  });
  if (!typed) return std::unexpected(typed.error());
  // Nothing in the way of the table or the index.
  if (!is_undefined(model, first, last)) {
    for (int k = 0; k < total; ++k) {
      const Address a{first.space, first.offset + static_cast<std::uint64_t>(k)};
      if (model.instruction_over(a) || manager.program().block_at(a) == nullptr) return false;
      const program::DefinedData* data = model.defined_data_containing(a);
      if (data != nullptr && !program::is_pointer(model.types(), data->type) && !program::is_undefined_type(model.types(), data->type)) return false;
    }
  }
  Address at = first;
  for (int j = 0; j < count; ++j) {
    // DataUtilities.createData, over what's undefined.
    auto cleared = clear_all_undefined(manager, at, pointer_size_);
    if (!cleared) return std::unexpected(cleared.error());
    if (*cleared) {
      if (auto r = create_pointer(manager, at, pointer_size_, true); !r) manager.log("Create Data", r.error().message);
    }
    at.offset += static_cast<std::uint64_t>(pointer_size_ + skip_);
  }
  if (create_table_index) {
    if (auto r = create_index(manager); !r) return std::unexpected(r.error());
  }
  if (auto_label) {
    if (auto r = set_labels(manager, first, start); !r) return std::unexpected(r.error());
  }
  return true;
}

bool AddressTable::is_function_table(Manager& manager, int offset) {
  listing::ListingModel& model = manager.model();
  PseudoDisassembler pseudo(model);
  const AddressSet execute = execute_set(model.program());
  std::size_t good = 0;
  for (std::size_t j = static_cast<std::size_t>(offset); j < elements_.size(); ++j) {
    const Address test = elements_[j];
    if (!execute.empty() && !execute.contains(test)) return false;
    if (pseudo.is_valid_code(test)) ++good;
    if (contains(test)) ++good;
  }
  return good == elements_.size() - static_cast<std::size_t>(offset);
}

std::vector<Address> AddressTable::function_entries(Manager& manager, int offset) {
  listing::ListingModel& model = manager.model();
  PseudoDisassembler pseudo(model);
  const AddressSet execute = execute_set(model.program());
  std::vector<Address> out;
  for (std::size_t j = static_cast<std::size_t>(offset); j < elements_.size(); ++j) {
    const Address test = elements_[j];
    if (!execute.empty() && !execute.contains(test)) continue;
    if (const auto instruction = model.instruction_over(test)) {
      if (*instruction == test) out.push_back(test);
      continue;
    }
    if (model.defined_data_containing(test) != nullptr) continue;
    if (pseudo.is_valid_code(test)) out.push_back(test);
  }
  return out;
}

Result<bool> AddressTable::disassemble(Manager& manager, Address) {
  listing::ListingModel& model = manager.model();
  bool got = false;
  for (const Address& target : elements_) {
    if (model.defined_unit(target) || manager.program().block_at(target) == nullptr) continue;
    AddressSet start;
    start.add(target);
    auto made = analysis::disassemble(manager, start, {});
    if (!made) return std::unexpected(made.error());
    manager.code_defined(*made);
    got = got || !made->empty();
  }
  return got;
}

}  // namespace geryon::analysis
