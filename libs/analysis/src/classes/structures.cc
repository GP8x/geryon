// RTTIWindowsClassRecoverer.createAndApplyClassStructures and what it calls: each
// class's structure in /ClassDataTypes, its base classes laid in where RTTI puts them, its vftable
// and vbtable pointers, and its members as <Class>_data, resolved into the program as Java resolves
// them (DataTypeManager.addDataType with the DEFAULT handler).

#include <algorithm>
#include <cstdio>

#include "classes/recovery.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

using edit::DataType;
using K = edit::DataType::Kind;

constexpr std::string_view kBaseClassArrayLabel = "RTTI_Base_Class_Array";
constexpr int kNone = -1;

void must(Result<void> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
}
template <class T>
T must(Result<T> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  return std::move(*r);
}

/// getNumComponents() == getNumDefinedComponents(): an unpacked structure's undefined bytes are
/// components too.
[[nodiscard]] bool all_components_defined(const DataType& s) {
  int defined = 0;
  for (const DataType::Component& c : s.components) {
    if (c.type != nullptr && c.type->kind != K::Default) ++defined;
  }
  return s.num_components == defined;
}

}  // namespace

int Recovery::add_alignment(int length) const {
  const int mod = length % pointer_size_;
  return mod != 0 ? length + (pointer_size_ - mod) : length;
}

Recovery::TypePtr Recovery::resolve_type(const TypePtr& type) {
  TypePtr out;
  auto r = write("Add Data Type", [&]() -> Result<void> {
    auto resolved = maker().resolve(type, edit::ConflictHandler::Default);
    if (!resolved) return std::unexpected(resolved.error());
    out = *resolved;
    return {};
  });
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  return out;
}

Recovery::TypePtr Recovery::class_structure_from_data_type_manager(const RecoveredClass& c) {
  // A PDB's structure is the class's.
  if (c.existing_structure) {
    auto stored = maker().stored(*c.existing_structure);
    return stored ? *stored : nullptr;
  }
  // dataTypeManager.getDataType(classPath, name), a structure.
  std::string path;
  for (const std::string& e : c.class_path) path += "/" + e;
  path += "/" + c.name;
  const program::DataTypeRecord* t = m_.model().types().listed_named(path);
  if (t == nullptr || t->kind != program::TypeKind::Composite || t->is_union) return nullptr;
  auto stored = maker().stored(t->id);
  return stored ? *stored : nullptr;
}

std::optional<Address> Recovery::base_class_array(const RecoveredClass& c) {
  std::vector<const program::Symbol*> arrays;
  for (const program::Symbol* s : symbols_named_in(std::string(kBaseClassArrayLabel), c.ns, false)) {
    if (std::ranges::none_of(arrays, [&](const program::Symbol* a) { return a->address == s->address; })) arrays.push_back(s);
  }
  if (arrays.size() != 1) return std::nullopt;
  const program::DefinedData* d = defined_data_at(arrays[0]->address);
  const program::DataTypeManager& types = m_.model().types();
  const program::DataTypeRecord* t = d == nullptr ? nullptr : types.find(types.typedef_base(d->type));
  if (t == nullptr || t->kind != program::TypeKind::Array) return std::nullopt;
  return arrays[0]->address;
}

std::vector<Address> Recovery::base_class_descriptors(Address array) {
  // Each element's getReferencedAddress(pointer, true): an image base offset on 64 bits.
  std::vector<Address> out;
  const program::DefinedData* d = defined_data_at(array);
  const program::DataTypeManager& types = m_.model().types();
  const program::DataTypeRecord* t = d == nullptr ? nullptr : types.find(types.typedef_base(d->type));
  if (t == nullptr) return out;
  const int element = std::max(types.length(t->target), t->length > 0 ? t->length : 1);
  for (int i = 0; i < t->count; ++i) {
    const Address pointer{array.space, array.offset + static_cast<std::uint64_t>(i * element)};
    if (pointer.space->bits == 64) {
      const std::optional<std::int32_t> rva = read_int(pointer);
      if (!rva || *rva == 0) {
        out.push_back(Address{});
        continue;
      }
      out.push_back({pointer.space, m_.program().image_base().offset + static_cast<std::uint32_t>(*rva)});
    } else {
      out.push_back(referenced_address(pointer).value_or(Address{}));
    }
  }
  return out;
}

ClassRef Recovery::class_from_base_class_descriptor(Address descriptor) {
  const program::Symbol* primary = m_.model().primary_symbol(descriptor);
  if (primary == nullptr) return nullptr;
  const std::int64_t ns = parent_namespace(*primary);
  if (ns == 0) return nullptr;
  return class_of(ns);
}

std::optional<std::vector<std::pair<ClassRef, int>>> Recovery::base_class_offset_map(const RecoveredClass& c) {
  std::vector<std::pair<ClassRef, int>> out;
  const std::optional<Address> array = base_class_array(c);
  if (!array) throw JavaException("java.lang.NullPointerException", "no base class array for " + c.name);
  for (const Address descriptor : base_class_descriptors(*array)) {
    check_canceled();
    if (descriptor.space == nullptr) continue;
    const ClassRef base = class_from_base_class_descriptor(descriptor);
    if (base == nullptr) continue;
    if (std::ranges::find(c.parent_list, base) == c.parent_list.end()) continue;
    const std::int32_t mdisp = read_int({descriptor.space, descriptor.offset + 8}).value_or(0);
    const std::int32_t pdisp = read_int({descriptor.space, descriptor.offset + 12}).value_or(0);
    const std::int32_t vdisp = read_int({descriptor.space, descriptor.offset + 16}).value_or(0);
    int offset = 0;
    if (pdisp == -1) {
      offset = mdisp;
    } else {
      if (!c.vbtable_address) return std::nullopt;
      offset = read_int({c.vbtable_address->space, c.vbtable_address->offset + static_cast<std::uint64_t>(static_cast<std::int64_t>(vdisp))}).value_or(0) + pdisp;
    }
    // HashMap.put: a later one for the same class replaces the earlier.
    bool found = false;
    for (auto& [k, v] : out) {
      if (k == base) {
        v = offset;
        found = true;
      }
    }
    if (!found) out.emplace_back(base, offset);
  }
  return out;
}

std::optional<int> Recovery::single_virtual_parent_offset(const RecoveredClass& c) {
  std::vector<ClassRef> virtual_parents;
  for (const auto& [parent, is_virtual] : c.parent_to_base_type.entries()) {
    if (is_virtual) virtual_parents.push_back(parent);
  }
  if (virtual_parents.size() != 1) return kNone;
  const auto map = base_class_offset_map(c);
  if (!map) return std::nullopt;
  for (const auto& [k, v] : *map) {
    if (k == virtual_parents[0]) return v;
  }
  return std::nullopt;
}

bool Recovery::can_add(DataType& s, int offset, int length, bool growth_allowed) {
  if (s.packing >= 0) throw JavaException("java.lang.IllegalArgumentException", "Packed structures are not supported by this method");
  edit::TypeMaker& tm = maker();
  const std::optional<DataType::Component> containing = tm.component_containing(s, offset);
  if (!containing) {
    // Past the end, or (in an unpacked structure) an undefined byte: getComponentContaining gives
    // the undefined filler, which is DEFAULT at that offset.
    if (offset >= tm.length(s) || s.empty) return growth_allowed;
    if (!growth_allowed && tm.length(s) < offset + length) return false;
    if (length > 1) {
      // getDefinedComponentAtOrAfterOffset(offset + 1).
      std::optional<int> next;
      for (const DataType::Component& c : s.components) {
        if (c.type != nullptr && c.type->kind != K::Default && c.offset >= offset + 1 && (!next || c.offset < *next)) next = c.offset;
      }
      if (!next) return true;
      return *next - offset >= length;
    }
    return true;
  }
  if (!growth_allowed && tm.length(s) < offset + length) return false;
  if (containing->offset != offset) return false;
  if (containing->type != nullptr && containing->type->kind != K::Default) return false;
  if (length > 1) {
    std::optional<int> next;
    for (const DataType::Component& c : s.components) {
      if (c.type != nullptr && c.type->kind != K::Default && c.offset >= offset + 1 && (!next || c.offset < *next)) next = c.offset;
    }
    if (!next) return true;
    return *next - offset >= length;
  }
  return true;
}

bool Recovery::add_data_type_to_structure(DataType& s, int offset, const TypePtr& type, const std::string& name) {
  edit::TypeMaker& tm = maker();
  const int length = tm.length(*type);
  if (!can_add(s, offset, length, true)) return false;
  if (s.empty || offset >= tm.length(s)) {
    must(tm.insert_at_offset(s, offset, type, -1, name, std::nullopt));
  } else {
    const int room = tm.length(s) - (offset + length);
    if (room < 0) must(tm.grow(s, -room));
    (void)must(tm.replace_at_offset(s, offset, type, -1, name, std::nullopt));
  }
  return true;
}

bool Recovery::add_individual_components_to_structure(DataType& s, const DataType& add, int offset, int length) {
  if (!can_add(s, offset, length, false)) return false;
  for (const DataType::Component& c : add.components) {
    check_canceled();
    if (c.type == nullptr || c.type->kind == K::Default) continue;  // getDefinedComponents
    if (c.offset + c.length > length) break;
    (void)must(maker().replace_at_offset(s, offset + c.offset, c.type, -1, c.name, c.comment));
  }
  return true;
}

void Recovery::add_vbtable_to_class_structure(RecoveredClass& c, DataType& s, bool overwrite) {
  if (c.vbtable_structure == nullptr) return;
  const int offset = c.vbtable_offset;
  // dataTypeManager.getPointer(vbtableStructure): a pointer to the (unresolved) vbtable structure.
  const TypePtr pointer = must(maker().pointer(c.vbtable_structure));
  const bool added = add_data_type_to_structure(s, offset, pointer, "vbtablePtr");
  if (!added && overwrite && maker().length(s) >= offset + maker().length(*pointer)) {
    (void)must(maker().replace_at_offset(s, offset, pointer, maker().length(*pointer), std::string("vbtablePtr"), std::string()));
  }
}

int Recovery::data_offset(const RecoveredClass& c, DataType& s) {
  edit::TypeMaker& tm = maker();
  // getEndOfInternalDataOffset: with a virtual parent's structure, the first gap between the
  // defined components.
  int end_of_internal = kNone;
  bool virtual_parent_structure = false;
  for (const auto& [parent, is_virtual] : c.parent_to_base_type.entries()) {
    if (is_virtual && class_structure_from_data_type_manager(*parent) != nullptr) virtual_parent_structure = true;
  }
  if (virtual_parent_structure) {
    std::vector<std::pair<int, int>> defined;
    for (const DataType::Component& comp : s.components) {
      if (comp.type != nullptr && comp.type->kind != K::Default) defined.emplace_back(comp.offset, comp.length);
    }
    std::ranges::sort(defined);
    if (!defined.empty()) {
      int next = defined[0].first + defined[0].second;
      for (std::size_t i = 1; i < defined.size(); ++i) {
        if (defined[i].first != next) {
          end_of_internal = defined[i].first;
          break;
        }
        next = defined[i].first + defined[i].second;
      }
    }
  }
  const int end = end_of_internal == kNone ? tm.length(s) : end_of_internal;
  // getNumberOfUndefinedsBeforeOffset.
  if (s.num_components == 0 && s.components.empty() && s.empty) return kNone;
  int undefineds = 0;
  for (int index = end - 1; index >= 0; --index) {
    const std::optional<DataType::Component> at = tm.component_at(s, index);
    const bool undefined_byte = !at ? !tm.component_containing(s, index).has_value() : at->type->kind == K::Default;
    if (!undefined_byte) break;
    ++undefineds;
  }
  return end - undefineds;
}

Recovery::TypePtr Recovery::create_class_member_data_structure(RecoveredClass& c, int length, int offset) {
  edit::TypeMaker& tm = maker();
  TypePtr data = tm.structure(c.class_path, c.name + "_data", length);
  const TypePtr& computed = c.computed_structure;
  if (computed == nullptr || tm.length(*computed) == 0) return resolve_type(data);
  for (const DataType::Component& comp : computed->components) {
    check_canceled();
    if (comp.type == nullptr || comp.type->kind == K::Default) continue;
    const int at = comp.offset - offset;
    if (at < 0 || at >= length) continue;
    const TypePtr type = comp.type->kind == K::Default ? tm.builtin("Undefined1DataType") : comp.type;
    std::string name;
    std::optional<std::string> comment;
    if (!comp.name) {
      char hex[32];
      std::snprintf(hex, sizeof hex, "%x", static_cast<unsigned>(at));
      name = std::string("offset_0x") + hex;
    } else {
      name = *comp.name;
      comment = comp.comment;
    }
    (void)must(tm.replace_at_offset(*data, at, type, tm.length(*type), name, comment));
  }
  // getNumComponents() == getNumDefinedComponents(): no undefined filler left.
  if (all_components_defined(*data)) tm.set_default_packing(*data);
  return resolve_type(data);
}

void Recovery::add_class_vftables(DataType& s, RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers) {
  edit::TypeMaker& tm = maker();
  std::vector<int> added;
  for (const auto& [offset, _] : c.class_offset_to_vftable) added.push_back(offset);
  if (added.empty()) return;
  for (const int offset : java_int_order(added)) {
    check_canceled();
    const std::optional<Address> vftable = c.class_offset_vftable(offset);
    const auto it = vftable ? vf_pointers.find(*vftable) : vf_pointers.end();
    if (it == vf_pointers.end() || it->second == nullptr) continue;
    const TypePtr& pointer = it->second;
    const int length = tm.length(*pointer);
    for (int guard = 0; guard < 1024; ++guard) {
      check_canceled();
      if (add_data_type_to_structure(s, offset, pointer, "vftablePtr")) break;
      const std::optional<DataType::Component> at = tm.component_at(s, offset);
      bool enough = true;  // hasEnoughUndefinedsOfAnyLengthAtOffset
      for (int o = offset; o < offset + length;) {
        const std::optional<DataType::Component> comp = tm.component_containing(s, o);
        if (!comp) {
          ++o;
          continue;
        }
        if (!(comp->type->kind == K::Default || (comp->type->kind == K::BuiltIn && comp->type->builtin != nullptr &&
                                                  std::string_view(comp->type->builtin->class_name).find(".Undefined") != std::string_view::npos))) {
          enough = false;
          break;
        }
        o = comp->offset + comp->length;
      }
      if (offset < 0 || length <= 0 || tm.length(s) < offset + length) enough = false;
      if (at && at->type->kind != K::Structure && (at->length >= length || enough)) {
        // clearLengthAtOffset, then the pointer.
        for (int o = offset; o < offset + length;) {
          const std::optional<DataType::Component> comp = tm.component_containing(s, o);
          if (!comp) {
            ++o;
            continue;
          }
          const int next = comp->offset + comp->length;
          must(tm.clear_component(s, comp->ordinal));
          o = next;
        }
        (void)must(tm.replace_at_offset(s, offset, pointer, length, std::string("vftablePtr"), std::string()));
        break;
      }
      // Break what's in the way apart: an embedded structure into its components, anything else cleared.
      std::optional<DataType::Component> current = tm.component_containing(s, offset);
      if (!current) break;
      int current_offset = current->offset;
      const int end = offset + length;
      while (current && current_offset < end) {
        const int next = current->offset + current->length;
        if (current->type->kind == K::Structure) {
          const DataType inner = *current->type;
          if (inner.components.empty()) {
            must(tm.clear_component(s, current->ordinal));
          } else {
            for (const DataType::Component& ic : inner.components) {
              (void)must(tm.replace_at_offset(s, current_offset + ic.offset, ic.type, ic.length, ic.name, std::string()));
            }
          }
        } else {
          must(tm.clear_component(s, current->ordinal));
        }
        current_offset = next;
        current = tm.component_at(s, current_offset);
      }
    }
  }
}

std::string Recovery::parent_string(const RecoveredClass& c) const {
  std::string out = c.name;
  if (c.has_parent_class) {
    for (const ClassRef parent : c.parent_list) {
      const bool* v = c.parent_to_base_type.get(parent);
      out += (v != nullptr && *v) ? " : virtual " + parent->name : " : " + parent->name;
    }
  }
  return "class " + out;
}

std::map<Address, Recovery::TypePtr> Recovery::create_empty_vftable_structs(RecoveredClass& c) {
  std::map<Address, TypePtr> out;
  const std::size_t count = c.order_to_vftable.size();
  for (std::size_t index = 0; index < count; ++index) {
    check_canceled();
    std::optional<Address> vftable;
    for (const auto& [o, a] : c.order_to_vftable) {
      if (o == static_cast<int>(index)) vftable = a;
    }
    std::string name;
    if (count == 1) {
      name = c.name + "_vftable";
    } else {
      const ClassRef* base = vftable ? c.vftable_to_base_class.get(*vftable) : nullptr;
      // A class laid out by subobject (Itanium) has one vftable of its own, the others its bases';
      // Java numbers a vftable without a base.
      const bool own = base == nullptr && gcc_->subobjects.contains(&c);
      name = own ? c.name + "_vftable" : base == nullptr ? c.name + "_vftable" + std::to_string(index) : c.name + "_vftable_for_" + (*base)->name;
    }
    TypePtr s = maker().structure(c.class_path, name, 0);
    maker().set_default_packing(*s);
    const TypePtr resolved = resolve_type(s);
    if (vftable) out[*vftable] = must(maker().pointer(resolved));
  }
  return out;
}

Recovery::TypePtr Recovery::create_class_structure_using_rtti(RecoveredClass& c, const std::map<Address, TypePtr>* vf_pointers) {
  edit::TypeMaker& tm = maker();
  const TypePtr& computed = c.computed_structure;
  const int length = computed != nullptr ? add_alignment(tm.length(*computed)) : 0;
  TypePtr s = tm.structure(c.class_path, c.name, length);
  const std::optional<Address> array = base_class_array(c);
  if (!array) {
    if (computed != nullptr) must(tm.replace_with(*s, *computed));
    return resolve_type(s);
  }
  if (c.class_hierarchy_map.size() > 1 && c.multiple_virtual_inheritance) add_vbtable_to_class_structure(c, *s, false);
  const std::vector<Address> descriptors = base_class_descriptors(*array);
  for (std::size_t i = 0; i < descriptors.size(); ++i) {
    check_canceled();
    const Address descriptor = descriptors[i];
    if (descriptor.space == nullptr) continue;
    const ClassRef base = class_from_base_class_descriptor(descriptor);
    if (i > 0 && base == nullptr) continue;
    const std::int32_t mdisp = read_int({descriptor.space, descriptor.offset + 8}).value_or(0);
    const std::int32_t pdisp = read_int({descriptor.space, descriptor.offset + 12}).value_or(0);
    const std::int32_t vdisp = read_int({descriptor.space, descriptor.offset + 16}).value_or(0);
    if (pdisp == -1 && i == 0) continue;
    if (base == nullptr) throw JavaException("java.lang.NullPointerException", "no base class");
    const TypePtr base_structure = class_structure_from_data_type_manager(*base);
    if (base_structure == nullptr) continue;
    if (c.multiple_inheritance && std::ranges::find(c.parent_list, base) == c.parent_list.end()) continue;
    if (pdisp == -1) {
      const int offset = mdisp;
      if (c.single_inheritance && c.vftable_addresses.size() > 1 && c.inherits_virtual_ancestor) {
        const std::optional<int> virtual_offset = single_virtual_parent_offset(*base);
        int data_length = tm.length(*base_structure);
        if (virtual_offset && *virtual_offset != kNone) data_length = tm.length(*base_structure) - (tm.length(*base_structure) - *virtual_offset);
        add_individual_components_to_structure(*s, *base_structure, offset, data_length);
        continue;
      }
      add_data_type_to_structure(*s, offset, base_structure, base_structure->name);
    } else {
      if (!c.vbtable_address) continue;
      const std::int32_t at = read_int({c.vbtable_address->space, c.vbtable_address->offset + static_cast<std::uint64_t>(static_cast<std::int64_t>(vdisp))}).value_or(0);
      add_data_type_to_structure(*s, at + pdisp, base_structure, base_structure->name);
    }
  }
  if (vf_pointers != nullptr && !c.class_offset_to_vftable.empty()) {
    std::vector<std::pair<int, Address>> sorted = c.class_offset_to_vftable;
    std::ranges::sort(sorted, {}, &std::pair<int, Address>::first);
    const auto it = vf_pointers->find(sorted[0].second);
    if (it != vf_pointers->end() && it->second != nullptr) add_data_type_to_structure(*s, sorted[0].first, it->second, "vftablePtr");
  }
  if (c.single_inheritance && c.inherits_virtual_ancestor) add_vbtable_to_class_structure(c, *s, false);
  const int offset = data_offset(c, *s);
  int data_length = -2;
  if (offset != kNone) {
    // getNumberOfUndefinedsStartingAtOffset.
    data_length = 0;
    for (int index = offset; index < tm.length(*s); ++index) {
      const std::optional<DataType::Component> at = tm.component_at(*s, index);
      const bool undefined_byte = !at ? !tm.component_containing(*s, index).has_value() : at->type->kind == K::Default;
      if (!undefined_byte) break;
      ++data_length;
    }
  }
  if (data_length != -2 && data_length > 0) {
    if (const TypePtr data = create_class_member_data_structure(c, data_length, offset)) add_data_type_to_structure(*s, offset, data, c.name + "_data");
  }
  if (vf_pointers != nullptr) add_class_vftables(*s, c, *vf_pointers);
  add_vbtable_to_class_structure(c, *s, true);
  if (all_components_defined(*s)) tm.set_default_packing(*s);
  s->description = parent_string(c);
  return resolve_type(s);
}

void Recovery::create_class_structure_when_no_parent_or_vftable(RecoveredClass& c) {
  // A PDB's structure is the class's as it is.
  if (c.existing_structure) return;
  // Without one, a structure of the pointer's size, so it lines up inside a child's.
  TypePtr s = maker().structure(c.class_path, c.name, pointer_size_);
  s->description = parent_string(c);
  (void)resolve_type(s);
}

void Recovery::process_data_types(ClassRef c) {
  if (!c->has_vftable) {
    // No vftable: no member functions are known, so only the structure and `this` where it's used.
    const TypePtr s = c->existing_structure ? must_stored(*c->existing_structure) : create_class_structure_using_rtti(*c, nullptr);
    if (s != nullptr) update_class_functions_not_using_new_class_structure(*c, s);
    return;
  }
  const std::map<Address, TypePtr> vf_pointers = create_empty_vftable_structs(*c);
  const TypePtr s = c->existing_structure ? use_existing_class_structure(*c, vf_pointers) : create_class_structure_using_rtti(*c, &vf_pointers);
  apply_vbtable_structure(*c);
  add_constructors_to_class_namespace(*c, s);
  add_destructors_to_class_namespace(*c);
  add_vbase_destructors_to_class_namespace(*c);
  if (!has_debug_symbols()) {
    add_non_this_destructors_to_class_namespace(*c);
    add_vbtable_to_class_namespace(*c);
    create_inlined_constructor_comments(c);
    create_inlined_destructor_comments(c);
    create_indeterminate_inline_comments(c);
  }
  create_indeterminate_labels(*c);
  // After the class structure is in the manager, so the vfunctions put in the class namespace
  // don't get empty classes made in the wrong place.
  fill_in_and_apply_vftable_struct_and_name_vfunctions(*c, vf_pointers);
  if (s != nullptr) update_class_functions_not_using_new_class_structure(*c, s);
}

void Recovery::create_and_apply_class_structures(const std::vector<ClassRef>& classes) {
  std::vector<ClassRef> processed;
  for (const ClassRef c : classes) {
    check_canceled();
    if (c->multiple_inheritance || c->has_parent_class) continue;
    if (!c->has_vftable) {
      create_class_structure_when_no_parent_or_vftable(*c);
      processed.push_back(c);
      continue;
    }
    process_data_types(c);
    processed.push_back(c);
  }
  for (int loops = 0; processed.size() < classes.size() && loops < 100; ++loops) {
    check_canceled();
    for (const ClassRef c : classes) {
      check_canceled();
      if (std::ranges::find(processed, c) != processed.end()) continue;
      // allAncestorDataHasBeenCreated: every ancestor's structure made already.
      if (c->class_hierarchy.empty()) throw JavaException("java.lang.Exception", class_name(*c) + " should not have an empty class hierarchy");
      bool ready = true;
      for (std::size_t i = 1; i < c->class_hierarchy.size(); ++i) {
        if (class_structure_from_data_type_manager(*c->class_hierarchy[i]) == nullptr) ready = false;
      }
      if (!ready) continue;
      process_data_types(c);
      processed.push_back(c);
    }
  }
}

}  // namespace geryon::analysis::classes
