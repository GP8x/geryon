// RTTIGccClassRecoverer's class structures: createAndApplyClassStructures,
// processDataTypes and createSimpleClassStructure (4600-4920), over the shared core's helpers.

#include <algorithm>

#include "gcc.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/program.hh"
#include "recovery.hh"

namespace geryon::analysis::classes {

namespace {
using DataType = edit::DataType;
using K = edit::DataType::Kind;
constexpr int kNone = -1;
constexpr int kUnknown = -2;

bool contains(const std::vector<ClassRef>& list, ClassRef c) { return std::ranges::find(list, c) != list.end(); }

template <class T>
T must(Result<T> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  return std::move(*r);
}

/// getNumComponents() == getNumDefinedComponents().
bool all_components_defined(const DataType& s) {
  int defined = 0;
  for (const DataType::Component& c : s.components) {
    if (c.type != nullptr && c.type->kind != K::Default) ++defined;
  }
  return s.num_components == defined;
}
}  // namespace

Recovery::TypePtr Recovery::gcc_create_simple_class_structure(RecoveredClass& c, const std::map<Address, TypePtr>* vf_pointers) {
  // createSimpleClassStructure (4782-4900).
  edit::TypeMaker& tm = maker();
  const GccState& g = *gcc_;
  TypePtr existing;
  if (c.existing_structure) existing = must_stored(*c.existing_structure);
  const TypePtr& from = existing != nullptr ? existing : c.computed_structure;
  // The last component's end: an unpacked structure's undefined bytes are components, so its whole
  // length; a packed one's, its last defined component's.
  int length = 0;
  if (from != nullptr) {
    if (from->packing < 0) {
      length = tm.length(*from);
    } else if (!from->components.empty()) {
      const DataType::Component& last = from->components.back();
      length = last.offset + last.length;
    }
  }
  TypePtr s = tm.structure(c.class_path, c.name, length);
  if (contains(g.non_inherited, &c) && vf_pointers != nullptr) {
    const Address vftable = c.vftable_addresses.at(0);
    const auto it = vf_pointers->find(vftable);
    add_data_type_to_structure(*s, 0, it != vf_pointers->end() ? it->second : nullptr, "vftablePtr");
  } else {
    const auto order = g.parent_order.find(&c);
    if (order == g.parent_order.end() || order->second.empty()) return nullptr;  // Msg.error
    const auto offsets = g.parent_offset.find(&c);
    if (offsets == g.parent_offset.end() || offsets->second.empty()) return nullptr;
    for (std::size_t i = 0; i < order->second.size(); ++i) {
      // orderToParentMap.get(i): the parent put with that order.
      ClassRef parent = nullptr;
      for (const auto& [n, p] : order->second) {
        if (n == static_cast<int>(i)) parent = p;
      }
      std::optional<std::int64_t> offset;
      for (const auto& [p, o] : offsets->second) {
        if (p == parent) offset = o;
      }
      if (parent == nullptr || !offset) return nullptr;
      const TypePtr base = class_structure_from_data_type_manager(*parent);
      if (base == nullptr) return nullptr;
      add_data_type_to_structure(*s, static_cast<int>(*offset), base, base->name);
    }
  }
  if (vf_pointers != nullptr) add_class_vftables(*s, c, *vf_pointers);
  const int offset = data_offset(c, *s);
  int data_length = kUnknown;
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
  if (data_length != kUnknown && data_length > 0) {
    if (const TypePtr data = create_class_member_data_structure(c, data_length, offset)) add_data_type_to_structure(*s, offset, data, "data");
  }
  add_vbtable_to_class_structure(c, *s, true);
  if (all_components_defined(*s)) tm.set_packing_enabled(*s, true);
  s->description = parent_string(c);
  return resolve_type(s);
}

Recovery::TypePtr Recovery::gcc_create_complete_object_structure(RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers) {
  edit::TypeMaker& tm = maker();
  const GccState& g = *gcc_;
  const std::vector<GccState::Subobject>& subobjects = g.subobjects.at(&c);
  // A base's non-virtual part: its structure below its first virtual base.
  const auto non_virtual_length = [&](RecoveredClass& base, const DataType& structure) {
    int length = tm.length(structure);
    if (const auto it = g.subobjects.find(&base); it != g.subobjects.end()) {
      for (const GccState::Subobject& s : it->second) {
        if (s.is_virtual && s.offset > 0 && s.offset < length) length = static_cast<int>(s.offset);
      }
    }
    return length;
  };
  struct Placed {
    int offset = 0;
    TypePtr structure;
    int length = 0;
    bool is_virtual = false;
  };
  std::vector<Placed> placed;
  int length = c.computed_structure != nullptr ? tm.length(*c.computed_structure) : 0;
  // The direct non-virtual bases (their own bases come with them) and every virtual base, once.
  for (const GccState::Subobject& s : subobjects) {
    check_canceled();
    if (s.base == nullptr || (!s.direct && !s.is_virtual) || s.offset < 0) continue;
    const TypePtr structure = class_structure_from_data_type_manager(*s.base);
    if (structure == nullptr) continue;
    const int part = non_virtual_length(*s.base, *structure);
    if (part <= 0) continue;
    placed.push_back({static_cast<int>(s.offset), structure, part, s.is_virtual});
    length = std::max(length, static_cast<int>(s.offset) + part);
  }
  TypePtr s = tm.structure(c.class_path, c.name, length);
  for (const Placed& p : placed) {
    check_canceled();
    if (c.class_offset_vftable(p.offset)) {
      // A polymorphic base: its members one by one, the class's vftable pointer then at its vptr.
      (void)add_individual_components_to_structure(*s, *p.structure, p.offset, p.length);
    } else {
      (void)add_data_type_to_structure(*s, p.offset, p.structure, p.structure->name);
    }
  }
  add_class_vftables(*s, c, vf_pointers);
  // The class's own members: after its vftable pointer and non-virtual bases, before its first
  // virtual base.
  int own_start = 0;
  int own_end = tm.length(*s);
  if (c.class_offset_vftable(0)) own_start = pointer_size_;
  for (const Placed& p : placed) {
    if (p.is_virtual) {
      own_end = std::min(own_end, p.offset);
    } else {
      own_start = std::max(own_start, p.offset + p.length);
    }
  }
  int data_length = 0;
  for (int index = own_start; index < own_end; ++index) {
    const std::optional<DataType::Component> at = tm.component_at(*s, index);
    const bool undefined_byte = !at ? !tm.component_containing(*s, index).has_value() : at->type->kind == K::Default;
    if (!undefined_byte) break;
    ++data_length;
  }
  if (data_length > 0) {
    if (const TypePtr data = create_class_member_data_structure(c, data_length, own_start)) add_data_type_to_structure(*s, own_start, data, "data");
  }
  if (all_components_defined(*s)) tm.set_packing_enabled(*s, true);
  s->description = parent_string(c);
  return resolve_type(s);
}

bool Recovery::gcc_library_class(const RecoveredClass& c) const {
  for (const GccTypeinfo* t : gcc_->library_order) {
    if (t->ns == c.ns) return true;
  }
  return false;
}

Recovery::TypePtr Recovery::gcc_create_library_stand_in(RecoveredClass& c) {
  edit::TypeMaker& tm = maker();
  const GccState& g = *gcc_;
  // Its size: from where it is in each child to that child's first own member; a vftable pointer
  // where a child has its vptr there.
  bool polymorphic = false;
  std::optional<int> length;
  for (const ClassRef child : c.child_classes) {
    check_canceled();
    const auto offsets = g.parent_offset.find(child);
    if (offsets == g.parent_offset.end()) continue;
    std::optional<std::int64_t> at;
    for (const auto& [parent, offset] : offsets->second) {
      if (parent == &c) at = offset;
    }
    if (!at || *at < 0) continue;
    const int base = static_cast<int>(*at);
    if (child->class_offset_vftable(base)) polymorphic = true;
    if (child->computed_structure == nullptr) continue;
    for (const DataType::Component& comp : child->computed_structure->components) {
      if (comp.type == nullptr || comp.type->kind == K::Default) continue;
      if (comp.offset < base + (polymorphic ? pointer_size_ : 1)) continue;
      const int own = comp.offset - base;
      if (!length || own < *length) length = own;
    }
  }
  const int size = std::max(length.value_or(0), polymorphic ? pointer_size_ : 1);
  TypePtr s = tm.structure(c.class_path, c.name, size);
  if (polymorphic) add_data_type_to_structure(*s, 0, must(tm.pointer(tm.builtin("ghidra.program.model.data.VoidDataType"))), "vftablePtr");
  s->description = "A stand-in for a class from a library: its vftable pointer, and its size to where its children's own members start";
  return resolve_type(s);
}

void Recovery::gcc_process_data_types(ClassRef c) {
  // processDataTypes (4682-4780): not for the special typeinfos' classes, classes with virtual
  // ancestors, children of the special ones, or diamonds.
  if (c->name.ends_with("_class_type_info")) return;
  // A class mapped by subobject (virtual bases, a base without a vptr) is laid out as its
  // complete object; Java makes no structure for one with virtual ancestors or a diamond.
  if (gcc_->subobjects.contains(c) && c->has_vftable && !c->existing_structure) {
    const std::map<Address, TypePtr> vf_pointers = create_empty_vftable_structs(*c);
    const TypePtr s = gcc_create_complete_object_structure(*c, vf_pointers);
    if (s == nullptr) return;
    add_constructors_to_class_namespace(*c, s);
    add_destructors_to_class_namespace(*c);
    create_indeterminate_labels(*c);
    fill_in_and_apply_vftable_struct_and_name_vfunctions(*c, vf_pointers);
    update_class_functions_not_using_new_class_structure(*c, s);
    return;
  }
  if (c->inherits_virtual_ancestor) return;
  if (c->has_parent_class) {
    for (ClassRef parent : c->parent_list) {
      check_canceled();
      if (parent->name.ends_with("_class_type_info")) return;
    }
  }
  if (c->diamond_shaped) return;
  // The debug information's class (DWARF's) is the class's structure, used in place as a
  // PDB's is; Java makes another in /ClassDataTypes.
  if (!c->has_vftable) {
    const TypePtr s = c->existing_structure ? must_stored(*c->existing_structure) : gcc_create_simple_class_structure(*c, nullptr);
    if (s == nullptr) throw JavaException("java.lang.NullPointerException", "no class structure for " + c->name);
    update_class_functions_not_using_new_class_structure(*c, s);
    return;
  }
  const std::map<Address, TypePtr> vf_pointers = create_empty_vftable_structs(*c);
  const TypePtr s = c->existing_structure ? use_existing_class_structure(*c, vf_pointers) : gcc_create_simple_class_structure(*c, &vf_pointers);
  if (s == nullptr) return;  // Msg.error
  add_constructors_to_class_namespace(*c, s);
  add_destructors_to_class_namespace(*c);
  create_indeterminate_labels(*c);
  fill_in_and_apply_vftable_struct_and_name_vfunctions(*c, vf_pointers);
  update_class_functions_not_using_new_class_structure(*c, s);
}

void Recovery::gcc_create_and_apply_class_structures(const std::vector<ClassRef>& classes) {
  // createAndApplyClassStructures (4600-4680): the roots first, then each class whose ancestors'
  // structures are made, up to 100 rounds; a class processed, made or not, isn't tried again.
  std::vector<ClassRef> remaining(classes);
  for (const ClassRef c : classes) {
    check_canceled();
    if (c->multiple_inheritance || c->has_parent_class) continue;
    if (gcc_library_class(*c) && !c->existing_structure) {
      // A library class's stand-in, its children's members after it (debug information's
      // class, where there is one, is used as it is).
      if (const TypePtr s = gcc_create_library_stand_in(*c)) update_class_functions_not_using_new_class_structure(*c, s);
      std::erase(remaining, c);
      continue;
    }
    if (!c->has_vftable) {
      create_class_structure_when_no_parent_or_vftable(*c);
      std::erase(remaining, c);
      continue;
    }
    gcc_process_data_types(c);
    std::erase(remaining, c);
  }
  int loops = 0;
  while (!remaining.empty()) {
    check_canceled();
    if (loops == 100) return;
    ++loops;
    for (const ClassRef c : classes) {
      check_canceled();
      if (!contains(remaining, c)) continue;
      // allAncestorDataHasBeenCreated.
      if (c->class_hierarchy.empty()) throw JavaException("java.lang.Exception", class_name(*c) + " should not have an empty class hierarchy");
      bool ready = true;
      for (std::size_t i = 1; i < c->class_hierarchy.size(); ++i) {
        if (class_structure_from_data_type_manager(*c->class_hierarchy[i]) == nullptr) ready = false;
      }
      if (!ready) continue;
      gcc_process_data_types(c);
      std::erase(remaining, c);
    }
  }
}

}  // namespace geryon::analysis::classes
