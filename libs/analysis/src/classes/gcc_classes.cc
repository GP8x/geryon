// RTTIGccClassRecoverer's classes: a class for each typeinfo, its parents and
// inheritance flags (createClassesFromTypeinfos 4160-4222, updateClassesWithParentsAndFlags
// 649-711, 3674-3820), its vftables (updateClassWithVfunctions 4224-4314), the hierarchy lists
// (4322-4410), and the run (createRecoveredClasses 152-233).

#include <algorithm>
#include <cstdio>

#include "gcc.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "recovery.hh"

namespace geryon::analysis::classes {

namespace {
constexpr std::string_view kClassDataFolder = "ClassDataTypes";

bool contains(const std::vector<ClassRef>& list, ClassRef c) { return std::ranges::find(list, c) != list.end(); }
}  // namespace

void Recovery::update_class_with_vftable(const program::Symbol& vftable_symbol, bool allow_null, bool allow_default_refs_in_middle) {
  // RecoveredClassHelper.updateClassWithVftable (2850-2895): the class is the vftable symbol's
  // namespace's, whatever was passed.
  const Address vftable = m_.model().symbols().record_address(vftable_symbol);
  const std::int64_t ns = parent_namespace(vftable_symbol);
  auto vfunctions = functions_from_vftable(vftable, allow_null, allow_default_refs_in_middle);
  if (!vfunctions) return;
  ClassRef c = class_of(ns);
  if (c == nullptr) c = create_new_class(ns, true);
  c->add_vftable_address(vftable);
  c->add_vftable_vfunctions_mapping(vftable, std::move(*vfunctions));
  if (!vftable_to_class_.contains(vftable)) vftable_to_class_.put(vftable, c);
  const std::vector<Address> refs = references_to(vftable);
  for (const Address r : refs) vftable_ref_to_vftable_.put(r, vftable);
  AddressHashMap<Address> ref_to_function;
  for (const Address r : refs) {
    check_canceled();
    if (const std::optional<Address> f = function_containing(r)) ref_to_function.put(r, *f);
  }
  const std::vector<Address> keys = ref_to_function.keys();
  std::vector<Address> possible;
  for (const Address r : keys) RecoveredClass::add_unique(possible, *ref_to_function.get(r));
  for (const Address f : possible) {
    if (std::vector<ClassRef>* list = function_to_classes_.get(f)) {
      if (!contains(*list, c)) list->push_back(c);
    } else {
      function_to_classes_.put(f, {c});
    }
  }
  for (const Address r : keys) {
    const Address f = *ref_to_function.get(r);
    if (std::vector<Address>* list = function_to_vftable_refs_.get(f)) {
      RecoveredClass::add_unique(*list, r);
    } else {
      function_to_vftable_refs_.put(f, {r});
    }
  }
  c->add_constructor_destructor_list(possible);
  c->add_indeterminate_constructor_or_destructor_list(possible);
}

void Recovery::gcc_create_classes_from_typeinfos(const std::vector<GccTypeinfo*>& typeinfos, std::vector<ClassRef>& classes) {
  // createClassesFromTypeinfos (4160-4222).
  GccState& g = *gcc_;
  for (GccTypeinfo* t : typeinfos) {
    check_canceled();
    ClassRef c = class_of(t->ns);
    if (c == nullptr) {
      c = create_new_class(t->ns, false);
      classes.push_back(c);
      g.class_to_typeinfo.emplace(c, t->address);
    }
    if (!g.class_to_typeinfo.contains(c)) g.class_to_typeinfo.emplace(c, t->address);
    if (!contains(classes, c)) classes.push_back(c);
    if (t->library) {
      // A library class, its own bases unknown: one without.
      g.non_inherited.push_back(c);
      c->single_inheritance = true;
      c->has_parent_class = false;
      c->inherits_virtual_ancestor = false;
      continue;
    }
    const auto kind = g.typeinfo_structure_type.find(t->address);
    if (kind == g.typeinfo_structure_type.end()) continue;
    if (kind->second == "ClassTypeInfoStructure") {
      g.non_inherited.push_back(c);
      c->single_inheritance = true;
      c->has_parent_class = false;
      c->inherits_virtual_ancestor = false;
      continue;
    }
    if (kind->second == "SiClassTypeInfoStructure") {
      g.single_inherited.push_back(c);
      c->single_inheritance = true;
      c->inherits_virtual_ancestor = false;
      continue;
    }
    if (kind->second == "VmiClassTypeInfoStructure") g.multi_or_virtual.push_back(c);
  }
}

void Recovery::gcc_update_classes_with_parents_and_flags(const std::vector<GccTypeinfo*>& typeinfos, std::vector<ClassRef>& classes) {
  // updateClassesWithParentsAndFlags (649-711).
  GccState& g = *gcc_;
  for (GccTypeinfo* t : typeinfos) {
    check_canceled();
    if (t->special) continue;
    ClassRef c = class_of(t->ns);
    if (c == nullptr) continue;  // Msg.error
    if (t->is_class()) {
      // addClassFlagsForNoInheritanceClass.
      c->single_inheritance = true;
      c->multiple_inheritance = false;
      c->multiple_virtual_inheritance = false;
      c->inherits_virtual_ancestor = false;
      g.parent_order[c] = {};
      g.parent_offset[c] = {};
      continue;
    }
    if (t->is_si_class()) {
      // addClassParentAndFlagsForSiClass.
      if (t->bases.size() != 1) throw JavaException("java.lang.IllegalArgumentException", "SiClassTypeinfo " + namespace_name(t->ns, true) + " should have exactly one parent");
      ClassRef parent = class_of(t->bases[0].base->ns);
      if (parent == nullptr) {
        std::erase(classes, c);
        continue;
      }
      update_class_with_parent(parent, c);
      c->single_inheritance = true;
      c->multiple_inheritance = false;
      c->multiple_virtual_inheritance = false;
      parent->public_class = true;
      c->add_parent_to_base_type_mapping(parent, false);
      if (t->num_all_virtual_bases() > 0) c->inherits_virtual_ancestor = true;
      g.parent_order[c] = {{0, parent}};
      g.parent_offset[c] = {{parent, 0}};
      continue;
    }
    if (t->is_vmi_class()) {
      // addClassParentsAndFlagsForVmiClass.
      if (t->inheritance_flag == 2) c->diamond_shaped = true;
      std::vector<std::pair<int, ClassRef>> order;
      std::vector<std::pair<ClassRef, std::int64_t>> offsets;
      bool virtual_inheritance = false;
      if (t->num_all_virtual_bases() > 0) {
        c->inherits_virtual_ancestor = true;
        virtual_inheritance = true;
      }
      if (t->bases.size() > 1) {
        c->multiple_inheritance = true;
        c->single_inheritance = false;
      } else {
        c->multiple_inheritance = false;
        c->single_inheritance = true;
        c->multiple_virtual_inheritance = virtual_inheritance;
      }
      bool ok = true;
      int n = 0;
      for (const BaseTypeinfo& b : t->bases) {
        check_canceled();
        ClassRef parent = class_of(b.base->ns);
        if (parent == nullptr) {
          ok = false;
          break;
        }
        update_class_with_parent(parent, c);
        c->add_parent_to_base_type_mapping(parent, b.is_virtual);
        c->inherits_virtual_ancestor = virtual_inheritance;
        parent->public_class = b.is_public;
        order.emplace_back(n++, parent);
        offsets.emplace_back(parent, b.offset);
      }
      if (!ok) {
        std::erase(classes, c);
        continue;
      }
      g.parent_order[c] = std::move(order);
      g.parent_offset[c] = std::move(offsets);
    }
  }
}

void Recovery::gcc_update_class_with_vfunctions(const std::vector<GccVtable*>& vtables) {
  // updateClassWithVfunctions (4224-4314): the primary and internal vftables, in address order,
  // paired with the direct bases in order; none where the counts differ.
  for (GccVtable* v : vtables) {
    check_canceled();
    ClassRef c = v->class_ns ? class_of(*v->class_ns) : nullptr;
    if (c == nullptr) continue;  // Msg.error
    if (!v->vfunction_top) continue;
    std::vector<Address> vftables{*v->vfunction_top};
    for (const auto& internal : v->internal) {
      check_canceled();
      if (internal->vfunction_top) vftables.push_back(*internal->vfunction_top);
    }
    std::ranges::sort(vftables);
    const GccTypeinfo* typeinfo = v->typeinfo;
    if (typeinfo->bases.empty()) {
      const program::Symbol* s = primary_symbol_at(*v->vfunction_top);
      if (s == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the vftable");
      update_class_with_vftable(*s, true, false);
      c->add_class_offset_to_vftable_mapping(0, *v->vfunction_top);
      continue;
    }
    // Where a direct base is virtual, or the bases and vftables don't pair up, each vftable
    // goes to the subobject it's the vptr of (Java leaves the class without vftables).
    if (options_.virtual_inheritance && (typeinfo->bases.size() != vftables.size() || std::ranges::any_of(typeinfo->bases, &BaseTypeinfo::is_virtual))) {
      gcc_map_vftables_by_subobject(*v, c);
      continue;
    }
    if (typeinfo->bases.size() != vftables.size()) continue;
    for (std::size_t i = 0; i < typeinfo->bases.size(); ++i) {
      const BaseTypeinfo& b = typeinfo->bases[i];
      const Address vftable = vftables[i];
      const program::Symbol* s = primary_symbol_at(vftable);
      if (s == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the vftable");
      update_class_with_vftable(*s, true, false);
      c->add_class_offset_to_vftable_mapping(static_cast<int>(b.offset), vftable);
      ClassRef base = class_of(b.base->ns);
      if (base == nullptr) continue;
      c->vftable_to_base_class.put(vftable, base);
    }
  }
}

void Recovery::gcc_map_vftables_by_subobject(GccVtable& v, ClassRef c) {
  // The vtable group: each vtable's subobject offset (-offset_to_top), its address point (past
  // the typeinfo slot) and its vftable (none where it has no virtual functions).
  struct Part {
    std::int64_t offset = 0;
    Address point;
    std::optional<Address> vftable;
  };
  std::vector<Part> parts;
  const auto add_part = [&](const GccVtable& t) {
    if (!t.top_offset || !t.typeinfo_ref_address) return;
    parts.push_back({-*t.top_offset, Address{t.typeinfo_ref_address->space, t.typeinfo_ref_address->offset + static_cast<std::uint64_t>(pointer_size_)}, t.vfunction_top});
  };
  add_part(v);
  for (const auto& internal : v.internal) add_part(*internal);
  const auto point_at = [&](std::int64_t offset) -> std::optional<Address> {
    for (const Part& p : parts) {
      if (p.offset == offset) return p.point;
    }
    return std::nullopt;
  };
  // The base subobjects, walking down from the class: a non-virtual base at its offset from its
  // derived subobject, a virtual base (once) where the vbase offset at the derived subobject's
  // address point puts it.
  struct Subobject {
    const GccTypeinfo* type = nullptr;
    std::int64_t offset = 0;
    bool is_virtual = false;
    bool direct = false;
  };
  std::vector<Subobject> subobjects;
  std::vector<const GccTypeinfo*> virtual_seen;
  const auto signed_offset = [&](std::int64_t offset) {
    // The 32-bit offset Java's mask leaves unsigned, taken back to its 24 signed bits.
    if (pointer_size_ == 4 && offset >= (std::int64_t{1} << 23)) offset -= std::int64_t{1} << 24;
    return offset;
  };
  const auto walk = [&](auto&& self, const GccTypeinfo& t, std::int64_t at, std::optional<Address> point, bool direct, int depth) -> void {
    if (depth > 64) return;
    for (const BaseTypeinfo& b : t.bases) {
      check_canceled();
      if (b.base == nullptr) continue;
      std::int64_t position = 0;
      if (b.is_virtual) {
        if (!point || std::ranges::find(virtual_seen, b.base) != virtual_seen.end()) continue;
        const Address entry{point->space, point->offset + static_cast<std::uint64_t>(signed_offset(b.offset))};
        if (m_.program().block_at(entry) == nullptr) continue;
        position = at + long_value_at(entry);
        virtual_seen.push_back(b.base);
      } else {
        position = at + signed_offset(b.offset);
      }
      subobjects.push_back({b.base, position, b.is_virtual, direct});
      self(self, *b.base, position, point_at(position), false, depth + 1);
    }
  };
  if (v.typeinfo == nullptr) return;
  walk(walk, *v.typeinfo, 0, point_at(0), true, 0);
  std::vector<GccState::Subobject>& recorded = gcc_->subobjects[c];
  recorded.clear();
  for (const Subobject& s : subobjects) recorded.push_back({class_of(s.type->ns), s.type, s.offset, s.is_virtual, s.direct});
  std::vector<Part> with_vftables;
  for (const Part& p : parts) {
    if (p.vftable) with_vftables.push_back(p);
  }
  std::ranges::sort(with_vftables, {}, [](const Part& p) { return *p.vftable; });
  for (const Part& p : with_vftables) {
    check_canceled();
    // Its owner: the direct non-virtual base there, else the virtual base there; none at 0 is the
    // class's own vftable.
    const Subobject* owner = nullptr;
    for (const Subobject& s : subobjects) {
      if (s.offset == p.offset && s.direct && !s.is_virtual) {
        owner = &s;
        break;
      }
    }
    if (owner == nullptr) {
      for (const Subobject& s : subobjects) {
        if (s.offset == p.offset && s.is_virtual) {
          owner = &s;
          break;
        }
      }
    }
    if (owner == nullptr && p.offset != 0) continue;
    const program::Symbol* s = primary_symbol_at(*p.vftable);
    if (s == nullptr) continue;
    update_class_with_vftable(*s, true, false);
    c->add_class_offset_to_vftable_mapping(static_cast<int>(p.offset), *p.vftable);
    if (owner == nullptr) continue;
    if (const ClassRef base = class_of(owner->type->ns)) c->vftable_to_base_class.put(*p.vftable, base);
  }
}

std::vector<ClassRef> Recovery::gcc_multi_class_hierarchy(ClassRef c) {
  // getMultiClassHierarchy (4442-4466).
  const GccState& g = *gcc_;
  std::vector<ClassRef> out{c};
  for (ClassRef parent : c->parent_list) {
    check_canceled();
    if (contains(g.non_inherited, parent) || contains(g.single_inherited, parent)) {
      out.insert(out.end(), parent->class_hierarchy.begin(), parent->class_hierarchy.end());
      continue;
    }
    if (contains(g.multi_or_virtual, parent)) {
      const std::vector<ClassRef> more = gcc_multi_class_hierarchy(parent);
      out.insert(out.end(), more.begin(), more.end());
    }
  }
  return out;
}

void Recovery::gcc_create_class_hierarchy_list_and_map(const std::vector<ClassRef>& classes) {
  // createClassHierarchyListAndMap (4322-4399).
  const GccState& g = *gcc_;
  for (ClassRef c : classes) {
    check_canceled();
    if (contains(g.non_inherited, c)) {
      c->class_hierarchy = {c};
      continue;
    }
    if (contains(g.single_inherited, c)) {
      // getSingleClassHierarchy: up the first parents.
      std::vector<ClassRef> list{c};
      ClassRef current = c;
      while (current->has_parent_class) {
        check_canceled();
        current = current->parent_list.front();
        list.push_back(current);
      }
      c->class_hierarchy = std::move(list);
    }
  }
  for (ClassRef c : classes) {
    check_canceled();
    if (contains(g.multi_or_virtual, c)) c->class_hierarchy = gcc_multi_class_hierarchy(c);
  }
  for (ClassRef c : classes) {
    check_canceled();
    for (ClassRef parent : c->parent_list) c->add_class_hierarchy_mapping(parent, &parent->class_hierarchy);
  }
  for (ClassRef c : classes) {
    check_canceled();
    if (c->inherits_virtual_ancestor) continue;
    for (ClassRef ancestor : c->class_hierarchy) {
      if (ancestor->inherits_virtual_ancestor) {
        c->inherits_virtual_ancestor = true;
        break;
      }
    }
  }
}

void Recovery::gcc_update_multi_vftable_labels(const std::vector<ClassRef>& classes) {
  // updateMultiVftableLabels (243-277): "vftable_for_<Base>", its source kept.
  for (ClassRef c : classes) {
    check_canceled();
    if (c->vftable_addresses.size() < 2) continue;
    for (const Address vftable : c->vftable_addresses) {
      const ClassRef* base = c->vftable_to_base_class.get(vftable);
      if (base == nullptr || *base == nullptr) continue;
      const program::Symbol* s = primary_symbol_at(vftable);
      if (s == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the vftable");
      std::string name = (*base)->name;
      if (!(*base)->shortened_template_name.empty() && (*base)->shortened_template_name.find_first_not_of(" \t") != std::string::npos) name = (*base)->shortened_template_name;
      const std::int64_t id = s->id;
      const int source = s->source;
      auto r = write("Rename Label", [&]() -> Result<void> { return m_.editor().rename_symbol(id, "vftable_for_" + name, source); });
      if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
    }
  }
}

bool Recovery::gcc_mode() const { return gcc_->active; }

// --- roles (3307-3540) ---------------------------------------------------------------------------

void Recovery::gcc_remove_from_indeterminate_lists(const std::vector<ClassRef>& classes, Address function) {
  for (ClassRef c : classes) {
    check_canceled();
    RecoveredClass::remove(c->indeterminate_inline_list, function);
    RecoveredClass::remove(c->indeterminate_list, function);
  }
}

void Recovery::gcc_assign_constructors_and_destructors_using_existing_name(const std::vector<ClassRef>& classes) {
  // assignConstructorsAndDestructorsUsingExistingNameNew (3359-3393): a function in the class's
  // namespace named as the class is a constructor, "~" and the name a destructor (the demangler
  // names C1, C2 and C3 alike, and D0, D1 and D2).
  for (ClassRef c : classes) {
    check_canceled();
    const std::string name = namespace_name(c->ns, false);
    for (const program::Symbol* s : symbols_in(c->ns)) {
      check_canceled();
      const Address at = m_.model().symbols().record_address(*s);
      if (!function_at(at)) continue;
      const std::string n = symbol_name(*s);
      if (n == name) {
        add_constructor_to_class(c, at);
        gcc_remove_from_indeterminate_lists(classes, at);
        continue;
      }
      if (n == "~" + name) {
        add_destructor_to_class(c, at);
        gcc_remove_from_indeterminate_lists(classes, at);
      }
    }
  }
}

bool Recovery::gcc_has_only_return_instruction(Address function) {
  const std::vector<Instruction> ins = instructions_in(function);
  return ins.size() == 1 && ins[0].terminal;
}

std::optional<Address> Recovery::gcc_deleting_destructor(const std::vector<Address>& functions) {
  // getDeletingDestructor (3460-3478): the first that calls "operator.delete".
  for (const Address f : functions) {
    check_canceled();
    const AddressHashMap<Address>& calls = function_call_map(f, true);
    for (const Address site : calls.keys()) {
      check_canceled();
      const Address* called = calls.get(site);
      if (called == nullptr) continue;
      const program::Function* fr = function_record(*called);
      if (fr != nullptr && fr->symbol != nullptr && symbol_name(*fr->symbol) == "operator.delete") return f;
    }
  }
  return std::nullopt;
}

std::optional<Address> Recovery::gcc_calling_address(Address function, Address expected) {
  const AddressHashMap<Address> calls = function_call_map(function, true);
  for (const Address site : calls.keys()) {
    check_canceled();
    const Address* called = calls.get(site);
    if (called != nullptr && *called == expected) return site;
  }
  return std::nullopt;
}

std::optional<Address> Recovery::gcc_calling_address(Address function, const std::string& name) {
  const AddressHashMap<Address> calls = function_call_map(function, false);
  for (const Address site : calls.keys()) {
    check_canceled();
    const Address* called = calls.get(site);
    if (called == nullptr) continue;
    const program::Function* fr = function_record(*called);
    if (fr != nullptr && fr->symbol != nullptr && symbol_name(*fr->symbol) == name) return site;
  }
  return std::nullopt;
}

void Recovery::gcc_find_vftable_destructors(const std::vector<ClassRef>& classes) {
  // findVftableDestructors (3395-3458).
  for (ClassRef c : classes) {
    check_canceled();
    for (const Address vftable : std::vector<Address>(c->vftable_addresses)) {
      check_canceled();
      const std::vector<std::optional<Address>>* slots = c->virtual_functions(vftable);
      std::vector<Address> vfunctions;
      if (slots != nullptr) {
        for (const auto& f : *slots) {
          if (f) vfunctions.push_back(*f);
        }
      }
      if (vfunctions.size() < 2) continue;
      const std::optional<Address> deleting = gcc_deleting_destructor(vfunctions);
      if (!deleting) continue;
      if (function_call_map(*deleting, true).keys().size() == 1) {
        for (const Address v : vfunctions) {
          check_canceled();
          if (gcc_has_only_return_instruction(v)) {
            RecoveredClass::add_unique(c->destructor_list, v);
            RecoveredClass::add_unique(c->deleting_destructors, *deleting);
            break;
          }
        }
        continue;
      }
      for (const Address v : vfunctions) {
        check_canceled();
        if (v == *deleting) continue;
        const std::optional<Address> destructor_call = gcc_calling_address(*deleting, v);
        if (!destructor_call) continue;
        const std::optional<Address> delete_call = gcc_calling_address(*deleting, std::string("operator.delete"));
        if (!delete_call) throw JavaException("java.lang.NullPointerException", "no call to operator.delete");
        if (*delete_call > *destructor_call) {
          RecoveredClass::add_unique(c->destructor_list, v);
          RecoveredClass::add_unique(c->deleting_destructors, *deleting);
        }
      }
    }
  }
}

void Recovery::gcc_process_constructor_and_destructors(const std::vector<ClassRef>& classes) {
  // processConstructorAndDestructors (3307-3357).
  record_evidence(classes, "00-discovery");
  gcc_assign_constructors_and_destructors_using_existing_name(classes);
  record_evidence(classes, "g01-assignConstructorsAndDestructorsUsingExistingNameNew");
  gcc_find_vftable_destructors(classes);
  record_evidence(classes, "g02-findVftableDestructors");
  separate_inlined_constructor_destructors(classes);
  record_evidence(classes, "05-separateInlinedConstructorDestructors");
  process_regular_constructors_and_destructors_using_call_order(classes);
  record_evidence(classes, "06-processRegularConstructorsAndDestructorsUsingCallOrder");
  process_inlined_constructors_and_destructors(classes);
  record_evidence(classes, "07-processInlinedConstructorsAndDestructors");
  find_constructors_and_destructors_using_ancestor_class_functions(classes);
  record_evidence(classes, "08-findConstructorsAndDestructorsUsingAncestorClassFunctions");
  find_inline_constructors_and_destructors_using_related_class_functions(classes);
  record_evidence(classes, "09-findInlineConstructorsAndDestructorsUsingRelatedClassFunctions");
  process_remaining_indeterminate_constructors_and_destructors(classes);
  record_evidence(classes, "10-processRemainingIndeterminateConstructorsAndDestructors");
  make_constructors_and_destructors_thiscalls(classes);
}

Result<std::vector<ClassRef>> Recovery::run_gcc() {
  // The script's GCC branch (RecoverClassesFromRTTIScript 200-251, 274-300) and
  // RTTIGccClassRecoverer.createRecoveredClasses (152-233).
  gcc_->active = true;
  if (!gcc_has_special_typeinfos()) {
      return fail(Errc::Unsupported, "This program does not appear to contain any processed RTTI information. Either it does not contain any or the RTTI Analyzer was not run.");
  }
  if (pointer_size_ != 4 && pointer_size_ != 8) return fail(Errc::Unsupported, "This program is not a valid program address size.");
  {
    const auto string_type = compat::Profile::lookup(m_.program().profile().option_types, "STRING_TYPE");
    if (!string_type) return fail(Errc::Unsupported, "the profile has no option types");
    auto r = write("Set Option", [&]() -> Result<void> {
      return m_.editor().set_option("Program Information", "Preferred Root Namespace Category", *string_type, "/" + std::string(kClassDataFolder));
    });
    if (!r) return std::unexpected(r.error());
  }
  const bool ignoring = m_.set_ignore_changes(true);
  struct Restore {
    Manager& m;
    bool ignoring;
    ~Restore() { (void)m.set_ignore_changes(ignoring); }
  } restore{m_, ignoring};
  read_records();
  std::vector<ClassRef> classes;
  gcc_load_direct_references();
  const std::vector<GccTypeinfo*> specials = gcc_create_special_typeinfos();
  const std::vector<GccVtable*> special_vtables = gcc_find_special_vtables(specials);
  if (special_vtables.empty()) return classes;
  gcc_set_component_offset();
  const std::vector<GccTypeinfo*> typeinfos = gcc_create_typeinfo_structs(specials, special_vtables);
  std::vector<GccVtable*> vtables = gcc_process_vtables(typeinfos);
  gcc_create_classes_from_typeinfos(typeinfos, classes);
  if (classes.empty()) return classes;
  gcc_update_classes_with_parents_and_flags(typeinfos, classes);
  gcc_update_class_with_vfunctions(vtables);
  gcc_create_class_hierarchy_list_and_map(classes);
  if (has_debug_symbols()) {
    retrieve_existing_class_structures(classes);
    // A class with a virtual base keeps Geryon's own layout beside the debug information's
    // (Ghidra's DWARF lays virtual bases out wrong: Bat as Mammal plus all of Winged, the shared
    // Animal nowhere), which stays as it was imported.
    for (const ClassRef c : classes) {
      check_canceled();
      const auto it = gcc_->subobjects.find(c);
      if (!c->existing_structure || it == gcc_->subobjects.end()) continue;
      if (std::ranges::none_of(it->second, &GccState::Subobject::is_virtual)) continue;
      c->existing_structure.reset();
      c->class_path = data_type_category_path(c->ns);
    }
  }
  gcc_process_constructor_and_destructors(classes);
  identify_pure_virtual_function(classes);
  record_evidence(classes, "14-identifyPureVirtualFunction");
  create_vftable_order_map(classes);
  if (options_.data_members) figure_out_class_data_members(classes);
  gcc_create_and_apply_class_structures(classes);
  fixup_purecall_function_defs();
  gcc_update_multi_vftable_labels(classes);
  // The script, after createRecoveredClasses: its trace, then the bookmarks.
  if (!options_.trace_file.empty()) {
    if (std::FILE* f = std::fopen(options_.trace_file.c_str(), "w")) {
      const std::string text = trace(classes);
      std::fwrite(text.data(), 1, text.size(), f);
      std::fclose(f);
    }
  }
  if (options_.bookmark_found_functions) bookmark_functions(classes);
  last_summary_ = summary(classes);
  if (options_.records) write_records(last_summary_);
  return classes;
}

}  // namespace geryon::analysis::classes
