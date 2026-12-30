// What RTTIWindowsClassRecoverer.createRecoveredClasses does between the roles and the members:
// the vftables' order, each class's parents and virtual bases from its base class array (and its
// vbtable, found in its constructors' stores), and which parent each vftable is for.

#include <algorithm>

#include "classes/recovery.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

constexpr std::string_view kBaseClassArrayLabel = "RTTI_Base_Class_Array";
constexpr int kNone = -1, kUnknown = -2;

[[nodiscard]] bool contains(const std::vector<ClassRef>& list, ClassRef c) { return std::ranges::find(list, c) != list.end(); }

}  // namespace

edit::TypeMaker& Recovery::maker() {
  if (!maker_) {
    maker_ = std::make_unique<edit::TypeMaker>(m_.editor());
    // Thousands of changes, few views held across them: the stale lots go as they're replaced.
    maker_->drop_stale_views(true);
  }
  return *maker_;
}

void Recovery::create_vftable_order_map(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    create_vftable_order_mapping(c);
  }
}

std::vector<std::pair<std::int64_t, Address>> Recovery::root_stores(Address function, const decomp::DecodedFunction& high, int variable) {
  std::vector<std::pair<std::int64_t, Address>> out;
  const program::Function* f = function_record(function);
  if (f == nullptr || !high.tree || variable < 0) return out;
  const decomp::HighTree& tree = *high.tree;
  const decomp::HighVariable& hv = tree.variables[static_cast<std::size_t>(variable)];
  edit::AutoStructureOptions options;
  options.class_for_this = false;
  const edit::DecompileFor callee = [&](const program::Function& g) -> Result<decomp::DecodedFunction> {
    const std::shared_ptr<const decomp::DecodedFunction> d = decompile(g.entry);
    if (d == nullptr) return fail(Errc::Internal, "the decompiler failed");
    return *d;
  };
  auto plan = edit::trace_structure(m_.editor(), m_.model().functions(), *f, high, {variable, hv.representative, hv.instances}, callee, options, true);
  if (!plan) return out;
  for (const edit::StructurePlan::Access& s : plan->stores) {
    if (!s.root) continue;
    for (const decomp::HighOp& op : tree.ops) {
      if (op.uniq == s.op) {
        out.emplace_back(s.offset, op.address);
        break;
      }
    }
  }
  return out;
}

std::optional<Address> Recovery::vbtable_address_from_decompiled_function(const decomp::DecodedFunction& high, Address function, int offset) {
  if (!high.tree) return std::nullopt;
  // Every parameter's variable, in order.
  std::vector<int> variables;
  for (const int sym : high.locals.params) {
    if (sym < 0 || static_cast<std::size_t>(sym) >= high.locals.symbols.size()) continue;
    const int v = decomp::symbol_variable(*high.tree, high.locals.symbols[static_cast<std::size_t>(sym)].id);
    if (v >= 0) variables.push_back(v);
  }
  for (const int v : variables) {
    check_canceled();
    for (const auto& [store_offset, at] : root_stores(function, high, v)) {
      check_canceled();
      if (static_cast<int>(store_offset) != offset) continue;
      if (const std::optional<Address> vbtable = single_referenced_address(at)) return vbtable;
    }
  }
  return std::nullopt;
}

bool Recovery::is_invalid_vbtable(Address a) {
  // getPrimarySymbol: a stored one, else the dynamic one references make (a DEFAULT one).
  const program::Symbol* primary = m_.model().primary_symbol(a);
  if (primary == nullptr && !m_.model().has_dynamic_symbol(a)) throw JavaException("java.lang.NullPointerException", "no symbol at " + program::ghidra_address_string(a));
  if (primary != nullptr && primary->source != m_.model().symbols().default_source && symbol_name(*primary).find("vbtable") == std::string::npos) return true;
  // getPointer: a pointer-sized value there, not 0, as an address of the space (out of it: none).
  const std::vector<std::uint8_t> b = m_.model().bytes(a, pointer_size_);
  if (static_cast<int>(b.size()) != pointer_size_) return false;
  std::uint64_t v = 0;
  if (m_.program().big_endian()) {
    for (const std::uint8_t x : b) v = (v << 8) | x;
  } else {
    for (auto it = b.rbegin(); it != b.rend(); ++it) v = (v << 8) | *it;
  }
  if (pointer_size_ == 4) v = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(v))));
  if (v == 0 || v > a.space->max_offset()) return false;
  return m_.program().block_at({a.space, v}) != nullptr;
}

std::optional<Address> Recovery::vbase_table_address(ClassRef c, int offset) {
  // Java adds the inlined constructors to the class's own constructor list where it has none, and
  // the indeterminate inline ones to its indeterminate list: later steps see them there.
  if (c->constructor_list.empty()) {
    c->constructor_list.insert(c->constructor_list.end(), c->inlined_constructor_list.begin(), c->inlined_constructor_list.end());
    if (c->constructor_list.empty()) return std::nullopt;
  }
  for (const Address constructor : std::vector<Address>(c->constructor_list)) {
    check_canceled();
    const std::shared_ptr<const decomp::DecodedFunction> d = decompile(constructor);
    if (d == nullptr) continue;
    const decomp::DecodedFunction high = *d;
    if (const std::optional<Address> vbtable = vbtable_address_from_decompiled_function(high, constructor, offset)) {
      if (is_invalid_vbtable(*vbtable)) continue;
      return vbtable;
    }
  }
  if (c->indeterminate_list.empty()) {
    c->indeterminate_list.insert(c->indeterminate_list.end(), c->indeterminate_inline_list.begin(), c->indeterminate_inline_list.end());
    if (c->indeterminate_list.empty()) return std::nullopt;
  }
  for (const Address f : std::vector<Address>(c->indeterminate_list)) {
    check_canceled();
    const std::shared_ptr<const decomp::DecodedFunction> d = decompile(f);
    if (d == nullptr) continue;
    const decomp::DecodedFunction high = *d;
    if (const std::optional<Address> vbtable = vbtable_address_from_decompiled_function(high, f, offset)) {
      if (is_invalid_vbtable(*vbtable)) continue;
      return vbtable;
    }
  }
  return std::nullopt;
}

void Recovery::determine_parent_class_info_from_base_class_array(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    bool has_virtual_ancestor = false;
    int vbase_offset = kNone;
    // The array's labels counted by address, as class_hierarchy_from_rtti counts them.
    std::vector<const program::Symbol*> arrays;
    for (const program::Symbol* s : symbols_named_in(std::string(kBaseClassArrayLabel), c->ns, false)) {
      if (std::ranges::none_of(arrays, [&](const program::Symbol* a) { return a->address == s->address; })) arrays.push_back(s);
    }
    if (arrays.size() != 1) throw JavaException("java.lang.Exception", c->name + " has more than one RTTI base class array");
    const Address array = arrays[0]->address;
    const program::DefinedData* data = defined_data_at(array);
    const program::DataTypeManager& types = m_.model().types();
    const program::DataTypeRecord* t = data == nullptr ? nullptr : types.find(types.typedef_base(data->type));
    if (t == nullptr || t->kind != program::TypeKind::Array) {
      throw JavaException("java.lang.Exception", c->name + " RTTI base class array is not an array data type " + program::ghidra_address_string(array));
    }
    // new StructureDataType(classPath, name + "_vbtable", 0).
    std::vector<std::string> category = c->class_path;
    const edit::DataTypePtr vbase = maker().structure(category, c->name + "_vbtable", 0);
    const edit::DataTypePtr integer = maker().builtin("IntegerDataType");
    const int element = std::max(types.length(t->target), t->length > 0 ? t->length : 1);
    for (int i = 0; i < t->count; ++i) {
      check_canceled();
      const Address pointer{array.space, array.offset + static_cast<std::uint64_t>(i * element)};
      // getReferencedAddress(pointer, true): an image base offset on 64 bits, else a pointer.
      std::optional<Address> descriptor;
      if (pointer.space->bits == 64) {
        if (const std::optional<std::int32_t> rva = read_int(pointer)) {
          const std::uint64_t to = m_.program().image_base().offset + static_cast<std::uint32_t>(*rva);
          if (*rva != 0) descriptor = Address{pointer.space, to};
        }
      } else {
        descriptor = referenced_address(pointer);
      }
      if (!descriptor) throw JavaException("java.lang.NullPointerException", "no base class descriptor at " + program::ghidra_address_string(pointer));
      const program::Symbol* primary = m_.model().primary_symbol(*descriptor);
      if (primary == nullptr) continue;
      const std::int64_t ns = parent_namespace(*primary);
      if (ns == 0) continue;
      const ClassRef base = class_of(ns);
      const std::optional<std::int32_t> pdisp = read_int({descriptor->space, descriptor->offset + 12});
      const std::optional<std::int32_t> vdisp = read_int({descriptor->space, descriptor->offset + 16});
      if (!pdisp || !vdisp) throw JavaException("ghidra.program.model.mem.MemoryAccessException", "Unable to read bytes at " + program::ghidra_address_string(*descriptor));
      if (base == nullptr) throw JavaException("java.lang.NullPointerException", "no class for a base class descriptor");
      // getComponentAt(vdisp) == null: no component starts at that offset.
      bool taken = false;
      for (const auto& comp : vbase->components) {
        if (comp.offset == *vdisp) taken = true;
      }
      if (!taken) {
        const std::string field = !base->shortened_template_name.empty() ? base->shortened_template_name : base->name;
        auto r = maker().insert_at_offset(*vbase, *vdisp, integer, 4, field + "_offset", std::nullopt);
        if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
      }
      if (base == c) continue;
      if (*pdisp == -1) {
        c->add_parent_to_base_type_mapping(base, false);
      } else {
        if (vbase_offset == kNone) {
          vbase_offset = *pdisp;
        } else if (vbase_offset != *pdisp) {
          throw JavaException("java.lang.Exception", c->name + " vbaseOffset values do not match");
        }
        has_virtual_ancestor = true;
        c->add_parent_to_base_type_mapping(base, true);
      }
      if (has_virtual_ancestor) {
        if (vbase_offset != kUnknown) {
          if (const std::optional<Address> vbtable = vbase_table_address(c, vbase_offset)) c->vbtable_address = *vbtable;
        }
        c->vbtable_structure = vbase;
        c->inherits_virtual_ancestor = true;
        c->vbtable_offset = vbase_offset;
      }
    }
  }
}

std::vector<ClassRef> Recovery::parents_with_virtual_functions(const RecoveredClass& c) {
  std::vector<ClassRef> out;
  for (const auto& [parent, _] : c.class_hierarchy_map.entries()) {
    if (parent->has_vftable) out.push_back(parent);
  }
  return out;
}

std::vector<ClassRef> Recovery::ancestors_without_vfunctions(const RecoveredClass& c) {
  std::vector<ClassRef> out;
  for (const ClassRef a : c.class_hierarchy) {
    if (a == &c) continue;
    if (!a->has_vftable) out.push_back(a);
  }
  return out;
}

ClassRef Recovery::virtually_inherited_parent_with_vfunctions(const RecoveredClass& c) {
  if (!c.has_vftable) return nullptr;
  for (const auto& [parent, _] : c.class_hierarchy_map.entries()) {
    const bool* virtual_base = c.parent_to_base_type.get(parent);
    if (virtual_base != nullptr && *virtual_base && parent->has_vftable) return parent;
  }
  return nullptr;
}

std::vector<ClassRef> Recovery::replace_parents_with_common_ancestor(ClassRef c) {
  LinkedMap<ClassRef, std::vector<ClassRef>> ancestor_to_common_child;
  std::vector<ClassRef> parents;
  for (const auto& [parent, _] : c->class_hierarchy_map.entries()) {
    if (parent->has_vftable) parents.push_back(parent);
  }
  std::vector<ClassRef> updated = parents;
  for (const ClassRef parent : parents) {
    check_canceled();
    std::vector<ClassRef> ancestors = parent->class_hierarchy;
    if (auto it = std::ranges::find(ancestors, parent); it != ancestors.end()) ancestors.erase(it);
    std::erase_if(ancestors, [](ClassRef a) { return !a->has_vftable; });
    for (const ClassRef ancestor : ancestors) {
      check_canceled();
      if (std::vector<ClassRef>* list = ancestor_to_common_child.get(ancestor)) {
        if (!contains(*list, parent)) list->push_back(parent);
      } else {
        ancestor_to_common_child.put(ancestor, {parent});
      }
    }
  }
  if (ancestor_to_common_child.empty()) return updated;
  for (const auto& [ancestor, children] : ancestor_to_common_child.entries()) {
    check_canceled();
    if (children.size() >= 2) {
      if (!contains(updated, ancestor)) updated.push_back(ancestor);
      std::erase_if(updated, [&](ClassRef x) { return contains(children, x); });
    }
  }
  if (updated.empty()) return updated;
  // isClassAnAncestorOfAnyOnList over the list as it's being cut, as Java's iterator does.
  for (auto it = updated.begin(); it != updated.end();) {
    check_canceled();
    bool ancestor_of_any = false;
    for (const ClassRef other : updated) {
      if (other->class_hierarchy.empty()) throw JavaException("java.lang.Exception", other->name + " should not have an empty class hierarchy");
      std::vector<ClassRef> h = other->class_hierarchy;
      if (auto self = std::ranges::find(h, other); self != h.end()) h.erase(self);
      if (contains(h, *it)) ancestor_of_any = true;
    }
    if (ancestor_of_any) {
      it = updated.erase(it);
    } else {
      ++it;
    }
  }
  return updated;
}

std::vector<std::pair<int, ClassRef>> Recovery::parent_order_map(ClassRef c, const std::vector<ClassRef>& allowed, bool use_constructors) {
  std::vector<std::pair<int, ClassRef>> order_map;
  const std::size_t vftables = c->vftable_addresses.size();
  std::vector<Address> functions = use_constructors ? c->constructor_list : c->destructor_list;
  const std::vector<Address>& more = use_constructors ? c->inlined_constructor_list : c->inlined_destructor_list;
  functions.insert(functions.end(), more.begin(), more.end());
  if (functions.empty()) return order_map;
  for (const Address f : functions) {
    check_canceled();
    order_map.clear();
    const AddressHashMap<ReferencedClassObject> map = reference_to_referenced_objects_map(c, f);
    std::vector<Address> allowed_refs;
    for (const Address r : map.keys()) {
      check_canceled();
      const std::optional<Address> vftable = vftable_address(r);
      if (!vftable && !referenced_function(r, true)) continue;
      if (vftable && std::ranges::find(c->vftable_addresses, *vftable) != c->vftable_addresses.end()) continue;
      if (contains(allowed, map.get(r)->containing)) allowed_refs.push_back(r);
    }
    if (use_constructors) {
      std::ranges::sort(allowed_refs);
    } else {
      std::ranges::sort(allowed_refs, std::greater<>());
    }
    int order = 0;
    for (const Address r : allowed_refs) {
      check_canceled();
      order_map.emplace_back(order++, map.get(r)->containing);
    }
    if (order_map.size() == vftables) return order_map;
  }
  return order_map;
}

void Recovery::map_vftables_to_parents(ClassRef c, const std::vector<ClassRef>& allowed) {
  std::vector<std::pair<int, Address>> sorted = c->order_to_vftable;
  std::ranges::sort(sorted, {}, &std::pair<int, Address>::first);
  std::vector<std::pair<int, ClassRef>> parents;
  if (!c->constructor_and_destructor_list.empty()) {
    parents = parent_order_map(c, allowed, true);
    if (parents.empty()) parents = parent_order_map(c, allowed, false);
  }
  if (sorted.size() != parents.size()) return;
  for (const auto& [order, vftable] : sorted) {
    check_canceled();
    for (const auto& [o, parent] : parents) {
      if (o == order) c->vftable_to_base_class.put(vftable, parent);
    }
  }
}

void Recovery::assign_parent_class_to_vftables(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->has_vftable || c->vftable_addresses.empty()) continue;
    const std::vector<ClassRef> with_vfunctions = parents_with_virtual_functions(*c);
    if (with_vfunctions.empty()) continue;
    const std::vector<ClassRef> without = ancestors_without_vfunctions(*c);
    if (c->multiple_virtual_inheritance) {
      std::vector<ClassRef> allowed = replace_parents_with_common_ancestor(c);
      std::erase_if(allowed, [&](ClassRef x) { return contains(without, x); });
      map_vftables_to_parents(c, allowed);
      continue;
    }
    if (c->multiple_inheritance && c->class_hierarchy_map.size() == 1 && c->vftable_addresses.size() > 1) {
      const ClassRef single_parent = c->class_hierarchy_map.entries()[0].first;
      const std::vector<ClassRef> grand_parents = parents_with_virtual_functions(*single_parent);
      if (grand_parents.size() == c->vftable_addresses.size()) {
        std::vector<std::pair<int, Address>> sorted = c->order_to_vftable;
        std::ranges::sort(sorted, {}, &std::pair<int, Address>::first);
        std::size_t order = 0;
        for (const ClassRef ancestor : c->class_hierarchy) {
          check_canceled();
          if (contains(grand_parents, ancestor)) {
            if (order >= sorted.size()) throw JavaException("java.lang.IndexOutOfBoundsException", "Index " + std::to_string(order) + " out of bounds");
            c->vftable_to_base_class.put(sorted[order].second, ancestor);
            ++order;
          }
        }
      }
      continue;
    }
    if (c->single_inheritance && c->parent_list.size() == 1 && c->vftable_addresses.size() == 2) {
      // getFirstVirtuallyInheritedAncestorWithVfunctions.
      ClassRef virtual_ancestor = nullptr;
      for (const ClassRef a : c->class_hierarchy) {
        check_canceled();
        if ((virtual_ancestor = virtually_inherited_parent_with_vfunctions(*a)) != nullptr) break;
      }
      if (virtual_ancestor != nullptr) {
        const ClassRef parent = c->parent_list[0];
        if (virtual_ancestor == parent) {
          c->vftable_to_base_class.put(c->vftable_addresses[0], c);
          c->vftable_to_base_class.put(c->vftable_addresses[1], parent);
          continue;
        }
        c->vftable_to_base_class.put(c->vftable_addresses[0], parent);
        c->vftable_to_base_class.put(c->vftable_addresses[1], virtual_ancestor);
        continue;
      }
    }
    if (with_vfunctions.size() == 1 && c->vftable_addresses.size() == 1) {
      c->vftable_to_base_class.put(c->vftable_addresses[0], with_vfunctions[0]);
      continue;
    }
    map_vftables_to_parents(c, with_vfunctions);
  }
}

}  // namespace geryon::analysis::classes
