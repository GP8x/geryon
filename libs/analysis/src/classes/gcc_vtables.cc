// RTTIGccClassRecoverer's vtables: each class typeinfo's main and construction
// vtables, found from the references to it (processVtables 721-791, findMainVtable 1129-1235 and
// what it asks, getPrimaryVtableAddress 1676-1772), the VTTs (793-1027) and the construction
// vtables' namespaces.

#include <algorithm>

#include "gcc.hh"
#include "geryon/demangle/demangled.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "recovery.hh"

namespace geryon::analysis::classes {

namespace {
constexpr const char* kConstructionVtableLabel = "construction-vtable";
}  // namespace

// --- finding a typeinfo's vtables -------------------------------------------------------------

bool Recovery::gcc_has_symbol_with_name(Address a, const std::string& name) {
  for (const program::Symbol* s : symbols_at(a)) {
    if (symbol_name(*s) == name) return true;
  }
  return false;
}

bool Recovery::gcc_has_imported_symbol(Address a) {
  for (const program::Symbol* s : symbols_at(a)) {
    if (s->source == m_.model().symbols().imported_source) return true;
  }
  return false;
}

std::optional<Address> Recovery::gcc_pointer_to_defined_memory(Address a) {
  // getPointerToDefinedMemory: a pointer there into initialized memory.
  const std::optional<Address> p = pointer_at(a);
  if (!p) return std::nullopt;
  const program::MemoryBlock* b = m_.program().block_at(*p);
  if (b == nullptr || !b->initialized()) return std::nullopt;
  return p;
}

std::optional<Address> Recovery::gcc_primary_vtable_address(Address typeinfo_ref, const GccTypeinfo& typeinfo) {
  // getPrimaryVtableAddress (1676-1772).
  if (const program::DefinedData* d = m_.model().defined_data_containing(typeinfo_ref)) {
    const Address at = d->address;
    const bool labeled = gcc_has_symbol_with_name(at, kVtableLabel) || gcc_has_symbol_with_name(at, kConstructionVtableLabel);
    if (labeled) return at;
    if (gcc_has_imported_symbol(at)) return std::nullopt;
  }
  if (typeinfo_ref.offset < static_cast<std::uint64_t>(pointer_size_)) return std::nullopt;
  const Address offset_to_top{typeinfo_ref.space, typeinfo_ref.offset - static_cast<std::uint64_t>(pointer_size_)};
  if (!has_num_zeros(offset_to_top, pointer_size_)) return std::nullopt;
  Address vtable = offset_to_top;
  if (typeinfo.is_class()) return vtable;
  const program::MemoryBlock* block = m_.program().block_at(typeinfo_ref);
  while (true) {
    const bool labeled = gcc_has_symbol_with_name(vtable, kVtableLabel) || gcc_has_symbol_with_name(vtable, kConstructionVtableLabel);
    if (labeled) return vtable;
    if (gcc_has_imported_symbol(vtable)) return std::nullopt;
    const Address after{vtable.space, vtable.offset + static_cast<std::uint64_t>(pointer_size_)};
    if (gcc_pointer_to_defined_memory(vtable)) return after;
    const program::MemoryBlock* here = m_.program().block_at(vtable);
    if (here == nullptr || here != block) return after;
    if (const program::DefinedData* d = m_.model().defined_data_containing(vtable); d != nullptr && data_type_name(*d).find("undefined") == std::string::npos) return after;
    if (vtable.offset < static_cast<std::uint64_t>(pointer_size_)) return std::nullopt;  // getAddress: null at the space's start
    vtable = Address{vtable.space, vtable.offset - static_cast<std::uint64_t>(pointer_size_)};
  }
}

std::vector<Address> Recovery::gcc_typeinfo_refs_possibly_in_vtables(const GccTypeinfo& typeinfo) {
  // findTypeinfoRefsPossiblyInVtables (2014-2050): the direct references not in a function, an
  // instruction or a typeinfo structure; a HashSet's order.
  JavaHashOrder out;
  const auto it = gcc_->direct_refs.find(typeinfo.address);
  if (it == gcc_->direct_refs.end()) return {};
  JavaHashOrder direct;
  for (const Address f : it->second) direct.add(f);
  for (const Address ref : direct.keys()) {
    if (function_containing(ref)) continue;
    if (m_.model().instruction_over(ref)) continue;
    if (!gcc_is_typeinfo_struct(m_.model().defined_data_containing(ref))) out.add(ref);
  }
  return out.keys();
}

std::vector<std::pair<Address, GccTypeinfoRef>> Recovery::gcc_vtables_using_typeinfo(GccTypeinfo& typeinfo) {
  // getVtablesUsingTypeinfo (1451-1480): vtable -> its lowest typeinfo reference; a HashMap, in
  // its key order.
  JavaHashOrder keys;
  std::map<Address, GccTypeinfoRef> map;
  for (const Address ref : gcc_typeinfo_refs_possibly_in_vtables(typeinfo)) {
    check_canceled();
    const std::optional<Address> vtable = gcc_primary_vtable_address(ref, typeinfo);
    if (!vtable) continue;
    const auto it = map.find(*vtable);
    if (it == map.end() || *it->second.address > ref) {
      if (it == map.end()) keys.add(*vtable);
      map[*vtable] = GccTypeinfoRef{ref, &typeinfo, true};
    }
  }
  std::vector<std::pair<Address, GccTypeinfoRef>> out;
  for (const Address k : keys.keys()) out.emplace_back(k, map.at(k));
  return out;
}

std::optional<Address> Recovery::gcc_main_vtable_using_symbols(const std::vector<Address>& vtables, std::vector<Address>& construction) {
  // getMainVtableUsingSymbols (1427-1449).
  std::vector<Address> candidates;
  for (const Address v : vtables) {
    check_canceled();
    const program::Symbol* s = primary_symbol_at(v);
    if (s != nullptr && symbol_name(*s) == kVtableLabel) candidates.push_back(v);
    if (s != nullptr && symbol_name(*s) == kConstructionVtableLabel) construction.push_back(v);
  }
  if (candidates.size() != 1) return std::nullopt;
  return candidates[0];
}

bool Recovery::gcc_has_all_function_refs(const std::vector<Address>* refs) {
  if (refs == nullptr || refs->empty()) return false;
  for (const Address r : *refs) {
    check_canceled();
    if (r.space != nullptr && r.space->name == "EXTERNAL") continue;
    if (!function_containing(r)) return false;
  }
  return true;
}

bool Recovery::gcc_has_any_function_refs(const std::vector<Address>* refs) {
  if (refs == nullptr || refs->empty()) return false;
  for (const Address r : *refs) {
    check_canceled();
    if (r.space != nullptr && r.space->name == "EXTERNAL") continue;
    if (function_containing(r)) return true;
  }
  return false;
}

bool Recovery::gcc_is_virtual_function_table(Address a) {
  // isVirtualFunctionTable (1401-1425): a function pointer, or one after null pointers (the
  // recoverer's own isPossibleFunctionPointer: the address's single reference).
  if (is_possible_function_pointer(a, true)) return true;
  const program::MemoryBlock* block = m_.program().block_at(a);
  while (has_num_zeros(a, pointer_size_)) {
    check_canceled();
    if (block == nullptr || a.space != block->start.space || a.offset < block->start.offset || a.offset > block->end().offset) return false;
    a = Address{a.space, a.offset + static_cast<std::uint64_t>(pointer_size_)};
  }
  return is_possible_function_pointer(a, true);
}

std::optional<Address> Recovery::gcc_find_main_vtable(GccTypeinfo& typeinfo, std::vector<std::pair<Address, GccTypeinfoRef>>& map, std::vector<Address>& construction,
                                                      int base_refs) {
  // findMainVtable (1129-1235): by labels; a lone class or SI one; then by which are referenced
  // from functions. Its last block, for a list of one, is never reached (1176 returns first).
  std::vector<Address> list;
  for (const auto& [v, ref] : map) list.push_back(v);
  if (const std::optional<Address> main = gcc_main_vtable_using_symbols(list, construction); main || !construction.empty()) return main;
  if (list.size() == 1 && (typeinfo.is_class() || typeinfo.is_si_class()) && typeinfo.num_direct_virtual_bases() == 0) return list[0];
  construction.insert(construction.end(), list.begin(), list.end());
  // createMapOfVtableRefs and createMapOfVftableRefs: HashMaps of the same keys, so the same order.
  std::vector<std::pair<Address, std::vector<Address>>> vtable_refs;
  std::vector<std::pair<Address, std::optional<std::vector<Address>>>> vftable_refs;
  for (const Address v : list) {
    check_canceled();
    vtable_refs.emplace_back(v, gcc_all_references_to(v));
  }
  for (const auto& [v, ref] : map) {
    check_canceled();
    const Address top{ref.address->space, ref.address->offset + static_cast<std::uint64_t>(pointer_size_)};
    if (!gcc_is_virtual_function_table(top)) {
      vftable_refs.emplace_back(v, std::nullopt);
      continue;
    }
    vftable_refs.emplace_back(v, gcc_all_references_to(top));
  }
  const auto vftable_of = [&](Address v) -> const std::vector<Address>* {
    for (const auto& [k, refs] : vftable_refs) {
      if (k == v) return refs ? &*refs : nullptr;
    }
    return nullptr;
  };
  const auto remove = [&](Address v) {
    if (auto it = std::ranges::find(construction, v); it != construction.end()) construction.erase(it);
  };
  // findMainVtableOnlyFunctionRefs.
  {
    std::vector<Address> possible;
    for (const auto& [v, refs] : vtable_refs) {
      check_canceled();
      if (gcc_has_all_function_refs(&refs)) {
        possible.push_back(v);
        continue;
      }
      if (const std::vector<Address>* vf = vftable_of(v); vf != nullptr && gcc_has_all_function_refs(vf)) possible.push_back(v);
    }
    if (possible.size() == 1) {
      remove(possible[0]);
      return possible[0];
    }
  }
  // findMainVtableUsingFunctionRefs.
  {
    std::vector<Address> possible;
    for (const auto& [v, refs] : vtable_refs) {
      check_canceled();
      if (gcc_has_any_function_refs(&refs)) {
        possible.push_back(v);
        continue;
      }
      if (const std::vector<Address>* vf = vftable_of(v); vf != nullptr && gcc_has_any_function_refs(vf)) possible.push_back(v);
    }
    if (possible.size() == 1) {
      remove(possible[0]);
      return possible[0];
    }
  }
  // findMainVtableNoRefs.
  {
    std::vector<Address> possible;
    for (const auto& [v, refs] : vtable_refs) {
      check_canceled();
      if (!refs.empty()) continue;
      const std::vector<Address>* vf = vftable_of(v);
      if (vf == nullptr || vf->empty()) possible.push_back(v);
    }
    if (possible.size() == 1) {
      remove(possible[0]);
      return possible[0];
    }
  }
  if (list.size() == 1) {
    if (base_refs == 0) return list[0];
    construction.push_back(list[0]);
    return std::nullopt;
  }
  return std::nullopt;
}

int Recovery::gcc_number_of_refs_by_base_typeinfos(const GccTypeinfo& typeinfo, const std::vector<GccTypeinfo*>& typeinfos) {
  // getNumberOfRefsByBaseTypeinfos (1237-1262).
  int n = 0;
  for (const GccTypeinfo* t : typeinfos) {
    check_canceled();
    if (t->special || !t->is_vmi_class()) continue;
    for (const BaseTypeinfo& b : t->bases) n += b.base == &typeinfo ? 1 : 0;
  }
  return n;
}

GccVtable* Recovery::gcc_process_vtable(Address vtable_address, const GccTypeinfoRef& ref, std::optional<bool> construction) {
  // processVtable (2155-2194): a vtable kept where it's valid, or where it's in the EXTERNAL block.
  // The special vtables' fields it compares with are never set (always null).
  const bool external = gcc_in_external_block(vtable_address);
  std::unique_ptr<GccVtable> v = make_vtable(vtable_address, ref, false, external, nullptr, construction);
  if (!external && !v->valid) return nullptr;
  GccVtable* out = v.get();
  gcc_->vtables.push_back(std::move(v));
  return out;
}

std::vector<GccVtable*> Recovery::gcc_process_vtables(const std::vector<GccTypeinfo*>& typeinfos) {
  // processVtables (721-791).
  std::vector<GccVtable*> vtables;
  for (GccTypeinfo* t : typeinfos) {
    check_canceled();
    const std::optional<std::string> structure = gcc_typeinfo_structure_name(t->address);
    if (!structure) continue;
    // isValidClassInfoStructure.
    if (*structure != "ClassTypeInfoStructure" && *structure != "SiClassTypeInfoStructure" && structure->find("VmiClassTypeInfoStructure") == std::string::npos) continue;
    if (t->special) continue;
    const int base_refs = gcc_number_of_refs_by_base_typeinfos(*t, typeinfos);
    std::vector<Address> construction;
    std::vector<std::pair<Address, GccTypeinfoRef>> map = gcc_vtables_using_typeinfo(*t);
    const std::optional<Address> main = gcc_find_main_vtable(*t, map, construction, base_refs);
    const auto ref_of = [&](Address v) -> GccTypeinfoRef {
      for (const auto& [k, ref] : map) {
        if (k == v) return ref;
      }
      throw JavaException("java.lang.NullPointerException", "no typeinfo reference for the vtable");
    };
    if (main) {
      // processMainVtable: a valid vtable, else none.
      GccVtable* v = gcc_process_vtable(*main, ref_of(*main), false);
      if (v == nullptr || !v->valid) continue;
      vtables.push_back(v);
      apply_vtable_markup(*v);
    }
    for (const Address c : construction) {
      GccVtable* v = gcc_process_vtable(c, ref_of(c), true);
      if (v == nullptr || !v->valid) continue;
      vtables.push_back(v);
    }
  }
  std::vector<Vtt> vtts = gcc_find_vtts(vtables);
  gcc_update_construction_vtables_with_namespace(vtts, vtables);
  gcc_->vtts = std::move(vtts);
  return vtables;
}

// --- VTTs (793-1027) ------------------------------------------------------------------------------

bool Recovery::gcc_is_self_referencing(Address a) {
  const std::optional<Address> r = referenced_address(a);
  return r && *r == a;
}

std::vector<Address> Recovery::gcc_vtable_and_vftable_tops(const std::vector<GccVtable*>& vtables) {
  // getListOfVtableAndVftableTops (1062-1078).
  std::vector<Address> out;
  for (const GccVtable* v : vtables) {
    check_canceled();
    out.push_back(v->address);
    if (v->has_functions()) out.push_back(*v->vfunction_top);
    std::vector<GccVtable*> internal;
    for (const auto& i : v->internal) internal.push_back(i.get());
    const std::vector<Address> more = gcc_vtable_and_vftable_tops(internal);
    out.insert(out.end(), more.begin(), more.end());
  }
  return out;
}

GccVtable* Recovery::gcc_vtable_containing(const std::vector<GccVtable*>& vtables, Address a) {
  // getVtableContaining (1546-1559): the vtable's start to one past its end.
  for (GccVtable* v : vtables) {
    check_canceled();
    const std::uint64_t end = v->address.offset + static_cast<std::uint64_t>(v->length.value_or(0));
    if (a.space == v->address.space && a.offset >= v->address.offset && a.offset <= end) return v;
  }
  return nullptr;
}

std::vector<Vtt> Recovery::gcc_find_vtts(const std::vector<GccVtable*>& vtables) {
  // findVtts (793-809): by "VTT" symbols, else by structure; then their pointers.
  std::vector<Vtt> vtts;
  for (const program::Symbol* s : symbols_named("VTT")) {
    check_canceled();
    vtts.push_back(Vtt{m_.model().symbols().record_address(*s), parent_namespace(*s), {}});
  }
  if (vtts.empty()) {
    for (const Address start : gcc_find_vtt_starts(vtables)) {
      check_canceled();
      std::int64_t ns = 0;
      const std::optional<Address> referenced = referenced_address(start);
      if (!referenced) throw JavaException("java.lang.IllegalArgumentException", "There should be a pointer here " + program::ghidra_address_string(start));
      if (GccVtable* v = gcc_vtable_containing(vtables, *referenced); v != nullptr && v->is_primary() && v->class_ns) ns = *v->class_ns;
      vtts.push_back(Vtt{start, ns, {}});
      (void)gcc_create_label(start, "VTT", ns);
      set_plate_comment(start, "VTT for " + (ns == 0 ? std::string("Global") : namespace_name(ns, true)));
    }
  }
  // updataVttPointers (957-987): the run of pointers to vtable or vftable tops, the VTT itself, or
  // other VTTs.
  const std::vector<Address> tops = gcc_vtable_and_vftable_tops(vtables);
  std::vector<Address> starts;
  for (const Vtt& t : vtts) starts.push_back(t.address);
  for (Vtt& t : vtts) {
    check_canceled();
    Address p = t.address;
    std::optional<Address> r = referenced_address(p);
    while (r && (std::ranges::find(tops, *r) != tops.end() || *r == t.address || gcc_is_self_referencing(p) || std::ranges::find(starts, *r) != starts.end())) {
      t.pointers.push_back(*r);
      p = Address{p.space, p.offset + static_cast<std::uint64_t>(pointer_size_)};
      r = referenced_address(p);
    }
  }
  return vtts;
}

std::vector<Address> Recovery::gcc_find_vtt_starts(const std::vector<GccVtable*>& vtables) {
  // findVttStarts (905-955): after each vtable and each typeinfo structure, to a fixed point.
  std::vector<Address> starts;
  std::vector<Address> check;
  for (const GccVtable* v : vtables) {
    check_canceled();
    check.push_back(Address{v->address.space, v->address.offset + static_cast<std::uint64_t>(v->length.value_or(0))});
    const Address typeinfo = v->typeinfo->address;
    const program::DefinedData* d = defined_data_at(typeinfo);
    if (!gcc_is_typeinfo_struct(d)) continue;
    check.push_back(Address{typeinfo.space, typeinfo.offset + static_cast<std::uint64_t>(d->length)});
  }
  std::size_t count = check.size();
  while (true) {
    for (const Address a : check) {
      check_canceled();
      if (gcc_is_possible_vtt_start(a, vtables, starts)) starts.push_back(a);
    }
    std::erase_if(check, [&](Address a) { return std::ranges::find(starts, a) != starts.end(); });
    if (check.size() == count) break;
    count = check.size();
  }
  return starts;
}

bool Recovery::gcc_is_possible_vtt_start(Address a, const std::vector<GccVtable*>& vtables, const std::vector<Address>& known) {
  // isPossibleVttStart (1002-1021).
  const std::vector<Address> tops = gcc_vtable_and_vftable_tops(vtables);
  if (gcc_is_self_referencing(a)) return true;
  const std::optional<Address> r = referenced_address(a);
  return r && (std::ranges::find(tops, *r) != tops.end() || std::ranges::find(known, *r) != known.end());
}

std::optional<std::int64_t> Recovery::gcc_create_construction_namespace(std::int64_t ns, std::int64_t vtt_ns) {
  // createConstructionNamespace (1828-1841): "<B>-in-<VTT's path>" under B's parent, its "::"
  // making nested namespaces (NamespaceUtils.createNamespaceHierarchy).
  const std::string name = namespace_name(ns, false) + "-in-" + (vtt_ns == 0 ? std::string("Global") : namespace_name(vtt_ns, true));
  const program::Symbol* n = m_.model().symbols().find(ns);
  std::int64_t parent = n != nullptr ? parent_namespace(*n) : 0;
  std::vector<std::string> parts;
  try {
    parts = demangle::parse_symbol_path(name);
  } catch (...) {
    return std::nullopt;
  }
  for (const std::string& part : parts) {
    const std::optional<std::int64_t> next = gcc_get_or_create_namespace(part, parent);
    if (!next) return std::nullopt;
    parent = *next;
  }
  return parent;
}

void Recovery::gcc_update_construction_vtables_with_namespace(const std::vector<Vtt>& vtts, std::vector<GccVtable*>& vtables) {
  // updateConstructionVtablesWithNamespace (811-839): each construction vtable named for the VTT
  // that holds it, then every vtable's markup.
  for (GccVtable* v : vtables) {
    check_canceled();
    if (v->construction.value_or(false)) {
      std::int64_t vtt_ns = 0;
      for (const Vtt& t : vtts) {
        check_canceled();
        if (t.contains(v->address) || (v->has_functions() && t.contains(*v->vfunction_top))) {
          vtt_ns = t.ns;
          break;
        }
      }
      const std::int64_t typeinfo_ns = v->typeinfo->ns;
      if (const std::optional<std::int64_t> c = gcc_create_construction_namespace(typeinfo_ns, vtt_ns)) v->set_namespace(*c);
    }
    apply_vtable_markup(*v);
  }
}

}  // namespace geryon::analysis::classes
