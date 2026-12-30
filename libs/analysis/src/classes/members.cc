// RTTIClassRecoverer.figureOutClassDataMembers and what it calls: each class's
// members as the decompiler shows them in its constructors and destructors, FillOutStructureHelper
// run on what the class's vftable is stored through, merged as RecoveredClass
// .updateClassMemberStructure merges them. Java writes to the program while it does (the function
// moved out of its class, empty structures' pointers retyped) and puts it back after.

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "classes/recovery.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using K = edit::DataType::Kind;

constexpr int kStoreOp = 3, kCastOp = 64, kCopyOp = 1, kPtrsubOp = 66;

/// A built-in's Java class without its package.
[[nodiscard]] std::string_view simple_class(const DataType& t) {
  if (t.builtin == nullptr) return {};
  std::string_view name = t.builtin->class_name;
  if (const std::size_t dot = name.rfind('.'); dot != std::string_view::npos) name.remove_prefix(dot + 1);
  return name;
}

/// Undefined.isUndefined: the default type or an undefinedN (Undefined1DataType … Undefined8DataType).
[[nodiscard]] bool is_undefined(const DataType& t) {
  if (t.kind == K::Default) return true;
  const std::string_view name = simple_class(t);
  return t.kind == K::BuiltIn && name.starts_with("Undefined") && name.ends_with("DataType") && name.size() == std::string_view("Undefined1DataType").size();
}

/// DataType.equals as the types the decompiler's structures hold compare: a stored type by its id,
/// a built-in by its class, a pointer by its length and what it points to; anything else made
/// afresh is only itself.
[[nodiscard]] bool same_type(const DataTypePtr& a, const DataTypePtr& b) {
  if (a == b) return true;
  if (a == nullptr || b == nullptr) return false;
  if (a->program_id && b->program_id) return *a->program_id == *b->program_id;
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case K::Default: return true;
    case K::BuiltIn: return a->builtin == b->builtin;
    case K::Pointer: return a->length == b->length && (a->target == nullptr ? b->target == nullptr : same_type(a->target, b->target));
    default: return false;
  }
}

}  // namespace

std::string Recovery::path_name(const DataType& t) const { return edit::TypeMaker::path_of(t); }

DataTypePtr Recovery::data_type_of(const edit::TypeSpec& t) {
  switch (t.kind) {
    case edit::TypeSpec::Kind::Stored: {
      if (t.id == 0) return edit::TypeMaker::default_type();
      auto s = maker().stored(t.id);
      return s ? *s : nullptr;
    }
    case edit::TypeSpec::Kind::Builtin: return t.builtin != nullptr ? maker().builtin(t.builtin->class_name) : nullptr;
    case edit::TypeSpec::Kind::Pointer: {
      const DataTypePtr target = t.target ? data_type_of(*t.target) : nullptr;
      auto p = maker().pointer(target, t.count > 0 ? t.count : -1);
      return p ? *p : nullptr;
    }
    case edit::TypeSpec::Kind::Array: {
      const DataTypePtr element = t.target ? data_type_of(*t.target) : nullptr;
      if (element == nullptr) return nullptr;
      auto a = maker().array(element, t.count, maker().length(*element));
      return a ? *a : nullptr;
    }
    case edit::TypeSpec::Kind::Defined: return nullptr;
  }
  return nullptr;
}

bool Recovery::is_inline_destructor_or_indeterminate_in_any_class(Address function) const {
  const std::vector<ClassRef>* classes = function_to_classes_.get(function);
  if (classes == nullptr) return true;
  for (const ClassRef c : *classes) {
    if (std::ranges::find(c->inlined_destructor_list, function) != c->inlined_destructor_list.end()) return true;
    if (std::ranges::find(c->indeterminate_inline_list, function) != c->indeterminate_inline_list.end()) return true;
  }
  return false;
}

void Recovery::temporarily_replace_empty_structures(Address function) {
  const program::Function* f = function_record(function);
  if (f == nullptr) return;
  const program::DataTypeManager& types = m_.model().types();
  // isPointerToEmptyStructure: a pointer to a structure that's not yet defined.
  const auto empty_structure = [&](std::int64_t id) {
    const program::DataTypeRecord* r = types.find(id);
    return r != nullptr && r->kind == program::TypeKind::Composite && !r->is_union && r->num_components == 0 && r->packing < 0;
  };
  // A stored pointer type is a Pointer too (instanceof).
  const auto stored_pointer = [&](const program::VarType& t) -> const program::DataTypeRecord* {
    if (t.kind != program::VarType::Kind::Stored || t.id == 0) return nullptr;
    const program::DataTypeRecord* r = types.find(t.id);
    return r != nullptr && r->kind == program::TypeKind::Pointer ? r : nullptr;
  };
  const auto pointer_to_empty = [&](const program::VarType& t) {
    if (const program::DataTypeRecord* r = stored_pointer(t)) return r->target >= 0 && empty_structure(r->target);
    if (t.kind != program::VarType::Kind::Pointer || t.target == nullptr) return false;
    if (t.target->kind == program::VarType::Kind::Placeholder) return true;
    if (t.target->kind != program::VarType::Kind::Stored) return false;
    return empty_structure(t.target->id);
  };
  // createPointerToUndefinedDataType: a default pointer to undefined4 or undefined8 by its length.
  const auto pointer_to_undefined = [&](const program::VarType& t) {
    int length = t.size > 0 ? t.size : m_.program().pointer_size();
    if (const program::DataTypeRecord* r = stored_pointer(t)) length = r->length > 0 ? r->length : m_.program().pointer_size();
    edit::TypeSpec p;
    p.kind = edit::TypeSpec::Kind::Pointer;
    if (length == 4 || length == 8) {
      const DataTypePtr u = maker().builtin(length == 4 ? "Undefined4DataType" : "Undefined8DataType");
      if (u != nullptr && u->builtin != nullptr) p.target = std::make_shared<edit::TypeSpec>(edit::TypeSpec::of(*u->builtin));
    }
    return p;
  };
  std::vector<program::Variable> params = f->auto_params;
  params.insert(params.end(), f->params.begin(), f->params.end());
  const std::int64_t function_symbol = f->symbol != nullptr ? f->symbol->id : 0;
  for (const program::Variable& p : params) {
    check_canceled();
    if (p.name == "this") {
      // setParentNamespace(global): `this` loses its class's type while the decompiler looks.
      (void)write("Move Function", [&]() -> Result<void> { return m_.editor().move_symbol(function_symbol, 0); });
      continue;
    }
    if (!pointer_to_empty(p.type) || p.symbol == 0) continue;
    const edit::TypeSpec undefined = pointer_to_undefined(p.type);
    (void)write("Retype Parameter", [&]() -> Result<void> { return m_.editor().retype_variable(p.symbol, undefined, false, m_.editor().analysis_source()); });
  }
  const program::Variable ret = m_.model().functions().return_value(*f);
  if (pointer_to_empty(ret.type)) {
    const edit::TypeSpec undefined = pointer_to_undefined(ret.type);
    (void)write("Set Return Type", [&]() -> Result<void> { return m_.editor().set_return_type(f->id, undefined, m_.editor().analysis_source()); });
  }
}

void Recovery::update_class_member_structure(RecoveredClass& c, const DataType& structure) {
  edit::TypeMaker& tm = maker();
  if (c.computed_structure == nullptr) {
    c.computed_structure = tm.structure(c.class_path, c.name, tm.length(structure));
    for (const DataType::Component& comp : structure.components) {
      auto r = tm.replace_at_offset(*c.computed_structure, comp.offset, comp.type, tm.length(*comp.type), comp.name, comp.comment);
      if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
    }
    return;
  }
  DataType& computed = *c.computed_structure;
  if (tm.length(structure) > tm.length(computed)) {
    if (auto r = tm.grow(computed, tm.length(structure) - tm.length(computed)); !r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  }
  // hasEnoughUndefinedsOfAnyLengthAtOffset.
  const auto enough_undefineds = [&](int offset, int length) {
    const int end = offset + length;
    if (offset < 0 || length <= 0 || tm.length(computed) < end) return false;
    while (offset < end) {
      const std::optional<DataType::Component> comp = tm.component_containing(computed, offset);
      if (!comp) return true;  // undefined filler
      if (!is_undefined(*comp->type)) return false;
      offset = comp->offset + comp->length;
    }
    return true;
  };
  // clearLengthAtOffset.
  const auto clear_length = [&](int offset, int length) {
    if (tm.length(computed) < offset + length) return false;
    std::vector<int> offsets;
    const int end = offset + length;
    while (offset < end) {
      const std::optional<DataType::Component> comp = tm.component_containing(computed, offset);
      if (!comp) {
        offsets.push_back(offset);
        offset += 1;
        continue;
      }
      offsets.push_back(comp->offset);
      offset = comp->offset + comp->length;
    }
    if (offsets.empty()) return false;
    for (const int o : offsets) {
      if (const std::optional<DataType::Component> comp = tm.component_at(computed, o)) {
        if (auto r = tm.clear_component(computed, comp->ordinal); !r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
      }
    }
    return true;
  };
  const auto undefined1 = [](const DataType& t) { return is_undefined(t) && (t.kind == K::Default || simple_class(t) == "Undefined1DataType"); };
  for (const DataType::Component& comp : structure.components) {
    check_canceled();
    const DataTypePtr& type = comp.type;
    const int offset = comp.offset;
    const std::optional<DataType::Component> current = tm.component_containing(computed, offset);
    const DataTypePtr current_type = current ? current->type : edit::TypeMaker::default_type();
    if (same_type(current_type, type)) continue;
    const int length = tm.length(*type);
    const int current_length = current ? current->length : 1;
    if (type->kind == K::Pointer && edit::TypeMaker::name_of(*type) == c.name + " *") {
      auto pointer = tm.pointer(tm.builtin("VoidDataType"), length);
      if (!pointer) throw JavaException("java.lang.IllegalArgumentException", pointer.error().message);
      if (enough_undefineds(offset, tm.length(**pointer)) || length <= current_length) {
        if (auto r = tm.replace_at_offset(computed, offset, *pointer, length, comp.name, comp.comment); !r) {
          throw JavaException("java.lang.IllegalArgumentException", r.error().message);
        }
      }
      continue;
    }
    if (type->kind == K::Structure) {
      if (edit::TypeMaker::not_yet_defined(*type)) {
        if (is_undefined(*current_type)) {
          if (auto r = tm.replace_at_offset(computed, offset, tm.builtin("Undefined1DataType"), 1, comp.name, comp.comment); !r) {
            throw JavaException("java.lang.IllegalArgumentException", r.error().message);
          }
        }
        continue;
      }
      // hasReplaceableComponentsAtOffset.
      bool replaceable = true;
      for (const DataType::Component& inner : type->components) {
        const std::optional<DataType::Component> at = tm.component_at(computed, offset + inner.offset);
        if (!at) continue;
        if (same_type(inner.type, at->type)) continue;
        bool undefined1s = true;  // hasEnoughUndefined1sAtOffset
        for (int i = 0; i < tm.length(*inner.type); ++i) {
          const std::optional<DataType::Component> u = tm.component_at(computed, offset + inner.offset + i);
          if (u && !undefined1(*u->type)) undefined1s = false;
        }
        if (undefined1s) continue;
        if (tm.length(*inner.type) != at->length || !is_undefined(*at->type)) {
          replaceable = false;
          break;
        }
      }
      if (replaceable) {
        if (clear_length(offset, length)) {
          if (auto r = tm.replace_at_offset(computed, offset, type, length, comp.name, comp.comment); !r) {
            throw JavaException("java.lang.IllegalArgumentException", r.error().message);
          }
        }
        continue;
      }
    }
    if ((undefined1(*current_type) && !undefined1(*type)) || (is_undefined(*current_type) && !is_undefined(*type))) {
      if (enough_undefineds(offset, length) && clear_length(offset, length)) {
        if (auto r = tm.replace_at_offset(computed, offset, type, length, comp.name, comp.comment); !r) {
          throw JavaException("java.lang.IllegalArgumentException", r.error().message);
        }
      }
    }
  }
}

void Recovery::update_class_member_structure_undefineds(RecoveredClass& c, const std::vector<std::pair<std::int64_t, DataTypePtr>>& component_map) {
  edit::TypeMaker& tm = maker();
  for (const auto& [offset, type] : component_map) {
    if (type == nullptr) continue;
    if (tm.length(*c.computed_structure) < static_cast<int>(offset) + tm.length(*type)) continue;
    const bool u1 = is_undefined(*type) && tm.length(*type) == 1;
    if (!u1) continue;
    const DataTypePtr undefined1 = tm.builtin("Undefined1DataType");
    const std::optional<DataType::Component> comp = tm.component_at(*c.computed_structure, static_cast<int>(offset));
    if (comp && !same_type(comp->type, undefined1)) {
      if (auto r = tm.replace_at_offset(*c.computed_structure, static_cast<int>(offset), undefined1, 1, comp->name, comp->comment); !r) {
        throw JavaException("java.lang.IllegalArgumentException", r.error().message);
      }
    }
  }
}

void Recovery::get_structure_from_decompiler_pcode(ClassRef c, Address function, Address first_vftable_reference) {
  const std::shared_ptr<const decomp::DecodedFunction> d = decompile(function);
  if (d == nullptr || !d->tree) return;
  const decomp::DecodedFunction high = *d;
  const decomp::HighTree& tree = *high.tree;
  std::vector<int> variables;
  if (!high.locals.params.empty()) {
    const int sym = high.locals.params[0];
    if (sym >= 0 && static_cast<std::size_t>(sym) < high.locals.symbols.size()) {
      const int v = decomp::symbol_variable(tree, high.locals.symbols[static_cast<std::size_t>(sym)].id);
      if (v >= 0) variables.push_back(v);
    }
  }
  for (const decomp::HighOp& op : tree.ops) {
    if (op.code != kStoreOp || op.address != first_vftable_reference || op.inputs.size() < 2) continue;
    int input = op.inputs[1];
    const decomp::HighVarnode& vn = tree.varnodes[static_cast<std::size_t>(input)];
    if (vn.def >= 0 && tree.ops[static_cast<std::size_t>(vn.def)].code == kCastOp && !tree.ops[static_cast<std::size_t>(vn.def)].inputs.empty()) {
      input = tree.ops[static_cast<std::size_t>(vn.def)].inputs[0];
    }
    if (const int h = tree.varnodes[static_cast<std::size_t>(input)].high; h >= 0) variables.push_back(h);
  }
  const program::Function* f = function_record(function);
  if (f == nullptr) return;
  const std::optional<Address> wanted = vftable_address(first_vftable_reference);
  edit::AutoStructureOptions options;
  options.class_for_this = false;
  const edit::DecompileFor callee = [&](const program::Function& g) -> Result<decomp::DecodedFunction> {
    const std::shared_ptr<const decomp::DecodedFunction> dd = decompile(g.entry);
    if (dd == nullptr) return fail(Errc::Internal, "the decompiler failed");
    return *dd;
  };
  const auto assigned = [&](int vn) -> std::optional<Address> {
    for (int depth = 0; depth < 64 && vn >= 0; ++depth) {
      const decomp::HighVarnode& v = tree.varnodes[static_cast<std::size_t>(vn)];
      const auto to_addr = [&](std::uint64_t offset) -> std::optional<Address> {
        const program::AddressSpace* space = m_.program().default_data_space();
        if (space == nullptr || offset > space->max_offset()) return std::nullopt;
        const Address a{space, offset};
        return m_.program().block_at(a) != nullptr ? std::optional<Address>(a) : std::nullopt;
      };
      if (v.space != nullptr && v.space->type == program::SpaceType::Constant) return to_addr(v.offset);
      if (v.def < 0) return std::nullopt;
      const decomp::HighOp& def = tree.ops[static_cast<std::size_t>(v.def)];
      if (def.code == kCastOp || def.code == kCopyOp) {
        vn = def.inputs.empty() ? -1 : def.inputs[0];
        continue;
      }
      if (def.code != kPtrsubOp || def.inputs.size() < 2) return std::nullopt;
      return to_addr(tree.varnodes[static_cast<std::size_t>(def.inputs[1])].offset);
    }
    return std::nullopt;
  };
  for (const int h : variables) {
    check_canceled();
    const decomp::HighVariable& hv = tree.variables[static_cast<std::size_t>(h)];
    auto plan = edit::trace_structure(m_.editor(), m_.model().functions(), *f, high, {h, hv.representative, hv.instances}, callee, options, true);
    if (!plan) continue;
    std::vector<std::int64_t> stores, loads;
    std::optional<Address> stored;
    for (const edit::StructurePlan::Access& s : plan->stores) {
      if (!op_in_body(tree, *f, s.root, s.op)) continue;  // removePcodeOpsNotInFunction
      stores.push_back(s.offset);
      if (stored) continue;
      for (const decomp::HighOp& op : tree.ops) {
        if (op.uniq != s.op || op.code != kStoreOp || op.inputs.size() < 3) continue;
        if (const std::optional<Address> a = assigned(op.inputs[2]); a && vftable_to_class_.contains(*a)) stored = *a;
      }
    }
    for (const edit::StructurePlan::Access& l : plan->loads) {
      if (op_in_body(tree, *f, l.root, l.op)) loads.push_back(l.offset);
    }
    if (!stored || !wanted || *stored != *wanted) continue;
    // processStructure's structure: StructureDataType(size), populateStructure placing each of the
    // component map's types at its offset (none past the end).
    std::vector<std::pair<std::int64_t, DataTypePtr>> component_map;
    for (const edit::StructurePlan::Field& field : plan->fields) component_map.emplace_back(field.offset, data_type_of(field.type));
    if (plan->size > 0) {
      const DataTypePtr structure = maker().structure({"auto_structs"}, "astruct", static_cast<int>(plan->size));
      for (const auto& [offset, type] : component_map) {
        if (offset < 0 || type == nullptr) continue;
        if (plan->size < offset + maker().length(*type)) continue;
        auto r = maker().replace_at_offset(*structure, static_cast<int>(offset), type, maker().length(*type), std::nullopt, std::nullopt);
        (void)r;  // IllegalArgumentException: logged
      }
      if (!options_.trace_file.empty() && std::getenv("GERYON_CLASS_TRACE_STEPS") != nullptr) {
        // GeryonTrace.member: the structure and the component map merged, a JSON line each.
        std::string line = "{\"class\":\"" + class_name(*c) + "\",\"function\":\"" + program::ghidra_address_string(function) + "\",\"size\":" +
                           std::to_string(maker().length(*structure)) + ",\"fields\":[";
        bool first = true;
        for (const DataType::Component& comp : structure->components) {
          if (comp.type == nullptr || comp.type->kind == K::Default) continue;
          line += std::string(first ? "" : ",") + "[" + std::to_string(comp.offset) + "," + std::to_string(comp.length) + ",\"" + path_name(*comp.type) + "\"]";
          first = false;
        }
        line += "],\"map\":[";
        first = true;
        for (const auto& [offset, type] : component_map) {
          line += std::string(first ? "" : ",") + "[" + std::to_string(offset) + ",\"" + (type ? path_name(*type) : std::string("?")) + "\"]";
          first = false;
        }
        line += "]}\n";
        if (std::FILE* f = std::fopen((options_.trace_file + ".members").c_str(), "a")) {
          std::fwrite(line.data(), 1, line.size(), f);
          std::fclose(f);
        }
      }
      update_class_member_structure(*c, *structure);
      update_class_member_structure_undefineds(*c, component_map);
    }
    if (!function_to_store_ops_.contains(function)) function_to_store_ops_.put(function, stores);
    if (!function_to_load_ops_.contains(function)) function_to_load_ops_.put(function, loads);
    return;
  }
}

void Recovery::gather_class_member_data_info_for_function(ClassRef c, Address function) {
  const program::Function* f = function_record(function);
  if (f == nullptr) return;
  // What Java puts back: the parameters' types and sources, the return's, the namespace.
  std::vector<program::Variable> original = f->auto_params;
  original.insert(original.end(), f->params.begin(), f->params.end());
  const program::Variable original_return = m_.model().functions().return_value(*f);
  const int original_return_source = m_.model().functions().signature_source(*f);
  const std::int64_t original_namespace = f->symbol != nullptr ? parent_namespace(*f->symbol) : 0;
  const std::int64_t function_symbol = f->symbol != nullptr ? f->symbol->id : 0;
  temporarily_replace_empty_structures(function);
  // updateMapsAndClassMemberDataInfo.
  if (std::vector<Address>* refs = vftable_references_mut(function)) {
    std::ranges::sort(*refs);
    const Address first = (*refs)[0];
    const std::optional<Address> vftable = vftable_address(first);
    const ClassRef owner = vftable ? vftable_class(*vftable) : nullptr;
    if (owner == nullptr) throw JavaException("java.lang.NullPointerException", "no class for a vftable reference");
    if (owner == c) get_structure_from_decompiler_pcode(c, function, first);
  }
  // Put back what was changed.
  const program::Function* now = function_record(function);
  if (now == nullptr) return;
  if (now->symbol != nullptr && parent_namespace(*now->symbol) != original_namespace) {
    (void)write("Move Function", [&]() -> Result<void> { return m_.editor().move_symbol(function_symbol, original_namespace); });
  }
  now = function_record(function);
  std::vector<program::Variable> current = now->auto_params;
  current.insert(current.end(), now->params.begin(), now->params.end());
  const auto same_var_type = [](const program::VarType& a, const program::VarType& b) {
    if (a.kind != b.kind) return false;
    if (a.kind == program::VarType::Kind::Stored) return a.id == b.id;
    if (a.kind == program::VarType::Kind::Undefined) return a.size == b.size;
    if (a.kind == program::VarType::Kind::Pointer) return a.size == b.size && (a.target == nullptr) == (b.target == nullptr);
    return true;
  };
  for (std::size_t i = 0; i < current.size() && i < original.size(); ++i) {
    check_canceled();
    if (current[i].name == "this" || current[i].symbol == 0) continue;
    if (same_var_type(current[i].type, original[i].type)) continue;
    std::optional<edit::TypeSpec> type;
    if (original[i].type.kind == program::VarType::Kind::Stored) type = edit::TypeSpec::stored(original[i].type.id);
    if (!type) continue;
    (void)write("Retype Parameter", [&]() -> Result<void> { return m_.editor().retype_variable(current[i].symbol, *type, false, original[i].source); });
  }
  now = function_record(function);
  if (!same_var_type(m_.model().functions().return_value(*now).type, original_return.type) && original_return.type.kind == program::VarType::Kind::Stored) {
    (void)write("Set Return Type", [&]() -> Result<void> {
      return m_.editor().set_return_type(now->id, edit::TypeSpec::stored(original_return.type.id), original_return_source);
    });
  }
}

void Recovery::figure_out_class_data_members(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->has_vftable) continue;
    std::vector<Address> functions = c->constructor_list;
    functions.insert(functions.end(), c->destructor_list.begin(), c->destructor_list.end());
    functions.insert(functions.end(), c->indeterminate_list.begin(), c->indeterminate_list.end());
    functions.insert(functions.end(), c->inlined_constructor_list.begin(), c->inlined_constructor_list.end());
    for (const Address f : functions) {
      check_canceled();
      if (vftable_references(f) == nullptr) continue;
      if (is_inline_destructor_or_indeterminate_in_any_class(f)) continue;
      gather_class_member_data_info_for_function(c, f);
    }
  }
}

}  // namespace geryon::analysis::classes
