// A class's vftable structures filled in: each slot a pointer to a function definition
// in the class's (or the ancestor's) /ClassDataTypes folder, made from the virtual function's own
// signature with `this` as void *; the virtual functions named vfunction<N>, deleting_destructor
// and clone into the class namespace; the structure applied at the vftable; and the pure virtual
// slots' definitions taken from a child's once every class is done. RecoveredClassHelper's
// fillInAndApplyVftableStructAndNameVfunctions, nameVfunctions and fixupPurecallFunctionDefs.

#include <algorithm>

#include "classes/recovery.hh"
#include "geryon/edit/data_type.hh"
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

using edit::DataType;
using K = edit::DataType::Kind;

constexpr std::string_view kDefaultVfunctionPrefix = "vfunction";
constexpr std::string_view kVfunctionComment = "virtual function #";
constexpr std::string_view kCloneLabel = "clone";
constexpr std::string_view kDeletingDestructorLabel = "deleting_destructor";
constexpr int kPlate = static_cast<int>(edit::CommentKind::Plate);

template <class T>
T must(Result<T> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  return std::move(*r);
}
void must(Result<void> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
}

/// A category path's elements, its delimiters unescaped.
std::vector<std::string> category_elements(std::string_view path) {
  std::vector<std::string> out;
  std::string part;
  for (std::size_t i = 1; i <= path.size(); ++i) {
    if (i == path.size() || (path[i] == '/' && path[i - 1] != '\\')) {
      if (!part.empty()) out.push_back(part);
      part.clear();
      continue;
    }
    if (path[i] == '\\' && i + 1 < path.size() && path[i + 1] == '/') continue;
    part += path[i];
  }
  return out;
}

}  // namespace

Recovery::TypePtr Recovery::var_data_type(const program::VarType& t) {
  edit::TypeMaker& tm = maker();
  switch (t.kind) {
    case program::VarType::Kind::Stored: {
      if (t.id == 0) return edit::TypeMaker::default_type();
      if (stored_views_ == nullptr) return must(tm.stored(t.id));
      auto [it, fresh] = stored_views_->try_emplace(t.id);
      if (fresh) it->second = must(tm.stored(t.id));
      return it->second;
    }
    case program::VarType::Kind::Undefined: return must(tm.undefined(t.size));
    case program::VarType::Kind::Void: return tm.builtin("ghidra.program.model.data.VoidDataType");
    case program::VarType::Kind::Pointer: {
      const TypePtr target = t.target != nullptr ? var_data_type(*t.target) : nullptr;
      return must(tm.pointer(target, t.size > 0 ? t.size : -1));
    }
    case program::VarType::Kind::Placeholder: {
      // createPlaceholderClassStruct: an empty structure, not in the program.
      TypePtr s = tm.structure(category_elements(t.category), t.name, 0);
      s->description = "PlaceHolder Class Structure";
      return s;
    }
  }
  return edit::TypeMaker::default_type();
}

Recovery::TypePtr Recovery::function_definition(Address function) {
  const program::Function* f = function_record(function);
  if (f == nullptr || f->symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no function at " + program::ghidra_address_string(function));
  const program::FunctionManager& functions = m_.model().functions();
  const program::Function& resolved = functions.resolved(*f);
  edit::TypeMaker& tm = maker();
  TypePtr def = tm.function({}, symbol_name(*f->symbol));
  def->description = comment_at(function, kPlate);  // Function.getComment
  // getReturn().getFormalDataType(), then setReturnType of the same (void allowed).
  must(tm.set_return(*def, var_data_type(functions.return_value(*f).type)));
  // getParameters(), auto-parameters too, each a ParameterDefinitionImpl of its getDataType.
  std::vector<DataType::Parameter> params;
  for (const program::Variable& v : functions.parameters(*f)) {
    std::optional<std::string> comment;
    if (v.symbol != 0) {
      if (const program::Symbol* s = m_.model().symbols().find(v.symbol)) comment = s->comment;
    }
    params.push_back(must(tm.parameter(v.name, var_data_type(functions.data_type(v)), comment)));
  }
  tm.set_arguments(*def, std::move(params));
  def->varargs = resolved.varargs();
  def->noreturn = resolved.noreturn();
  def->convention = functions.convention_name(*f);
  return def;
}

std::string Recovery::for_class_suffix(const std::string& vftable_structure_name) {
  // "_for_<Class>" of a class with more than one vftable, else empty.
  if (vftable_structure_name.find("_for_") == std::string::npos) return {};
  const std::size_t index = vftable_structure_name.find("for_");
  if (index == std::string::npos || index == 0) return {};
  return "_" + vftable_structure_name.substr(index);
}

bool Recovery::has_deleting_destructor_in_namespace(Address a, std::int64_t ns) const {
  for (const program::Symbol* s : symbols_at(a)) {
    if (symbol_name(*s).find(kDeletingDestructorLabel) != std::string::npos && parent_namespace(*s) == ns) return true;
  }
  return false;
}

bool Recovery::is_parent_namespace(std::int64_t ns, std::int64_t child_ns) const {
  const ClassRef parent = class_of(ns);
  if (parent == nullptr) return false;
  const ClassRef child = class_of(child_ns);
  if (child == nullptr || child == parent) return false;
  return std::ranges::find(child->class_hierarchy, parent) != child->class_hierarchy.end();
}

void Recovery::name_vfunctions(RecoveredClass& c, Address vftable, const std::string& vftable_structure_name) {
  const std::vector<std::optional<Address>>* vfunctions = c.virtual_functions(vftable);
  if (vfunctions == nullptr) return;
  const std::string suffix = for_class_suffix(vftable_structure_name);
  int table_entry = 1;
  for (const std::optional<Address>& slot : std::vector<std::optional<Address>>(*vfunctions)) {
    check_canceled();
    const int entry_number = table_entry++;
    bool set_primary = false;
    bool deleting_destructor = false;
    std::string name;
    if (slot && std::ranges::find(c.deleting_destructors, *slot) != c.deleting_destructors.end()) {
      name = std::string(kDeletingDestructorLabel) + suffix;
      set_primary = true;
      deleting_destructor = true;
    } else if (slot && std::ranges::find(c.clone_functions, *slot) != c.clone_functions.end()) {
      name = std::string(kCloneLabel) + suffix;
      set_primary = true;
    } else {
      name = std::string(kDefaultVfunctionPrefix) + std::to_string(entry_number) + suffix;
    }
    if (!slot) continue;  // a null slot (Java's vfunction.isExternal() throws)
    const Address vfunction = *slot;
    const program::Function* f = function_record(vfunction);
    if (f == nullptr) throw JavaException("java.lang.NullPointerException", "no function");
    if (f->external) continue;
    if (options_.make_vfunctions_thiscalls) make_function_thiscall(vfunction);
    f = function_record(vfunction);
    if (f == nullptr || f->symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no function symbol");
    const std::int64_t vfunction_namespace = parent_namespace(*f->symbol);
    if (has_deleting_destructor_in_namespace(vfunction, c.ns)) continue;
    if (!deleting_destructor && is_parent_namespace(vfunction_namespace, c.ns)) {
      const std::optional<std::string> plate = comment_at(vfunction, kPlate);
      std::string comment = namespace_name(vfunction_namespace, true) + " member function inherited by " + namespace_name(c.ns, true);
      if (plate) comment = *plate + "\n" + comment;
      set_plate_comment(vfunction, comment);
      continue;
    }
    if (f->symbol->source == m_.model().symbols().default_source || set_primary) create_new_symbol_at_function(vfunction, name, c.ns, set_primary);
    commit_function(vfunction);
  }
}

std::vector<std::string> Recovery::category_path_for_function_signature(const std::string& function_def_name, const RecoveredClass& c, Address vftable) {
  // The class path of the highest ancestor that has the function in its vftable.
  if (!c.has_parent_class) return c.class_path;
  // getAncestorsWithVirtualFunctions: the hierarchy's classes with a vftable (the class too).
  if (std::ranges::none_of(c.class_hierarchy, [](ClassRef k) { return k->has_vftable; })) return c.class_path;
  if (c.multiple_inheritance || (c.single_inheritance && c.inherits_virtual_ancestor)) {
    const ClassRef* parent = c.vftable_to_base_class.get(vftable);
    if (parent == nullptr || *parent == nullptr) return c.class_path;
    return (*parent)->class_path;
  }
  for (std::size_t i = 1; i < c.class_hierarchy.size(); ++i) {
    check_canceled();
    const ClassRef ancestor = c.class_hierarchy[i];
    if (auto found = maker().find(ancestor->class_path, function_def_name); found && *found != nullptr) return ancestor->class_path;
  }
  return c.class_path;
}

std::optional<Address> Recovery::child_virtual_function(const RecoveredClass& c, int number) {
  // A child's vftable for this class, its function at that slot whose first parameter is `this`.
  std::optional<Address> non_this;
  if (c.child_classes.empty()) return std::nullopt;
  for (const ClassRef child : c.child_classes) {
    check_canceled();
    if (child->vftable_addresses.empty()) continue;
    for (const Address child_vftable : child->vftable_addresses) {
      const ClassRef* base = child->vftable_to_base_class.get(child_vftable);
      if (base == nullptr || *base == nullptr) continue;
      if (*base != &c) continue;
      const std::vector<std::optional<Address>>* vfunctions = child->virtual_functions(child_vftable);
      if (vfunctions == nullptr || static_cast<int>(vfunctions->size()) < number) continue;
      const std::optional<Address>& slot = (*vfunctions)[static_cast<std::size_t>(number - 1)];
      if (!slot) continue;  // a null slot (a fix to Ghidra's script)
      const program::Function* f = function_record(*slot);
      if (f == nullptr) throw JavaException("java.lang.NullPointerException", "no function");
      const std::vector<program::Variable> params = m_.model().functions().parameters(*f);
      if (params.empty()) continue;
      if (params[0].name == "this") return *slot;
      non_this = *slot;
    }
  }
  return non_this;
}

void Recovery::fill_in_and_apply_vftable_struct_and_name_vfunctions(RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers) {
  edit::TypeMaker& tm = maker();
  for (const Address vftable : std::vector<Address>(c.vftable_addresses)) {
    check_canceled();
    const auto pointer = vf_pointers.find(vftable);
    if (pointer == vf_pointers.end() || pointer->second == nullptr) continue;  // "vftablePointerDataType is null"
    const TypePtr& empty = pointer->second->target;
    const std::string structure_name = empty->name;
    const TypePtr found = must(tm.find(empty->category, structure_name));
    if (found == nullptr || !found->program_id) throw JavaException("java.lang.ClassCastException", "no vftable structure " + structure_name);
    const std::int64_t structure_id = *found->program_id;
    if (!has_debug_symbols()) name_vfunctions(c, vftable, structure_name);

    const std::vector<std::optional<Address>>* listed = c.virtual_functions(vftable);
    const std::vector<std::optional<Address>> vfunctions = listed != nullptr ? *listed : std::vector<std::optional<Address>>{};
    // The slots, added to the structure in one write once they're all worked out: Java adds each
    // as it goes, but nothing reads the structure meanwhile, and adding one at a time rewrites
    // all of a big vftable's members each time. Each definition is made as its slot comes, as a
    // later slot looks for it by name.
    struct Slot {
      std::int64_t def = 0;  ///< the function definition, 0 for a null pointer (to DEFAULT)
      std::string name;
      std::optional<std::string> comment;
    };
    std::vector<Slot> slots;
    int vfunction_number = 1;
    // The types the slots' functions use, viewed once for them all: each definition's resolve
    // only adds types, so what they use stays as it was (as Java's live ones do).
    std::map<std::int64_t, TypePtr> views;
    stored_views_ = &views;
    struct Unview {
      std::map<std::int64_t, TypePtr>*& at;
      ~Unview() { at = nullptr; }
    } unview{stored_views_};
    for (const std::optional<Address>& slot : vfunctions) {
      check_canceled();
      if (!slot) {
        // A pointer to DataType.DEFAULT, "null pointer". Here it's a slot, numbered as the slots
        // after it are looked up in a child's list (getChildVirtualFunction) and named
        // (nameVfunctions): Java numbers the slots after it one short, so a pure slot takes another
        // slot's signature.
        slots.push_back({0, "null pointer", std::nullopt});
        ++vfunction_number;
        continue;
      }
      const Address vfunction = *slot;
      const program::Function* f = function_record(vfunction);
      if (f == nullptr || f->symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no function");
      const std::string suffix = for_class_suffix(structure_name);
      const std::string vfunction_name = symbol_name(*f->symbol);
      std::string def_name = vfunction_name;
      if (const std::size_t at = def_name.find(suffix); !suffix.empty() && at != std::string::npos && at > 0) def_name = def_name.substr(0, at);

      std::vector<std::string> class_path = category_path_for_function_signature(def_name, c, vftable);

      // The comment's prefix: the class the function's namespace is, by its short name.
      std::string prefix;
      const program::Symbol* primary = m_.model().primary_symbol(vfunction);
      const std::int64_t parent = primary != nullptr ? parent_namespace(*primary) : 0;
      if (parent != 0) {
        const ClassRef owner = class_of(parent);
        if (owner == nullptr) {
          prefix = namespace_name(parent, false);
        } else if (!owner->shortened_template_name.empty() && options_.short_template_names) {
          prefix = owner->shortened_template_name;
        } else {
          prefix = owner->name;
        }
      }
      std::string comment = std::string(kVfunctionComment) + std::to_string(vfunction_number);
      if (!suffix.empty()) {
        const std::size_t index = suffix.find("for_");
        if (index != std::string::npos && index > 0) comment += " for parent class " + suffix.substr(index + 4);
      }

      std::string name_field = vfunction_name;
      TypePtr def = function_definition(vfunction);
      if (vfunction_name != def_name) def->name = def_name;
      // The Itanium ABI's deleted virtual function (__cxa_deleted_virtual) is no more the class's
      // own than a pure one; its slot is named and commented as such. A child's slot can only be
      // deleted too, so no child's signature is looked for.
      const bool deleted_virtual = name_field.find("deleted_virtual") != std::string::npos;
      if (name_field.find("purecall") != std::string::npos || name_field.find("pure_virtual") != std::string::npos || deleted_virtual) {
        name_field = std::string(kDefaultVfunctionPrefix) + std::to_string(vfunction_number);
        // A child's signature for it, where there is one.
        if (const std::optional<Address> child = deleted_virtual ? std::nullopt : child_virtual_function(c, vfunction_number)) {
          def = function_definition(*child);
          const program::Symbol* child_symbol = m_.model().primary_symbol(*child);
          if (child_symbol != nullptr && child_symbol->source != m_.model().symbols().default_source) name_field = symbol_name(*child_symbol);
        }
        def->name = name_field;
        comment = c.name + (deleted_virtual ? " deleted " : " pure ") + comment;
      }
      // A thiscall's `this` as void *, so the definition serves the whole class family.
      if (!def->parameters.empty() && def->parameters[0].name == "this") {
        def->parameters[0].type = must(tm.pointer(tm.builtin("ghidra.program.model.data.VoidDataType")));
        def->parameters[0].length = -1;
      }

      // createFunctionSignaturePointerDataType: the definition of that name in the class path if
      // there's one, else this one put there.
      std::int64_t def_id = 0;
      if (auto existing = tm.find(class_path, def->name); existing && *existing != nullptr && (*existing)->program_id) {
        def_id = *(*existing)->program_id;
      } else {
        def->category = class_path;
        const TypePtr stored = resolve_type(def);
        if (stored == nullptr || !stored->program_id) throw JavaException("java.lang.IllegalArgumentException", "no function definition " + def->name);
        def_id = *stored->program_id;
      }
      // A function in no class (purecall, __cxa_deleted_virtual) has no prefix, and its comment
      // no leading space.
      slots.push_back({def_id, name_field, prefix.empty() ? comment : prefix + " " + comment});
      ++vfunction_number;
    }
    stored_views_ = nullptr;
    if (!slots.empty()) {
      auto r = write("Fill Vftable", [&]() -> Result<void> {
        return m_.editor().edit_stored_composite(structure_id, [&](edit::TypeMaker& em, DataType& s) -> Result<void> {
          for (const Slot& k : slots) {
            edit::DataTypePtr target = edit::TypeMaker::default_type();
            if (k.def != 0) {
              auto stored = em.stored(k.def);
              if (!stored) return std::unexpected(stored.error());
              target = *stored;
            }
            auto ptr = em.pointer(target);
            if (!ptr) return std::unexpected(ptr.error());
            if (auto a = em.add(s, *ptr, pointer_size_, k.name, k.comment); !a) return a;
          }
          return {};
        });
      });
      if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
      tm.forget_views();
    }

    // Packed (it is already), then applied over what's at the vftable.
    const TypePtr filled = must(tm.stored(structure_id));
    const int length = tm.length(*filled);
    clear_listing(vftable, {vftable.space, vftable.offset + static_cast<std::uint64_t>(length - 1)});
    create_data_of(vftable, edit::TypeSpec::stored(structure_id));
  }
}

void Recovery::fixup_purecall_function_defs() {
  if (!purecall_) return;
  // getPurecallRefs: a HashSet of the references' from addresses, to purecall and its thunks.
  AddressHashMap<bool> refs;
  for (const Address from : references_to(*purecall_)) refs.put(from, true);
  for (const Address thunk : function_thunk_addresses(*purecall_)) {
    for (const Address from : references_to(thunk)) refs.put(from, true);
  }
  edit::TypeMaker& tm = maker();
  std::vector<Address> processed;
  for (const Address from : refs.keys()) {
    check_canceled();
    const program::DefinedData* data = m_.model().defined_data_containing(from);
    if (data == nullptr) continue;
    const program::DataTypeRecord* type = m_.model().types().find(data->type);
    if (type == nullptr || type->name.find("vftable") == std::string::npos) continue;
    const Address vftable = data->address;
    if (std::ranges::find(processed, vftable) != processed.end()) continue;
    const ClassRef* owner = vftable_to_class_.get(vftable);
    const ClassRef c = owner != nullptr ? *owner : nullptr;
    const TypePtr structure = must(tm.whole(data->type));
    if (structure->kind != K::Structure) throw JavaException("java.lang.ClassCastException", "not a structure");
    int vfunction_number = 1;
    for (const DataType::Component& component : std::vector<DataType::Component>(structure->components)) {
      check_canceled();
      // A null slot's member has no comment, and isn't pure (Java's getComment().contains
      // throws); it still counts as a slot.
      if (component.comment && component.comment->find("pure") != std::string::npos) {
        if (c == nullptr) throw JavaException("java.lang.NullPointerException", "no class for the vftable");
        const std::optional<Address> child = child_virtual_function(*c, vfunction_number);
        // "Cannot get associated vfunction": Java's continue skips the count too, so the slots after
        // it are looked up one number short.
        if (!child) continue;
        TypePtr fresh = function_definition(*child);
        if (fresh->parameters.empty()) throw JavaException("java.lang.ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
        fresh->parameters[0].type = must(tm.pointer(tm.builtin("ghidra.program.model.data.VoidDataType")));
        fresh->parameters[0].length = -1;
        // The pure slot's own definition takes the child's arguments and return.
        if (component.type == nullptr || component.type->kind != K::Pointer || component.type->target == nullptr ||
            component.type->target->kind != K::Function || !component.type->target->program_id) {
          throw JavaException("java.lang.ClassCastException", "not a function definition pointer");
        }
        const std::int64_t def_id = *component.type->target->program_id;
        TypePtr updated = must(tm.whole(def_id));
        auto copy = std::make_shared<DataType>(*updated);
        copy->program_id.reset();
        tm.set_arguments(*copy, fresh->parameters);
        must(tm.set_return(*copy, fresh->target != nullptr ? fresh->target : edit::TypeMaker::default_type()));
        auto r = write("Update Function Definition", [&]() -> Result<void> { return tm.replace_stored_with(def_id, copy); });
        if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
      }
      ++vfunction_number;
    }
    processed.push_back(vftable);
  }
}

}  // namespace geryon::analysis::classes
