// A program with a PDB. As Ghidra's script does, the class's structure from the debug information
// is found (retrieveExistingClassStructures) and the constructors and destructors are taken from
// their names (assignConstructorsAndDestructorsUsingExistingName) rather than worked out. Unlike
// Ghidra, which builds a second structure for the class in /ClassDataTypes, the PDB's structure
// stays the class's: the vftable structures and their slots' definitions go beside it, in its
// folder, and its member where RTTI puts a vftable pointer is typed as one only where that member
// is a stand-in (undefined bytes, a plain pointer, the PDB applicator's padding); a real member
// stays unless the overwrite policy lets analysis replace what was imported.

#include <algorithm>

#include "classes/recovery.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/edit/type_maker.hh"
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

constexpr std::string_view kVftablePointerField = "vftablePtr";

bool is_undefined_builtin(const DataType& t) {
  return t.kind == K::BuiltIn && t.builtin != nullptr && std::string_view(t.builtin->class_name).find(".Undefined") != std::string_view::npos;
}

/// A member that stands in for what the PDB didn't say: undefined bytes, a pointer to nothing in
/// particular, or the PDB applicator's padding.
bool is_stand_in(const DataType::Component& c) {
  if (c.name && c.name->starts_with("_padding")) return true;
  if (c.type == nullptr || c.type->kind == K::Default || is_undefined_builtin(*c.type)) return true;
  if (c.type->kind == K::Pointer) {
    const DataTypePtr& to = c.type->target;
    if (to == nullptr || to->kind == K::Default || is_undefined_builtin(*to)) return true;
    if (to->kind == K::BuiltIn && to->builtin != nullptr && std::string_view(to->builtin->class_name) == "ghidra.program.model.data.VoidDataType") return true;
  }
  return false;
}

}  // namespace

void Recovery::retrieve_existing_class_structures(const std::vector<ClassRef>& classes) {
  // RTTIClassRecoverer.retrieveExistingClassStructures: the first defined structure of the
  // class's name (findDataTypes' order), else a constructor's or destructor's `this` type when it
  // points to a structure of the class's name.
  edit::TypeMaker& tm = maker();
  for (const ClassRef c : classes) {
    check_canceled();
    auto named = tm.find_data_types(c->name);
    if (!named) throw JavaException("java.lang.RuntimeException", named.error().message);
    for (const DataTypePtr& t : *named) {
      if (t == nullptr || t->kind != K::Structure || !t->program_id || edit::TypeMaker::not_yet_defined(*t)) continue;
      c->existing_structure = *t->program_id;
      break;
    }
    for (const Address f : std::vector<Address>(c->constructor_and_destructor_list)) {
      check_canceled();
      if (c->existing_structure) break;
      const program::Function* function = function_record(f);
      if (function == nullptr || function->symbol == nullptr || parent_namespace(*function->symbol) != c->ns) continue;
      const std::vector<program::Variable> params = m_.model().functions().parameters(*function);
      if (params.empty()) continue;
      const program::VarType type = m_.model().functions().data_type(params[0]);
      // `instanceof Pointer`: made here, or stored in the program (a debug type's own pointer).
      std::int64_t target = -1;
      if (type.kind == program::VarType::Kind::Stored) {
        const program::DataTypeRecord* p = m_.model().types().find(type.id);
        if (p == nullptr || p->kind != program::TypeKind::Pointer) continue;
        target = p->target;
      } else {
        if (type.kind != program::VarType::Kind::Pointer || type.target == nullptr || type.target->kind != program::VarType::Kind::Stored) continue;
        target = type.target->id;
      }
      const program::DataTypeRecord* r = m_.model().types().find(target);
      if (r == nullptr || r->name != c->name || r->kind != program::TypeKind::Composite || r->is_union) continue;
      auto whole = tm.stored(r->id);
      if (!whole || *whole == nullptr || edit::TypeMaker::not_yet_defined(**whole)) continue;
      c->existing_structure = r->id;
    }
    if (c->existing_structure) {
      // The class's own types go beside its structure, in a folder of the class's name.
      const program::DataTypeRecord* r = m_.model().types().find(*c->existing_structure);
      if (r != nullptr) {
        // The category path's elements, its delimiters unescaped.
        const std::string path = m_.model().types().category_path(r->category);
        std::vector<std::string> folder;
        std::string part;
        for (std::size_t i = 1; i <= path.size(); ++i) {
          if (i == path.size() || (path[i] == '/' && path[i - 1] != '\\')) {
            if (!part.empty()) folder.push_back(part);
            part.clear();
            continue;
          }
          if (path[i] == '\\' && i + 1 < path.size() && path[i + 1] == '/') continue;
          part += path[i];
        }
        folder.push_back(r->name);
        c->class_path = std::move(folder);
      }
    }
  }
}

void Recovery::assign_constructors_and_destructors_using_existing_name(const std::vector<ClassRef>& classes) {
  // RecoveredClassHelper.assignConstructorsAndDestructorsUsingExistingName: from the undecided,
  // the class's own functions named as the class or ~ the class; another class's named by the PDB
  // dropped.
  const program::SymbolTable& table = m_.model().symbols();
  for (const ClassRef c : classes) {
    check_canceled();
    std::vector<Address>& list = c->indeterminate_list;
    for (auto it = list.begin(); it != list.end();) {
      const program::Function* f = function_record(*it);
      if (f == nullptr || f->symbol == nullptr) {
        ++it;
        continue;
      }
      if (parent_namespace(*f->symbol) != c->ns) {
        it = f->symbol->source == table.imported_source ? list.erase(it) : it + 1;
        continue;
      }
      const std::string name = symbol_name(*f->symbol);
      if (name == c->name) {
        const Address function = *it;
        it = list.erase(it);
        add_constructor_to_class(c, function);
        continue;
      }
      if (name == "~" + c->name) {
        const Address function = *it;
        it = list.erase(it);
        add_destructor_to_class(c, function);
        continue;
      }
      ++it;
    }
  }
}

Recovery::TypePtr Recovery::use_existing_class_structure(RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers) {
  // The PDB's structure is the class's; each vftable pointer RTTI places in it is typed
  // where the member there is a stand-in, or anything where analysis may replace what's imported.
  const std::int64_t id = *c.existing_structure;
  edit::TypeMaker& tm = maker();
  const edit::OverwriteRow* row = m_.editor().writer_row();
  const bool replace_imported = row == nullptr || row->allows(edit::ItemState::Imported);
  std::vector<std::pair<int, Address>> offsets = c.class_offset_to_vftable;
  std::ranges::sort(offsets, {}, &std::pair<int, Address>::first);
  for (const auto& [offset, vftable] : offsets) {
    check_canceled();
    const auto pointer = vf_pointers.find(vftable);
    if (pointer == vf_pointers.end() || pointer->second == nullptr || pointer->second->target == nullptr || !pointer->second->target->program_id) continue;
    const std::int64_t vftable_struct = *pointer->second->target->program_id;
    tm.forget_views();
    auto whole = tm.whole(id);
    if (!whole || *whole == nullptr) continue;
    const DataType& s = **whole;
    const int length = pointer_size_;
    if (offset < 0 || offset + length > tm.length(s)) continue;
    // What's over the pointer's bytes, whole: a member reaching past them, or a structure, isn't
    // replaced.
    std::vector<DataType::Component> over;
    bool fits = true;
    for (const DataType::Component& k : s.components) {
      if (k.offset + std::max(k.length, 1) <= offset || k.offset >= offset + length) continue;
      if (k.offset < offset || k.offset + k.length > offset + length) fits = false;
      over.push_back(k);
    }
    if (!fits) continue;
    // A base class's subobject (DWARF's super_Shape, a PDB's base member) is a structure there, not
    // the vptr's stand-in: it stays, its own vptr inside it.
    if (std::ranges::any_of(over, [](const DataType::Component& k) {
          return k.type != nullptr && (k.type->kind == K::Structure || k.type->kind == K::Union);
        })) {
      continue;
    }
    // Already the pointer: nothing to do.
    if (over.size() == 1 && over[0].offset == offset && over[0].type != nullptr && over[0].type->kind == K::Pointer && over[0].type->target != nullptr &&
        over[0].type->target->program_id == vftable_struct) {
      continue;
    }
    const bool stand_ins = std::ranges::all_of(over, is_stand_in);
    if (!stand_ins && !replace_imported) continue;
    std::string name(kVftablePointerField);
    if (over.size() == 1 && over[0].name && !over[0].name->empty() && !over[0].name->starts_with("_padding") && !over[0].name->starts_with("field")) name = *over[0].name;
    const edit::TypeSpec spec = edit::TypeSpec::pointer(edit::TypeSpec::stored(vftable_struct));
    auto r = write("Type the vftable pointer", [&]() -> Result<void> {
      if (s.packing >= 0) {
        // Packed: the first member takes the pointer, the others go.
        std::vector<int> drop;
        for (std::size_t i = 1; i < over.size(); ++i) drop.push_back(over[i].ordinal);
        if (!drop.empty()) {
          if (auto d = m_.editor().delete_composite_components(id, drop); !d) return d;
        }
        if (over.empty()) return m_.editor().insert_composite_component(id, 0, spec, length, name, std::nullopt);
        return m_.editor().replace_composite_component(id, over[0].ordinal, spec, length, name, over[0].comment);
      }
      return m_.editor().replace_struct_component(id, offset, spec, length, name, std::nullopt);
    });
    if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
    tm.forget_views();
  }
  return must_stored(id);
}

Recovery::TypePtr Recovery::must_stored(std::int64_t id) {
  maker().forget_views();
  auto t = maker().stored(id);
  if (!t) throw JavaException("java.lang.RuntimeException", t.error().message);
  return *t;
}

}  // namespace geryon::analysis::classes
