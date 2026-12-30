// What RTTIWindowsClassRecoverer.processDataTypes does once a class's structure is made: the
// class's constructors and destructors named into its namespace and their decompiler
// signatures committed, its vbtable applied and labeled, the inlined constructors and destructors
// commented and bookmarked, the undecided ones labeled, and the class's functions given the class
// structure for `this`, as RecoveredClassHelper does each.

#include <algorithm>

#include "classes/recovery.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

constexpr std::string_view kVbaseDestructorLabel = "vbase_destructor";
constexpr std::string_view kVbtableLabel = "vbtable";
constexpr std::string_view kDeletingDestructorLabel = "deleting_destructor";
constexpr std::string_view kBookmarkCategory = "RECOVERED CLASS";
constexpr std::string_view kInlineConstructorBookmark = "INLINED CONSTRUCTOR";
constexpr std::string_view kInlineDestructorBookmark = "INLINED DESTRUCTOR";
constexpr std::string_view kIndeterminateInlineBookmark = "INDETERMINATE INLINE";
constexpr int kPre = static_cast<int>(edit::CommentKind::Pre);
constexpr int kPlate = static_cast<int>(edit::CommentKind::Plate);

}  // namespace

bool Recovery::has_debug_symbols() {
  // isPDBLoadedInProgram: Program Information's "PDB Loaded".
  if (!has_debug_symbols_) {
    if (gcc_mode()) {
      // The script's GCC branches: a MinGW PE's stays false; an ELF's is isDwarfLoadedInProgram.
      const bool pe = m_.program().option("Program Information", "Executable Format").value_or("") == "Portable Executable (PE)";
      has_debug_symbols_ = !pe && m_.program().option("Program Information", "DWARF Loaded").value_or("false") == "true";
    } else {
      has_debug_symbols_ = m_.program().option("Program Information", "PDB Loaded").value_or("false") == "true";
    }
  }
  return *has_debug_symbols_;
}

void Recovery::commit_function(Address function) {
  if (!options_.commit_signatures) return;  // an option of the command
  const program::Function* f = function_record(function);
  if (f == nullptr || f->symbol == nullptr) return;
  const std::shared_ptr<const decomp::DecodedFunction> d = decompile(function);
  if (d == nullptr) return;  // "Couldn't commit params - null high function"
  const std::int64_t id = f->symbol->id;
  // DuplicateNameException and InvalidInputException are logged and the function left as it is.
  (void)write("Commit Params", [&]() -> Result<void> { return m_.editor().commit_analyzed_parameters(id, *d, true); });
}

std::vector<const program::Symbol*> Recovery::symbols_at(Address a) const {
  std::vector<const program::Symbol*> out;
  const auto& by_address = m_.model().symbols_by_address();
  const auto it = by_address.find(a);
  if (it == by_address.end()) return out;
  const program::SymbolTable& table = m_.model().symbols();
  for (const program::Symbol* s : it->second) {
    if (table.primary(*s)) out.insert(out.begin(), s);
    else out.push_back(s);
  }
  return out;
}

const program::Symbol* Recovery::symbol_named_at(Address a, const std::string& name, std::int64_t ns) const {
  for (const program::Symbol* s : symbols_at(a)) {
    if (symbol_name(*s) == name && parent_namespace(*s) == ns) return s;
  }
  return nullptr;
}

std::vector<const program::Symbol*> Recovery::symbols_by_name_at_address(Address a, const std::string& name) const {
  std::vector<const program::Symbol*> out;
  for (const program::Symbol* s : symbols_at(a)) {
    if (parent_namespace(*s) != 0) continue;
    const std::string n = symbol_name(*s);
    if (n == name || (name == kDeletingDestructorLabel && n.find(kDeletingDestructorLabel) != std::string::npos)) out.push_back(s);
  }
  return out;
}

void Recovery::create_new_symbol_at_function(Address function, const std::string& name, std::int64_t ns, bool set_primary) {
  const program::Function* f = function_record(function);
  if (f == nullptr || f->external) return;
  if (purecall_ && function == *purecall_) return;
  if (symbol_named_at(function, name, ns) != nullptr) return;
  const std::vector<const program::Symbol*> same = symbols_by_name_at_address(function, name);
  if (same.empty()) {
    // AddLabelCmd(entry, name, namespace, ANALYSIS); its failure ends this quietly.
    std::int64_t made = 0;
    auto r = write("Add Label", [&]() -> Result<void> {
      auto id = m_.editor().create_label(function, name, ns, m_.editor().analysis_source());
      if (!id) return std::unexpected(id.error());
      made = *id;
      return {};
    });
    if (!r) return;
    const program::Symbol* s = m_.model().symbols().find(made);
    if (set_primary && s != nullptr && !m_.model().symbols().primary(*s)) {
      (void)write("Set Primary Label", [&]() -> Result<void> { return m_.editor().set_label_primary(made); });
    }
    return;
  }
  for (const program::Symbol* s : same) {
    const std::int64_t id = s->id;
    auto r = write("Set Namespace", [&]() -> Result<void> { return m_.editor().move_symbol(id, ns); });
    if (!r) throw JavaException("ghidra.util.exception.DuplicateNameException", r.error().message);
  }
}

void Recovery::create_new_symbol_at_address(Address a, const std::string& name, std::int64_t ns) {
  if (symbol_named_at(a, name, ns) != nullptr) return;
  const std::vector<const program::Symbol*> same = symbols_by_name_at_address(a, name);
  if (same.empty()) {
    (void)write("Add Label", [&]() -> Result<void> {
      auto id = m_.editor().create_label(a, name, ns, m_.editor().analysis_source());
      if (!id) return std::unexpected(id.error());
      return {};
    });
    return;
  }
  for (const program::Symbol* s : same) {
    const std::int64_t id = s->id;
    auto r = write("Set Namespace", [&]() -> Result<void> { return m_.editor().move_symbol(id, ns); });
    if (!r) throw JavaException("ghidra.util.exception.DuplicateNameException", r.error().message);
  }
}

std::optional<std::string> Recovery::comment_at(Address a, int kind) const { return m_.model().comment_at(a, kind); }

void Recovery::set_comment(Address a, int kind, const std::string& text) {
  auto r = write("Set Comment", [&]() -> Result<void> { return m_.editor().set_comment(a, static_cast<edit::CommentKind>(kind), text); });
  if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
}

void Recovery::set_plate_comment(Address a, const std::string& text) { set_comment(a, kPlate, text); }

void Recovery::add_constructors_to_class_namespace(RecoveredClass& c, const TypePtr& class_struct) {
  const std::string class_name_ = c.name;
  std::optional<std::string> undefined;
  if (pointer_size_ == 4) undefined = "undefined4";
  if (pointer_size_ == 8) undefined = "undefined8";
  for (const Address constructor : std::vector<Address>(c.constructor_list)) {
    check_canceled();
    const program::Function* f = function_record(constructor);
    if (f == nullptr || f->external) continue;
    if (!has_debug_symbols()) create_new_symbol_at_function(constructor, class_name_, c.ns, true);
    // Commit what the decompiler knows first, so retyping doesn't overwrite it with the listing's.
    commit_function(constructor);
    const std::shared_ptr<const decomp::DecodedFunction> high = decompile(constructor);
    if (high == nullptr) {
      const std::string msg = "Decompiler Error: Failed to decompile function possibly due to the addition of class structure. ";
      auto r = write("Set Bookmark", [&]() -> Result<void> { return m_.editor().set_bookmark(constructor, "Error", "Decompiler Error", msg); });
      if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
      continue;
    }
    const decomp::HighType return_type = high->locals.return_type;
    const std::string return_name = decompiler_return_type(constructor).value_or("");
    const program::Function* now = function_record(constructor);
    if (now == nullptr || now->symbol == nullptr) continue;
    const std::int64_t id = now->symbol->id;
    // A Function ID match's return that isn't void or a pointer is made undefined, for the
    // decompiler to work out again.
    if (is_fid_function(constructor) && return_name != "void" && return_name.find('*') == std::string::npos && undefined) {
      const compat::BuiltinType* b = nullptr;
      for (const compat::BuiltinType& t : m_.program().profile().builtins) {
        if (t.name == *undefined) b = &t;
      }
      if (b != nullptr) {
        auto r = write("Set Return Type", [&]() -> Result<void> { return m_.editor().set_return_type(id, edit::TypeSpec::of(*b), m_.editor().analysis_source()); });
        if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
      }
    }
    // A pointer return is made a pointer to the class structure.
    if (return_name.find('*') != std::string::npos && class_struct != nullptr && class_struct->program_id) {
      const edit::TypeSpec high_spec = m_.editor().type_from_high(return_type);
      const bool same = high_spec.kind == edit::TypeSpec::Kind::Pointer && high_spec.target && high_spec.target->kind == edit::TypeSpec::Kind::Stored &&
                        high_spec.target->id == *class_struct->program_id && (high_spec.count == 0 || high_spec.count == pointer_size_);
      if (!same) {
        const edit::TypeSpec pointer = edit::TypeSpec::pointer(edit::TypeSpec::stored(*class_struct->program_id));
        auto r = write("Set Return Type", [&]() -> Result<void> { return m_.editor().set_return_type(id, pointer, m_.editor().analysis_source()); });
        if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
      }
    }
  }
}

void Recovery::add_destructors_to_class_namespace(RecoveredClass& c) {
  for (const Address destructor : std::vector<Address>(c.destructor_list)) {
    check_canceled();
    const program::Function* f = function_record(destructor);
    if (f == nullptr || f->external) continue;
    if (!has_debug_symbols()) create_new_symbol_at_function(destructor, "~" + c.name, c.ns, true);
    commit_function(destructor);
  }
}

void Recovery::add_non_this_destructors_to_class_namespace(RecoveredClass& c) {
  for (const Address destructor : std::vector<Address>(c.non_this_destructors)) {
    check_canceled();
    const program::Function* f = function_record(destructor);
    if (f == nullptr || f->external) continue;
    create_new_symbol_at_function(destructor, "~" + c.name, c.ns, false);
    commit_function(destructor);
  }
}

void Recovery::add_vbase_destructors_to_class_namespace(RecoveredClass& c) {
  if (!c.vbase_destructor) return;
  const program::Function* f = function_record(*c.vbase_destructor);
  if (f == nullptr || f->external) return;
  if (!has_debug_symbols()) create_new_symbol_at_function(*c.vbase_destructor, std::string(kVbaseDestructorLabel), c.ns, true);
  commit_function(*c.vbase_destructor);
}

void Recovery::add_vbtable_to_class_namespace(RecoveredClass& c) {
  if (!c.vbtable_address) return;
  create_new_symbol_at_address(*c.vbtable_address, std::string(kVbtableLabel), c.ns);
}

std::vector<Address> Recovery::sorted_list_of_ancestor_refs_in_function(Address function, ClassRef c) {
  // functionReferenceMap is never filled in Java, so the map is made each time.
  const AddressHashMap<ReferencedClassObject> map = reference_to_referenced_objects_map(c, function);
  std::vector<Address> out;
  for (const Address ref : map.keys()) {
    const ReferencedClassObject* o = map.get(ref);
    if (o != nullptr && std::ranges::find(c->class_hierarchy, o->containing) != c->class_hierarchy.end()) out.push_back(ref);
  }
  std::ranges::sort(out);
  return out;
}

std::optional<Address> Recovery::first_class_vftable_reference(ClassRef c, Address function) {
  std::vector<Address>* references = vftable_references_mut(function);
  if (references == nullptr) return std::nullopt;
  std::ranges::sort(*references);
  for (const Address ref : *references) {
    const std::optional<Address> vftable = vftable_address(ref);
    if (!vftable) continue;
    const ClassRef referenced = vftable_class(*vftable);
    if (referenced == nullptr) continue;
    if (referenced == c) return ref;
  }
  return std::nullopt;
}

void Recovery::create_inlined_constructor_comments(ClassRef c) {
  const std::string ns_name = namespace_name(c->ns, true);
  for (const Address inlined : std::vector<Address>(c->inlined_constructor_list)) {
    check_canceled();
    const std::vector<Address> refs = sorted_list_of_ancestor_refs_in_function(inlined, c);
    if (refs.empty()) continue;
    const Address at = refs[0];
    const std::string markup = ns_name + "::" + c->name;
    const std::optional<std::string> existing = comment_at(at, kPre);
    set_comment(at, kPre, (existing ? *existing + "\n" : std::string()) + "inlined constructor: " + markup);
    bookmark_address(at, std::string(kInlineConstructorBookmark) + " " + markup, std::string(kBookmarkCategory));
  }
}

void Recovery::create_inlined_destructor_comments(ClassRef c) {
  const std::string ns_name = namespace_name(c->ns, true);
  for (const Address destructor : std::vector<Address>(c->inlined_destructor_list)) {
    check_canceled();
    const std::optional<Address> ref = first_class_vftable_reference(c, destructor);
    if (!ref) continue;
    const std::string markup = ns_name + "::~" + c->name;
    set_comment(*ref, kPre, "inlined destructor: " + markup);
    bookmark_address(*ref, std::string(kInlineDestructorBookmark) + " " + markup, std::string(kBookmarkCategory));
  }
}

void Recovery::create_indeterminate_inline_comments(ClassRef c) {
  const std::string ns_name = namespace_name(c->ns, true);
  for (const Address containing : std::vector<Address>(c->indeterminate_inline_list)) {
    check_canceled();
    const std::optional<Address> ref = first_class_vftable_reference(c, containing);
    if (!ref) continue;
    const std::string markup = "inlined constructor or destructor (approx location) for " + ns_name;
    set_comment(*ref, kPre, markup);
    bookmark_address(*ref, std::string(kIndeterminateInlineBookmark) + " " + markup, std::string(kBookmarkCategory));
  }
}

void Recovery::create_indeterminate_labels(RecoveredClass& c) {
  for (const Address indeterminate : std::vector<Address>(c.indeterminate_list)) {
    check_canceled();
    const program::Function* f = function_record(indeterminate);
    if (f == nullptr || f->external) continue;
    if (!has_debug_symbols()) {
      create_new_symbol_at_function(indeterminate, c.name + "_Constructor_or_Destructor", c.ns, false);
      commit_function(indeterminate);
    }
  }
}

void Recovery::apply_vbtable_structure(RecoveredClass& c) {
  if (!c.vbtable_address || c.vbtable_structure == nullptr) return;
  const Address at = *c.vbtable_address;
  // clearListing(vbtable, vbtable.add(length)): a byte past it too, as Java has it.
  const int length = maker().length(*c.vbtable_structure);
  clear_listing(at, {at.space, at.offset + static_cast<std::uint64_t>(length)});
  const TypePtr stored = resolve_type(c.vbtable_structure);
  if (stored == nullptr || !stored->program_id) throw JavaException("java.lang.IllegalArgumentException", "no vbtable structure");
  create_data_of(at, edit::TypeSpec::stored(*stored->program_id));
  set_plate_comment(at, namespace_name(c.ns, true) + "::vbtable");
}

void Recovery::update_class_functions_not_using_new_class_structure(RecoveredClass& c, const TypePtr& class_struct) {
  if (class_struct == nullptr || !class_struct->program_id) return;
  const std::int64_t struct_id = *class_struct->program_id;
  const program::FunctionManager& functions = m_.model().functions();
  for (const program::Symbol* s : symbols_in(c.ns)) {
    check_canceled();
    if (!m_.model().symbols().primary(*s)) continue;
    const Address at = m_.model().symbols().record_address(*s);
    const program::Function* f = function_record(at);
    if (f == nullptr || f->thunked) continue;
    const program::PrototypeModel* convention = functions.known_convention(*f);
    if (convention == nullptr) continue;  // "no calling convention"
    if (!convention->has_this()) continue;
    const std::vector<program::Variable> params = functions.parameters(*f);
    if (params.empty()) continue;
    const program::VarType first = functions.data_type(params[0]);
    // `instanceof Pointer`: a pointer made here, or one stored in the program (a debug type's).
    if (first.kind == program::VarType::Kind::Stored) {
      const program::DataTypeRecord* t = m_.model().types().find(first.id);
      if (t == nullptr || t->kind != program::TypeKind::Pointer) continue;
      if (t->target == struct_id) continue;  // pointedToDt.equals(classStructure)
    } else {
      if (first.kind != program::VarType::Kind::Pointer) continue;
      if (first.target != nullptr && first.target->kind == program::VarType::Kind::Stored && first.target->id == struct_id) continue;
    }
    // An auto-parameter can't be changed: setDataType's InvalidInputException is logged.
    if (params[0].symbol == 0) continue;
    std::vector<edit::NewVariable> replaced;
    for (std::size_t i = 0; i < params.size(); ++i) {
      edit::NewVariable p;
      p.name = params[i].name;
      p.storage = params[i].storage;
      p.first_use = params[i].first_use;
      p.source = params[i].source;
      if (i == 0) {
        // ParameterDB.setDataType(pointer, ANALYSIS): the parameter keeps its own source (only the
        // signature's follows the change), and replaceParameters takes it as it is.
        p.type = edit::TypeSpec::pointer(edit::TypeSpec::stored(struct_id));
      } else {
        p.type = spec_of_var(params[i].type);
      }
      replaced.push_back(std::move(p));
    }
    const edit::FunctionUpdate update = f->custom_storage() ? edit::FunctionUpdate::CustomStorage : edit::FunctionUpdate::DynamicAllParams;
    const std::int64_t id = f->symbol->id;
    (void)write("Replace Parameters", [&]() -> Result<void> {
      return m_.editor().update_function(id, std::nullopt, std::nullopt, replaced, update, false, m_.editor().analysis_source());
    });
  }
}

namespace {

/// containsTemplate: a "<" and as many "<" as ">".
bool contains_template(const std::string& name) {
  if (name.find('<') == std::string::npos) return false;
  const auto opens = std::ranges::count(name, '<');
  const auto closes = std::ranges::count(name, '>');
  return opens > 0 && closes > 0 && opens == closes;
}

/// removeTemplate: from the first "<" to the last ">" left out, and the name's last character
/// with it (Java's substring(close, length - 1)).
std::string remove_template(const std::string& name) {
  const std::size_t open = name.find('<');
  if (open == std::string::npos) return name;
  const std::size_t close = name.rfind('>');
  if (close == std::string::npos) return name;
  const std::size_t end = name.size() - 1;
  return name.substr(0, open) + (close < end ? name.substr(close, end - close) : std::string());
}

/// getNewShortenedTemplateName: the name up to its n'th comma, then "...>"; the whole name where
/// it has fewer commas.
std::string new_shortened_template_name(const std::string& name, int comma_index) {
  std::size_t last = 0, next = 0;
  while (comma_index > 0) {
    next = name.find(',', last);
    if (next == std::string::npos) return name;
    last = next + 1;
    --comma_index;
  }
  return name.substr(0, next) + "...>";
}

}  // namespace

void Recovery::create_shortened_template_names_for_classes(const std::vector<ClassRef>& classes) {
  // getClassesWithTemplateNames: each templated class starts as name<...>.
  std::vector<ClassRef> templates;
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->shortened_template_name.empty()) {
      templates.push_back(c);
      continue;
    }
    if (contains_template(c->name)) {
      c->shortened_template_name = remove_template(c->name) + "<...>";
      templates.push_back(c);
    }
  }
  // mapTemplateClasses: by short name, then by parent namespace. Each group is settled on its own,
  // so the maps' orders don't matter.
  std::map<std::string, std::map<std::int64_t, std::vector<ClassRef>>> groups;
  for (const ClassRef c : templates) {
    const program::Symbol* ns = m_.model().symbols().find(c->ns);
    const std::int64_t parent = ns != nullptr ? parent_namespace(*ns) : 0;
    groups[c->shortened_template_name][parent].push_back(c);
  }
  for (auto& [short_name, by_namespace] : groups) {
    for (auto& [parent, same] : by_namespace) {
      check_canceled();
      if (same.size() == 1) continue;
      // processDuplicateTemplates: a template of one argument keeps its whole name.
      std::vector<ClassRef> to_process = same;
      for (const ClassRef c : same) {
        if (c->name.find(',') == std::string::npos) {
          c->shortened_template_name.clear();
          std::erase(to_process, c);
        }
      }
      if (to_process.empty()) continue;
      if (to_process.size() == 1) {
        to_process[0]->shortened_template_name = new_shortened_template_name(to_process[0]->name, 1);
        continue;
      }
      // More of each name, a comma at a time, until each is unique or whole.
      for (int comma_index = 1; !to_process.empty(); ++comma_index) {
        check_canceled();
        for (const ClassRef c : std::vector<ClassRef>(to_process)) {
          const std::string shorter = new_shortened_template_name(c->name, comma_index);
          if (shorter == c->name) {
            c->shortened_template_name.clear();
            std::erase(to_process, c);
            continue;
          }
          c->shortened_template_name = shorter;
        }
        if (to_process.size() == 1) {
          to_process.erase(to_process.begin());
          continue;
        }
        const std::vector<ClassRef> updated = to_process;
        for (const ClassRef c : updated) {
          std::vector<ClassRef> same_short;
          for (const ClassRef k : updated) {
            if (k->shortened_template_name == c->shortened_template_name) same_short.push_back(k);
          }
          if (same_short.size() == 1) std::erase(to_process, same_short[0]);
        }
      }
    }
  }
}

void Recovery::update_multi_vftable_labels(const std::vector<ClassRef>& classes) {
  // A class with more than one vftable: each labeled vftable_for_<Base> (the base's short name).
  for (const ClassRef c : classes) {
    check_canceled();
    if (c->vftable_addresses.size() < 2) continue;
    for (const Address vftable : c->vftable_addresses) {
      check_canceled();
      const ClassRef* base = c->vftable_to_base_class.get(vftable);
      if (base == nullptr || *base == nullptr) continue;
      const program::Symbol* primary = m_.model().primary_symbol(vftable);
      if (primary == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the vftable");
      const std::string name = std::string("vftable_for_") + ((*base)->shortened_template_name.find_first_not_of(" \t\n\r\f\v") != std::string::npos
                                                                     ? (*base)->shortened_template_name
                                                                     : (*base)->name);
      const std::int64_t id = primary->id;
      const int source = primary->source;
      auto r = write("Rename Symbol", [&]() -> Result<void> { return m_.editor().rename_symbol(id, name, source); });
      if (!r) throw JavaException("ghidra.util.exception.DuplicateNameException", r.error().message);
    }
  }
}

namespace {

constexpr std::string_view kScalarDeletingDestructor = "scalar_deleting_destructor";
constexpr std::string_view kVectorDeletingDestructor = "vector_deleting_destructor";

}  // namespace

void Recovery::fix_up_deleting_destructors(const std::vector<ClassRef>& classes) {
  std::vector<Address> processed;
  for (const ClassRef c : classes) {
    check_canceled();
    for (const Address function : std::vector<Address>(c->deleting_destructors)) {
      check_canceled();
      if (std::ranges::find(processed, function) != processed.end()) continue;
      const program::Function* f = function_record(function);
      if (f == nullptr) throw JavaException("java.lang.NullPointerException", "no function");
      // getBody().getNumAddressRanges: the ranges as an address set joins them.
      std::vector<std::pair<Address, Address>> ranges = f->body;
      std::ranges::sort(ranges);
      std::vector<std::pair<Address, Address>> joined;
      for (const auto& r : ranges) {
        if (!joined.empty() && joined.back().second.space == r.first.space && joined.back().second.offset + 1 >= r.first.offset) {
          if (r.second.offset > joined.back().second.offset) joined.back().second = r.second;
        } else {
          joined.push_back(r);
        }
      }
      if (joined.size() == 1) {
        fixup_contiguous_deleting_destructor_symbols(function);
        processed.push_back(function);
        continue;
      }
      if (joined.size() == 2) {
        const std::optional<Address> scalar = create_split_deleting_destructor_function(joined);
        if (!scalar) continue;
        fixup_split_deleting_destructor_symbols(function, *scalar);
        processed.push_back(function);
      }
    }
  }
}

void Recovery::fixup_contiguous_deleting_destructor_symbols(Address function) {
  const std::vector<const program::Symbol*> symbols = symbols_at(function);
  auto b = write("Create Bookmark", [&]() -> Result<void> {
    return m_.editor().set_bookmark(function, "Note", "Deleting Destructor Fixup", "Scalar and Vector Deleting Destructor");
  });
  if (!b) throw JavaException("java.lang.RuntimeException", b.error().message);
  for (const program::Symbol* s : symbols) {
    if (symbol_name(*s).find(kDeletingDestructorLabel) == std::string::npos) continue;
    const std::int64_t id = s->id;
    const int source = s->source;
    const std::int64_t ns = parent_namespace(*s);
    // DuplicateNameException, InvalidInputException and CircularDependencyException end it here.
    auto r = write("Fix Deleting Destructor", [&]() -> Result<void> {
      if (auto renamed = m_.editor().rename_symbol(id, std::string(kScalarDeletingDestructor), source); !renamed) return renamed;
      auto label = m_.editor().create_label(function, std::string(kVectorDeletingDestructor), 0, m_.editor().analysis_source());
      if (!label) return std::unexpected(label.error());
      return m_.editor().move_symbol(*label, ns);
    });
    if (!r) return;
  }
}

std::optional<Address> Recovery::create_split_deleting_destructor_function(const std::vector<std::pair<Address, Address>>& body) {
  if (body.size() != 2) return std::nullopt;
  // The first range's last instruction must jump to the second range's start.
  const std::optional<Address> containing = m_.model().containing(body[0].second);
  if (!containing) throw JavaException("java.lang.NullPointerException", "no instruction");
  const std::optional<std::string> flow = m_.model().flow_type_at(*containing);
  if (!flow) throw JavaException("java.lang.NullPointerException", "no instruction");
  if (!program::flow_type_info(*flow).jump) return std::nullopt;
  const Address second = body[1].first;
  const std::vector<Address> to = reference_from_addresses(*containing);
  if (std::ranges::find(to, second) == to.end()) return std::nullopt;
  const Address at = *containing;
  auto r = write("Set Flow Override", [&]() -> Result<void> { return m_.editor().set_flow_override(at, 3, m_.model()); });  // CALL_RETURN
  if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
  return create_function(second);
}

void Recovery::fixup_split_deleting_destructor_symbols(Address vector, Address scalar) {
  for (const program::Symbol* s : symbols_at(vector)) {
    if (symbol_name(*s).find(kDeletingDestructorLabel) == std::string::npos) continue;
    const std::int64_t id = s->id;
    const int source = s->source;
    const std::int64_t ns = parent_namespace(*s);
    auto r = write("Fix Deleting Destructor", [&]() -> Result<void> {
      if (auto renamed = m_.editor().rename_symbol(id, std::string(kVectorDeletingDestructor), source); !renamed) return renamed;
      auto label = m_.editor().create_label(scalar, std::string(kScalarDeletingDestructor), 0, m_.editor().analysis_source());
      if (!label) return std::unexpected(label.error());
      return m_.editor().move_symbol(*label, ns);
    });
    if (!r) break;
  }
  for (const auto& [at, text] : {std::pair{scalar, "Scalar Deleting Destructor"}, std::pair{vector, "Vector Deleting Destructor"}}) {
    const Address a = at;
    const std::string note = text;
    auto b = write("Create Bookmark", [&]() -> Result<void> { return m_.editor().set_bookmark(a, "Note", "Deleting Destructor Fixup", note); });
    if (!b) throw JavaException("java.lang.RuntimeException", b.error().message);
  }
}

void Recovery::bookmark_functions(const std::vector<ClassRef>& classes) {
  // The script's bookmarkFunctions: constructors, then destructors, then the undecided ones.
  const std::string category(kBookmarkCategory);
  for (const ClassRef c : classes) {
    for (const Address f : std::vector<Address>(c->constructor_list)) bookmark_address(f, "CONSTRUCTOR", category);
  }
  for (const ClassRef c : classes) {
    for (const Address f : std::vector<Address>(c->destructor_list)) bookmark_address(f, "DESTRUCTOR", category);
    for (const Address f : std::vector<Address>(c->non_this_destructors)) bookmark_address(f, "DESTRUCTOR", category);
  }
  for (const ClassRef c : classes) {
    for (const Address f : std::vector<Address>(c->indeterminate_list)) bookmark_address(f, "INDETERMINATE", category);
  }
}

}  // namespace geryon::analysis::classes
