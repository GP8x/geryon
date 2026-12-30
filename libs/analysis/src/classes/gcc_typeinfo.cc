// RTTIGccClassRecoverer's typeinfo objects: the typeinfo structures it makes and
// applies, the classes' names read from their typeinfo-name strings, and their bases
// (createTypeinfoStructs 2300-2472, names 2844-3200, structures 3549-3672, bases 2518-2710).

#include <algorithm>
#include <cctype>
#include <cstring>

#include "gcc.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/compat/compat.hh"
#include "geryon/demangle/gnu.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "recovery.hh"

namespace geryon::analysis::classes {

namespace {

constexpr const char* kClassTypeInfoStructure = "ClassTypeInfoStructure";
constexpr const char* kSiClassTypeInfoStructure = "SiClassTypeInfoStructure";
constexpr const char* kVmiClassTypeInfoStructure = "VmiClassTypeInfoStructure";
constexpr const char* kBaseClassTypeInfoStructure = "BaseClassTypeInfoStructure";
constexpr const char* kClassDataFolder = "ClassDataTypes";
constexpr int kPlate = static_cast<int>(edit::CommentKind::Plate);

template <class T>
T must(Result<T> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
  return std::move(*r);
}
void must(Result<void> r) {
  if (!r) throw JavaException("java.lang.IllegalArgumentException", r.error().message);
}

std::string hex(std::uint64_t v) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  do {
    out.insert(out.begin(), digits[v & 0xf]);
    v >>= 4;
  } while (v != 0);
  return out;
}

}  // namespace

// --- the structures (3549-3672) ---------------------------------------------------------------

bool Recovery::gcc_has_external_relocations() {
  // hasExternalRelocations (3225-3242): a WARNING bookmark "EXTERNAL Relocation…", given an
  // EXTERNAL block.
  if (gcc_external_block() == nullptr) return false;
  const auto marks = m_.program().bookmarks();
  if (!marks) return false;
  for (const program::Bookmark& b : *marks) {
    if (b.type == "Warning" && b.category.starts_with("EXTERNAL Relocation")) return true;
  }
  return false;
}

Recovery::TypePtr Recovery::gcc_pointer_typedef(const TypePtr& target) {
  // new PointerTypedef(null, target, -1, dtm, componentOffset): auto-named from its pointer and
  // its component offset, in the pointer's category (the root).
  edit::TypeMaker& tm = maker();
  const TypePtr pointer = must(tm.pointer(target));
  const int offset = gcc_->component_offset;
  std::string name = edit::TypeMaker::name_of(*pointer);
  if (offset != 0) name += " __((offset(0x" + hex(static_cast<std::uint64_t>(offset)) + ")))";
  TypePtr td = must(tm.typedef_type({}, name, pointer));
  td->auto_named = true;
  td->component_offset = offset;
  return td;
}

Recovery::TypePtr Recovery::gcc_class_typeinfo_structure() {
  // createClassTypeInfoStructure (3549-3574): its first field's type depends on whether any
  // "EXTERNAL Relocation" bookmark exists, the others' never do (a slip kept).
  if (gcc_->class_typeinfo_structure) return gcc_->class_typeinfo_structure;
  edit::TypeMaker& tm = maker();
  TypePtr s = tm.structure({kClassDataFolder}, kClassTypeInfoStructure, 0);
  const TypePtr first = gcc_has_external_relocations() ? gcc_pointer_typedef(nullptr) : gcc_pointer_typedef(must(tm.pointer(nullptr)));
  must(tm.add(*s, first, -1, std::string("classTypeinfoPtr"), std::nullopt));
  must(tm.add(*s, must(tm.pointer(tm.builtin("ghidra.program.model.data.CharDataType"))), -1, std::string("typeinfoName"), std::nullopt));
  tm.set_packing_enabled(*s, true);
  gcc_->class_typeinfo_structure = s;
  return s;
}

Recovery::TypePtr Recovery::gcc_si_class_typeinfo_structure() {
  // createSiClassTypeInfoStructure (3576-3598).
  if (gcc_->si_class_typeinfo_structure) return gcc_->si_class_typeinfo_structure;
  edit::TypeMaker& tm = maker();
  TypePtr s = tm.structure({kClassDataFolder}, kSiClassTypeInfoStructure, 0);
  must(tm.add(*s, gcc_pointer_typedef(nullptr), -1, std::string("classTypeinfoPtr"), std::nullopt));
  must(tm.add(*s, must(tm.pointer(tm.builtin("ghidra.program.model.data.CharDataType"))), -1, std::string("typeinfoName"), std::nullopt));
  must(tm.add(*s, must(tm.pointer(gcc_class_typeinfo_structure())), -1, std::string("baseClassTypeInfoPtr"), std::nullopt));
  tm.set_packing_enabled(*s, true);
  gcc_->si_class_typeinfo_structure = s;
  return s;
}

Recovery::TypePtr Recovery::gcc_base_class_typeinfo_structure() {
  // createBaseClassTypeInfoStructure (3600-3636): the class typeinfo pointer, then bit-fields on
  // a long (32-bit) or longlong (64-bit), in the memory's byte order.
  if (gcc_->base_class_typeinfo_structure) return gcc_->base_class_typeinfo_structure;
  edit::TypeMaker& tm = maker();
  TypePtr s = tm.structure({kClassDataFolder}, kBaseClassTypeInfoStructure, 0);
  const int offset_bits = pointer_size_ == 8 ? 56 : 24;
  const TypePtr base = pointer_size_ == 8 ? tm.builtin("ghidra.program.model.data.LongLongDataType") : tm.builtin("ghidra.program.model.data.LongDataType");
  must(tm.add(*s, must(tm.pointer(gcc_class_typeinfo_structure())), -1, std::string("classTypeinfoPtr"), std::nullopt));
  const auto bits = [&](int size, const char* name) { must(tm.add_bitfield(*s, base, size, std::string(name), std::string(name))); };
  if (m_.program().big_endian()) {
    bits(offset_bits, "baseClassOffset");
    bits(1, "isPublicBase");
    bits(1, "isVirtualBase");
    bits(6, "unused");
  } else {
    bits(1, "isVirtualBase");
    bits(1, "isPublicBase");
    bits(6, "unused");
    bits(offset_bits, "baseClassOffset");
  }
  tm.set_packing_enabled(*s, true);
  gcc_->base_class_typeinfo_structure = s;
  return s;
}

Recovery::TypePtr Recovery::gcc_vmi_class_typeinfo_structure(int bases) {
  // createVmiClassTypeInfoStructure (3638-3672).
  edit::TypeMaker& tm = maker();
  TypePtr s = tm.structure({kClassDataFolder}, kVmiClassTypeInfoStructure + std::to_string(bases), 0);
  const TypePtr uint = tm.builtin("ghidra.program.model.data.UnsignedIntegerDataType");
  must(tm.add(*s, gcc_pointer_typedef(nullptr), -1, std::string("classTypeinfoPtr"), std::nullopt));
  must(tm.add(*s, must(tm.pointer(tm.builtin("ghidra.program.model.data.CharDataType"))), -1, std::string("typeinfoName"), std::nullopt));
  must(tm.add(*s, uint, -1, std::string("flags"), std::nullopt));
  must(tm.add(*s, uint, -1, std::string("numBaseClasses"), std::nullopt));
  const TypePtr base = gcc_base_class_typeinfo_structure();
  if (auto array = tm.array(base, bases, tm.length(*base)); array) {
    if (auto added = tm.add(*s, *array, -1, std::string("baseClassPtrArray"), std::nullopt); !added) {
      // IllegalArgumentException, caught and logged.
    }
  }
  tm.set_packing_enabled(*s, true);
  return s;
}

std::optional<Recovery::TypePtr> Recovery::gcc_get_or_create_vmi_typeinfo_structure(Address typeinfo) {
  // getOrCreateVmiTypeinfoStructure (2814-2842).
  const std::optional<std::int32_t> bases = read_int(Address{typeinfo.space, typeinfo.offset + static_cast<std::uint64_t>(2 * pointer_size_ + 4)});
  if (!bases || *bases <= 0) return std::nullopt;
  if (auto existing = maker().find({kClassDataFolder}, kVmiClassTypeInfoStructure + std::to_string(*bases)); existing && *existing != nullptr) return *existing;
  return gcc_vmi_class_typeinfo_structure(*bases);
}

bool Recovery::gcc_apply_typeinfo_structure(const TypePtr& structure, Address a) {
  // applyTypeinfoStructure (2799-2812): cleared over its length, then created; null on a
  // CodeUnitInsertionException.
  try {
    const int length = maker().length(*structure);
    clear_listing(a, Address{a.space, a.offset + static_cast<std::uint64_t>(length - 1)});
    const TypePtr resolved = resolve_type(structure);
    if (!resolved || !resolved->program_id) return false;
    create_data_of(a, edit::TypeSpec::stored(*resolved->program_id));
    return true;
  } catch (const JavaException&) {
    return false;
  }
}

// --- reading the structures --------------------------------------------------------------------

bool Recovery::gcc_is_typeinfo_struct(const program::DefinedData* d) const {
  // isTypeinfoStruct: a structure whose name has "ClassTypeInfoStructure" in it.
  if (d == nullptr) return false;
  const program::DataTypeRecord* t = m_.model().types().find(d->type);
  for (int depth = 0; t != nullptr && t->kind == program::TypeKind::Typedef && depth < 32; ++depth) t = m_.model().types().find(t->target);
  if (t == nullptr || t->kind != program::TypeKind::Composite || t->is_union) return false;
  return t->name.find(kClassTypeInfoStructure) != std::string::npos;
}

std::optional<std::string> Recovery::gcc_typeinfo_structure_name(Address a) {
  // getTypeinfoStructure: the structure's name, where isTypeinfoStruct.
  const program::DefinedData* d = defined_data_at(a);
  if (!gcc_is_typeinfo_struct(d)) return std::nullopt;
  return base_data_type_name(*d);
}

bool Recovery::gcc_has_existing_typeinfo_structure(Address a) {
  // hasExistingTypeinfoStructure (2774-2797): a structure in /ClassDataTypes whose name has
  // "ClassTypeInfoStructure" in it (not through a typedef).
  const program::DefinedData* d = defined_data_at(a);
  if (d == nullptr) return false;
  const program::DataTypeRecord* t = m_.model().types().find(d->type);
  if (t == nullptr || t->kind != program::TypeKind::Composite || t->is_union) return false;
  if (t->name.find(kClassTypeInfoStructure) == std::string::npos) return false;
  return m_.model().types().category_path(t->category).starts_with(std::string("/") + kClassDataFolder + "/");
}

bool Recovery::gcc_can_contain_pointer(Address a) {
  // canContainPointer (2723-2763): undefined bytes there, or a pointer already, and no symbol
  // inside.
  const auto data_here = [&](Address x) -> int {
    // -1: nothing (no memory, or an instruction over it); 0: undefined; 1: defined data.
    if (m_.program().block_at(x) == nullptr) return -1;
    if (m_.model().instruction_over(x)) return -1;
    if (m_.model().defined_data_containing(x) != nullptr) return 1;
    return 0;
  };
  const program::DefinedData* at = defined_data_at(a);
  if (at == nullptr) {
    // getDataAt: undefined data here, unless it's inside defined data or an instruction.
    if (data_here(a) != 0) return false;
  } else {
    // Data.isPointer: its base type (through typedefs) is a pointer.
    const program::DataTypeRecord* t = m_.model().types().find(at->type);
    for (int depth = 0; t != nullptr && t->kind == program::TypeKind::Typedef && depth < 32; ++depth) t = m_.model().types().find(t->target);
    if (t != nullptr && t->kind == program::TypeKind::Pointer) return true;
  }
  for (int offset = 0; offset < pointer_size_; ++offset) {
    check_canceled();
    const Address x{a.space, a.offset + static_cast<std::uint64_t>(offset)};
    if (data_here(x) != 0) return false;
    if (offset == 0) continue;
    if (!symbols_at(x).empty()) return false;
  }
  return true;
}

std::optional<std::string> Recovery::gcc_defined_string_at(Address a) {
  // getDefinedStringAt (3120-3141): a "string" there (StringDataType; a TerminatedCString isn't
  // equivalent), read for its length.
  const program::DefinedData* d = defined_data_at(a);
  if (d == nullptr) return std::nullopt;
  if (base_data_type_name(*d) != "string") return std::nullopt;
  const std::vector<std::uint8_t> b = m_.model().bytes(a, static_cast<std::size_t>(d->length));
  std::string out;
  for (const std::uint8_t c : b) {
    if (c == 0) break;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

std::optional<std::string> Recovery::gcc_string_from_memory(Address a) {
  // getStringFromMemory (3143-3154): printable ASCII up to a NUL.
  std::string out;
  Address x = a;
  while (true) {
    const std::vector<std::uint8_t> b = m_.model().bytes(x, 1);
    if (b.size() != 1) return std::nullopt;
    if (b[0] >= 32 && b[0] < 127) {
      out.push_back(static_cast<char>(b[0]));
      x = Address{x.space, x.offset + 1};
      continue;
    }
    if (b[0] == 0 && !out.empty()) return out;
    return std::nullopt;
  }
}

bool Recovery::gcc_has_string_at_typeinfo_name_location(Address typeinfo) {
  // hasStringAtTypeinfoNameLocation (2479-2502).
  const std::optional<Address> name = pointer_at(Address{typeinfo.space, typeinfo.offset + static_cast<std::uint64_t>(pointer_size_)});
  if (!name) return false;
  if (gcc_defined_string_at(*name)) return true;
  return gcc_string_from_memory(*name).has_value();
}

std::optional<Address> Recovery::gcc_typeinfo_name_address(Address typeinfo) {
  // getTypeinfoNameAddress (3083-3107): the second component's single referenced address.
  if (!gcc_typeinfo_structure_name(typeinfo)) return std::nullopt;
  return single_referenced_address(Address{typeinfo.space, typeinfo.offset + static_cast<std::uint64_t>(pointer_size_)});
}

bool Recovery::gcc_is_typeinfo_name_string(const std::string& mangled) {
  // isTypeinfoNameString (3058-3081): the GNU demangler makes a "typeinfo-name" of it.
  demangle::GnuOptions options;
  options.only_known_patterns = true;
  const std::string request = demangle::gnu_request(mangled, options);
  if (request.empty()) return false;
  if (!gcc_->demangler) gcc_->demangler = std::make_unique<demangle::GnuProcess>(m_.install(), options);
  auto answers = gcc_->demangler->demangle({request});
  if (!answers || !(*answers)[0]) return false;
  static const demangle::Replacements replacements = demangle::load_replacements(m_.install());
  try {
    const demangle::NodePtr d = demangle::finish_gnu(mangled, *(*answers)[0], options, replacements);
    return d != nullptr && d->name() == "typeinfo-name";
  } catch (const demangle::ParseError&) {
    return false;
  }
}

bool Recovery::gcc_create_string(Address a, int length) {
  // createString: a TerminatedCString, what's in the way cleared.
  auto r = write("Create Data", [&]() -> Result<void> {
    auto made = m_.editor().apply_data(a, builtin_spec("TerminatedCString"), m_.model(), edit::ClearData::All, length);
    if (!made) return std::unexpected(made.error());
    return {};
  });
  return r.has_value();
}

const program::Symbol* Recovery::gcc_create_demangled_typeinfo_symbol(Address typeinfo) {
  // createDemangledTypeinfoSymbol (2844-2960).
  const std::optional<Address> name_at = gcc_typeinfo_name_address(typeinfo);
  if (!name_at) return nullptr;
  bool existing = false;
  std::optional<std::string> mangled = gcc_defined_string_at(*name_at);
  if (mangled) existing = true;
  if (!existing) mangled = gcc_string_from_memory(*name_at);
  if (!mangled) return nullptr;
  std::string label = *mangled;
  if (label.starts_with("*")) label = mangled->substr(1);
  if (label.starts_with(".rdata$")) label = mangled->substr(7);
  label = "_ZTS" + label;
  if (!gcc_is_typeinfo_name_string(label)) return nullptr;
  if (!existing) (void)gcc_create_string(*name_at, static_cast<int>(mangled->size()));
  (void)gcc_create_label(*name_at, label, 0);
  (void)analysis::demangle_at(m_, *name_at, label);
  const program::Symbol* name_symbol = primary_symbol_at(*name_at);
  if (name_symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no typeinfo-name symbol");
  const std::int64_t name_id = name_symbol->id;
  std::int64_t ns = parent_namespace(*name_symbol);
  // Two typeinfos of one class and name: the second's goes into "<Name>DUPE".
  if (symbols_named_in(symbol_name(*name_symbol), ns, true).size() > 1) {
    const program::Symbol* n = m_.model().symbols().find(ns);
    const std::int64_t parent = n != nullptr ? parent_namespace(*n) : 0;
    const std::optional<std::int64_t> dupe = gcc_get_or_create_namespace(namespace_name(ns, false) + "DUPE", parent);
    if (!dupe) return nullptr;
    auto moved = write("Set Namespace", [&]() -> Result<void> { return m_.editor().move_symbol(name_id, *dupe); });
    if (!moved) return nullptr;
  }
  const program::Symbol* now = m_.model().symbols().find(name_id);
  const std::int64_t class_ns = now != nullptr ? parent_namespace(*now) : 0;
  if (class_ns == 0) return nullptr;
  const program::Symbol* made = gcc_create_label(typeinfo, kTypeinfoLabel, class_ns);
  const std::int64_t made_id = made->id;
  (void)write("Set Primary Label", [&]() -> Result<void> {
    auto r = m_.editor().set_primary(made_id);
    if (!r) return std::unexpected(r.error());
    return {};
  });
  set_plate_comment(typeinfo, std::string("typeinfo for ") + namespace_name(class_ns, true));
  return m_.model().symbols().find(made_id);
}

program::AddressSet Recovery::gcc_special_typeinfos_address_set() {
  // getSpecialTypeinfosAddrSet (3245-3290): the special vtables' fields Java reads are never set,
  // so only the special typeinfos' own structures count. Each range ends at its last byte;
  // Java's goes one past, which drops a typeinfo just after a special one (i686 MinGW's Bat).
  program::AddressSet out;
  for (int i = 0; i < 3; ++i) {
    if (!gcc_->special_typeinfo[i]) continue;
    const program::DefinedData* d = m_.model().defined_data_containing(*gcc_->special_typeinfo[i]);
    if (d == nullptr) continue;
    if (data_type_name(*d).find(kSiClassTypeInfoStructure) == std::string::npos) continue;
    out.add(d->address, Address{d->address.space, d->address.offset + static_cast<std::uint64_t>(d->length) - 1});
  }
  return out;
}

std::vector<GccTypeinfo*> Recovery::gcc_create_typeinfo_structs(const std::vector<GccTypeinfo*>& specials, const std::vector<GccVtable*>& special_vtables) {
  // createTypeinfoStructs (2300-2472).
  const TypePtr class_structure = gcc_class_typeinfo_structure();
  const TypePtr si_structure = gcc_si_class_typeinfo_structure();
  (void)gcc_base_class_typeinfo_structure();
  std::vector<GccTypeinfo*> typeinfos(specials);
  for (GccTypeinfo* t : specials) {
    check_canceled();
    if (!t->in_program_memory) continue;
    if (!gcc_apply_typeinfo_structure(si_structure, t->address)) continue;
    gcc_->typeinfo_structure_type[t->address] = kSiClassTypeInfoStructure;
  }
  const program::MemoryBlock* idata = nullptr;
  for (const program::MemoryBlock& b : m_.program().blocks()) {
    if (b.name == ".idata") idata = &b;
  }
  const program::AddressSet specials_set = gcc_special_typeinfos_address_set();
  for (GccVtable* special : special_vtables) {
    check_canceled();
    const Address ref = special->vfunction_top ? *special->vfunction_top : special->address;
    for (const Address typeinfo : gcc_all_references_to(ref)) {
      check_canceled();
      if (const program::MemoryBlock* b = m_.program().block_at(typeinfo); b != nullptr && code_block(*b)) continue;
      if (specials_set.contains(typeinfo)) continue;
      if (gcc_has_existing_typeinfo_structure(typeinfo)) continue;
      if (idata != nullptr && typeinfo.space == idata->start.space && typeinfo.offset >= idata->start.offset && typeinfo.offset <= idata->end().offset) continue;
      if (!gcc_can_contain_pointer(typeinfo)) continue;
      if (!gcc_has_string_at_typeinfo_name_location(typeinfo)) continue;
      bool made = false;
      std::string inherited;
      const std::string special_name = special->class_ns ? namespace_name(*special->class_ns, false) : std::string();
      if (special_name == kClassTypeinfoNamespace) {
        inherited = kClassTypeinfoNamespace;
        gcc_->typeinfo_structure_type[typeinfo] = kClassTypeInfoStructure;
        made = gcc_apply_typeinfo_structure(class_structure, typeinfo);
      } else if (special_name == kSiClassTypeinfoNamespace) {
        inherited = kSiClassTypeinfoNamespace;
        gcc_->typeinfo_structure_type[typeinfo] = kSiClassTypeInfoStructure;
        made = gcc_apply_typeinfo_structure(si_structure, typeinfo);
      } else if (special_name == kVmiClassTypeinfoNamespace) {
        inherited = kVmiClassTypeinfoNamespace;
        gcc_->typeinfo_structure_type[typeinfo] = kVmiClassTypeInfoStructure;
        if (const std::optional<TypePtr> vmi = gcc_get_or_create_vmi_typeinfo_structure(typeinfo)) made = gcc_apply_typeinfo_structure(*vmi, typeinfo);
      }
      if (!made) continue;
      // api.getSymbolAt: the primary symbol.
      const program::Symbol* symbol = primary_symbol_at(typeinfo);
      // A MinGW linker's label isn't the typeinfo's name: a section's (.rdata$), as Java
      // knows, or an auto-import fixup's (__fu<n>_, ld's at a field it patches: a typeinfo's vptr
      // where libstdc++ is a DLL), which Java takes for one.
      const auto fixup = [](const std::string& name) {
        if (!name.starts_with("__fu")) return false;
        std::size_t i = 4;
        while (i < name.size() && std::isdigit(static_cast<unsigned char>(name[i])) != 0) ++i;
        return i > 4 && i < name.size() && name[i] == '_';
      };
      if (symbol == nullptr || symbol->source == m_.model().symbols().default_source || symbol_name(*symbol).starts_with(".rdata$") ||
          fixup(symbol_name(*symbol))) {
        symbol = gcc_create_demangled_typeinfo_symbol(typeinfo);
        // createTypeinfoSymbolFromNonMangledString can't make one (its string's length is always
        // empty, 3029-3044), so nothing more is tried.
        if (symbol == nullptr) continue;
      }
      if (symbol_name(*symbol) == kTypeinfoLabel) {
        (void)promote_to_class_namespace(parent_namespace(*symbol));
        const program::Symbol* again = m_.model().symbols().find(symbol->id);
        GccTypeinfo* t = gcc_create_typeinfo(again != nullptr ? *again : *symbol, false);
        if (inherited.empty()) continue;
        t->inherited_special_ns = special->class_ns;
        t->inherited_special_name = inherited;
        typeinfos.push_back(t);
      }
    }
  }
  // Those that inherit none of the three special typeinfos go (the special ones themselves too).
  std::vector<GccTypeinfo*> kept;
  std::map<Address, GccTypeinfo*> by_address;  // a HashMap: only looked up
  for (GccTypeinfo* t : typeinfos) {
    check_canceled();
    if (!t->inherited_special_ns) continue;
    by_address[t->address] = t;
    kept.push_back(t);
  }
  gcc_update_typeinfos_with_bases(kept, by_address);
  // The library typeinfos the bases met, after the program's, so their classes are made.
  for (GccTypeinfo* t : gcc_->library_order) kept.push_back(t);
  return kept;
}

// --- bases (2518-2710) --------------------------------------------------------------------------

void Recovery::gcc_update_typeinfos_with_bases(std::vector<GccTypeinfo*>& typeinfos, const std::map<Address, GccTypeinfo*>& by_address) {
  std::vector<GccTypeinfo*> invalid;
  for (GccTypeinfo* t : typeinfos) {
    check_canceled();
    if (t->special) continue;
    if (gcc_in_external_block(t->address)) {
      invalid.push_back(t);
      continue;
    }
    const std::string& name = t->inherited_special_name;
    if (name == kClassTypeinfoNamespace) continue;
    if (name == kSiClassTypeinfoNamespace) {
      if (!gcc_update_si_typeinfo(*t, by_address)) invalid.push_back(t);
      continue;
    }
    if (name == kVmiClassTypeinfoNamespace) {
      if (!gcc_update_vmi_typeinfo(*t, by_address)) invalid.push_back(t);
    }
  }
  std::erase_if(typeinfos, [&](GccTypeinfo* t) { return std::ranges::find(invalid, t) != invalid.end(); });
}

bool Recovery::gcc_update_si_typeinfo(GccTypeinfo& t, const std::map<Address, GccTypeinfo*>& by_address) {
  if (!gcc_is_typeinfo_struct(defined_data_at(t.address))) {
    throw JavaException("java.lang.IllegalArgumentException", program::ghidra_address_string(t.address) + " is not a typeinfo structure");
  }
  const Address pointer{t.address.space, t.address.offset + static_cast<std::uint64_t>(2 * pointer_size_)};
  const std::optional<Address> base = referenced_address(pointer);
  if (!base) return false;
  const auto it = by_address.find(*base);
  GccTypeinfo* found = it != by_address.end() ? it->second : gcc_library_typeinfo(*base);
  if (found == nullptr) return false;
  t.bases.push_back(BaseTypeinfo{found, 0, true, false, 0});
  return true;
}

GccTypeinfo* Recovery::gcc_library_typeinfo(Address a) {
  if (!options_.library_bases) return nullptr;
  if (const auto it = gcc_->library_typeinfos.find(a); it != gcc_->library_typeinfos.end()) return it->second;
  // Outside the program's own memory: the EXTERNAL block, or where nothing is initialized.
  const program::MemoryBlock* block = m_.program().block_at(a);
  if (block != nullptr && !gcc_in_external_block(a) && block->initialized()) return nullptr;
  const program::Symbol* symbol = nullptr;
  for (const program::Symbol* s : symbols_at(a)) {
    if (symbol_name(*s) == kTypeinfoLabel && parent_namespace(*s) != 0) {
      symbol = s;
      break;
    }
  }
  if (symbol == nullptr) return nullptr;
  (void)promote_to_class_namespace(parent_namespace(*symbol));
  const program::Symbol* again = m_.model().symbols().find(symbol->id);
  GccTypeinfo* t = gcc_create_typeinfo(again != nullptr ? *again : *symbol, false);
  t->library = true;
  t->in_program_memory = false;
  t->inherited_special_name = kClassTypeinfoNamespace;  // its own bases unknown: none
  gcc_->library_typeinfos[a] = t;
  gcc_->library_order.push_back(t);
  return t;
}

bool Recovery::gcc_update_vmi_typeinfo(GccTypeinfo& t, const std::map<Address, GccTypeinfo*>& by_address) {
  if (!gcc_is_typeinfo_struct(defined_data_at(t.address))) {
    throw JavaException("java.lang.IllegalArgumentException", program::ghidra_address_string(t.address) + " is not a structure");
  }
  // getVmiInheritanceFlag and getVmiNumBaseClasses: the two unsigned ints after the name.
  const Address flags_at{t.address.space, t.address.offset + static_cast<std::uint64_t>(2 * pointer_size_)};
  t.inheritance_flag = static_cast<std::int64_t>(static_cast<std::uint32_t>(read_int(flags_at).value_or(0)));
  const int bases = static_cast<int>(static_cast<std::uint32_t>(read_int(Address{flags_at.space, flags_at.offset + 4}).value_or(0)));
  const Address array{flags_at.space, flags_at.offset + 8};
  for (int i = 0; i < bases; ++i) {
    check_canceled();
    const Address entry{array.space, array.offset + static_cast<std::uint64_t>(i * 2 * pointer_size_)};
    const std::optional<Address> base = referenced_address(entry);
    if (!base) return false;
    const auto it = by_address.find(*base);
    GccTypeinfo* found = it != by_address.end() ? it->second : gcc_library_typeinfo(*base);
    if (found == nullptr) return false;
    const std::int64_t value = long_value_at(Address{entry.space, entry.offset + static_cast<std::uint64_t>(pointer_size_)});
    const bool is_virtual = (value & 0x1) == 1;
    const bool is_public = ((value & 0x2) >> 1) == 1;
    const std::int64_t mask = pointer_size_ == 4 ? static_cast<std::int64_t>(0xffffff00LL) : static_cast<std::int64_t>(0xffffffffffffff00ULL);
    const std::int64_t offset = (value & mask) >> 8;
    t.bases.push_back(BaseTypeinfo{found, i, is_public, is_virtual, offset});
  }
  return true;
}

}  // namespace geryon::analysis::classes
