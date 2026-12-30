// RTTIGccClassRecoverer's discovery: the special typeinfos and vtables, the
// direct-reference map, and Vtable's setup, in Java's order (Ghidra 12.2's
// Decompiler/ghidra_scripts/classrecovery/RTTIGccClassRecoverer.java and Vtable.java, line
// numbers theirs).

#include "gcc.hh"

#include <algorithm>
#include <set>
#include <cstring>

#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/types.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/search.hh"
#include "geryon/program/symbols.hh"
#include "recovery.hh"

namespace geryon::analysis::classes {

namespace {
constexpr int kPlate = static_cast<int>(edit::CommentKind::Plate);

/// A java.util.HashSet<Address>: an address already in it changes nothing.
class AddressHashSet {
 public:
  void add(Address a) {
    if (seen_.insert(a).second) order_.add(a);
  }
  [[nodiscard]] std::vector<Address> keys() const { return order_.keys(); }

 private:
  std::set<Address> seen_;
  JavaHashOrder order_;
};
}  // namespace

int GccTypeinfo::num_direct_virtual_bases() const {
  int n = 0;
  for (const BaseTypeinfo& b : bases) n += b.is_virtual ? 1 : 0;
  return n;
}

std::vector<const BaseTypeinfo*> GccTypeinfo::all_base_typeinfos() const {
  // GccTypeinfo.getAllBaseTypeinfos: the direct bases, then each one's own (not further): a set,
  // which only counts read here.
  std::vector<const BaseTypeinfo*> out;
  const auto add = [&](const BaseTypeinfo* b) {
    if (std::ranges::find(out, b) == out.end()) out.push_back(b);
  };
  for (const BaseTypeinfo& b : bases) add(&b);
  const std::vector<const BaseTypeinfo*> first(out);
  for (const BaseTypeinfo* b : first) {
    for (const BaseTypeinfo& bb : b->base->bases) add(&bb);
  }
  return out;
}

int GccTypeinfo::num_all_virtual_bases() const {
  int n = 0;
  for (const BaseTypeinfo* b : all_base_typeinfos()) n += b->is_virtual ? 1 : 0;
  return n;
}

// --- program access -------------------------------------------------------------------------

const program::Symbol* Recovery::primary_symbol_at(Address a) const { return m_.model().primary_symbol(a); }

bool Recovery::is_offset_reference(Address from, Address to, int op) const {
  const auto& refs = m_.model().references().from();
  if (auto it = refs.find(from); it != refs.end()) {
    for (const program::Reference& r : it->second) {
      if (r.to == to && r.op == op) return r.offset;
    }
  }
  return false;
}

std::string Recovery::namespace_to_string(std::int64_t ns) const {
  // Namespace.toString: its path; the global namespace's is "Global".
  return ns == 0 ? std::string("Global") : namespace_name(ns, true);
}

void Recovery::remove_bookmark(Address a, const std::string& type, const std::string& category, const std::string& comment) {
  // getBookmarkAt(program, address, type, category, comment), then removeBookmark.
  (void)comment;
  (void)write("Remove Bookmark", [&]() -> Result<void> {
    auto r = m_.editor().remove_bookmark(a, type, category);
    if (!r) return std::unexpected(r.error());
    return {};
  });
}

std::string Recovery::data_type_name(const program::DefinedData& d) const {
  // Data.getDataType().getName(), as far as the checks here read it.
  const program::DataTypeRecord* t = m_.model().types().find(d.type);
  if (t == nullptr) return {};
  switch (t->kind) {
    case program::TypeKind::Pointer: return "pointer";
    case program::TypeKind::Array: return "array";
    default: return t->name;
  }
}

std::string Recovery::base_data_type_name(const program::DefinedData& d) const {
  // Data.getBaseDataType().getName(): through typedefs.
  const program::DataTypeRecord* t = m_.model().types().find(d.type);
  for (int depth = 0; t != nullptr && t->kind == program::TypeKind::Typedef && depth < 32; ++depth) t = m_.model().types().find(t->target);
  return t != nullptr ? t->name : std::string();
}

bool Recovery::is_array_data(const program::DefinedData& d) const {
  const program::DataTypeRecord* t = m_.model().types().find(d.type);
  return t != nullptr && t->kind == program::TypeKind::Array;
}

edit::TypeSpec Recovery::default_pointer_spec() const {
  edit::TypeSpec p;
  p.kind = edit::TypeSpec::Kind::Pointer;
  return p;
}

edit::TypeSpec Recovery::builtin_spec(const std::string& name) const {
  for (const compat::BuiltinType& t : m_.program().profile().builtins) {
    if (t.name == name) return edit::TypeSpec::of(t);
  }
  throw JavaException("java.lang.IllegalArgumentException", "no built-in type " + name);
}

void Recovery::listing_create_data(Address a, const edit::TypeSpec& type) {
  // Listing.createData: a CodeUnitInsertionException where the room isn't free.
  auto r = write("Create Data", [&]() -> Result<void> { return m_.editor().create_data(a, type, m_.model()); });
  if (!r) throw JavaException("ghidra.program.model.util.CodeUnitInsertionException", r.error().message);
}


std::vector<const program::Symbol*> Recovery::symbols_named(const std::string& name) const {
  // SymbolTable.getSymbols(name): the name index's, by id.
  std::vector<const program::Symbol*> out;
  const program::SymbolTable& table = m_.model().symbols();
  for (const program::Symbol& s : table.all()) {
    if (symbol_name(s) == name) out.push_back(&s);
  }
  std::ranges::sort(out, {}, &program::Symbol::id);
  return out;
}

const program::Symbol* Recovery::symbol_in_namespaces(const std::string& parent_name, const std::string& ns_name, const std::string& name) const {
  // RecoveredClassHelper.getSymbolInNamespaces (330-347).
  for (const program::Symbol* s : symbols_named(name)) {
    const std::int64_t ns = parent_namespace(*s);
    if (ns == 0 || namespace_name(ns, false) != ns_name) continue;
    const program::Symbol* n = m_.model().symbols().find(ns);
    if (n == nullptr) continue;
    const std::int64_t parent = parent_namespace(*n);
    if (parent == 0 || namespace_name(parent, false) != parent_name) continue;
    const program::Symbol* p = m_.model().symbols().find(parent);
    if (p != nullptr && parent_namespace(*p) == 0) return s;
  }
  return nullptr;
}

const program::MemoryBlock* Recovery::gcc_external_block() const {
  for (const program::MemoryBlock& b : m_.program().blocks()) {
    if (b.name == "EXTERNAL") return &b;
  }
  return nullptr;
}

bool Recovery::gcc_in_external_block(Address a) const {
  const program::MemoryBlock* b = gcc_external_block();
  return b != nullptr && a.space == b->start.space && a.offset >= b->start.offset && a.offset <= b->end().offset;
}

bool Recovery::gcc_is_loaded_and_initialized_memory(Address a) const {
  // isLoadedAndInitializedMemory (393-410): true for any address not external, whatever memory
  // holds there (its last return is true too).
  if (gcc_in_external_block(a)) return false;
  if (a.space != nullptr && a.space->name == "EXTERNAL") return false;
  return true;
}

void Recovery::gcc_load_direct_references() {
  // ProgramMemoryUtil.loadDirectReferenceList(program, 1, min, initialized, …) and
  // createGlobalDirectRefMap: every pointer-sized value at any byte of loaded, initialized memory
  // that points into initialized memory. Each target's sources are kept in the order found; the
  // HashSet Java keeps them in is ordered when it's read (gcc_all_references_to).
  GccState& g = *gcc_;
  // Memory.getAllInitializedAddressSet: the initialized blocks, loaded or not.
  program::AddressSet targets;
  for (const program::MemoryBlock& b : m_.program().blocks()) {
    if (b.initialized() && b.length > 0) targets.add(b.start, b.end());
  }
  const program::AddressSet scan = m_.program().loaded_and_initialized();
  const int size = pointer_size_;
  const bool big = m_.program().big_endian();
  for (const auto& range : scan.ranges()) {
    check_canceled();
    const std::uint64_t length = range.last.offset - range.first.offset + 1;
    const std::vector<std::uint8_t> bytes = m_.model().bytes(range.first, static_cast<std::size_t>(length));
    for (std::size_t i = 0; i + static_cast<std::size_t>(size) <= bytes.size(); ++i) {
      std::uint64_t v = 0;
      if (big) {
        for (int k = 0; k < size; ++k) v = (v << 8) | bytes[i + static_cast<std::size_t>(k)];
      } else {
        for (int k = size - 1; k >= 0; --k) v = (v << 8) | bytes[i + static_cast<std::size_t>(k)];
      }
      const Address to{range.first.space, v};
      if (v > range.first.space->max_offset() || !targets.contains(to)) continue;
      g.direct_refs[to].push_back(Address{range.first.space, range.first.offset + i});
    }
  }
}

std::vector<Address> Recovery::gcc_all_references_to(Address a) {
  // getAllReferencesTo (4071-4111): the reference manager's, but offset references in the middle
  // of data (unless the address is in the EXTERNAL block) and entry-point ones, then the direct
  // references; a HashSet's order.
  AddressHashSet set;
  const bool external = gcc_in_external_block(a);
  const auto& to = m_.model().references().to();
  if (auto it = to.find(a); it != to.end()) {
    for (const program::ReferenceTable::Source& s : it->second) {
      if (s.from.space == nullptr) continue;  // an entry point's: EXT_FROM_ADDRESS
      if (!external && is_offset_reference(s.from, a, s.op)) continue;
      set.add(s.from);
    }
  }
  if (auto it = gcc_->direct_refs.find(a); it != gcc_->direct_refs.end()) {
    // HashSet<Address>.addAll(the direct set): the direct set's own order.
    JavaHashOrder direct;
    for (const Address f : it->second) direct.add(f);
    for (const Address f : direct.keys()) set.add(f);
  }
  return set.keys();
}

std::optional<Address> Recovery::gcc_single_reference_to(Address a) {
  // getSingleReferenceTo (4031-4069): every reference, then the direct ones.
  AddressHashSet set;
  const auto& to = m_.model().references().to();
  if (auto it = to.find(a); it != to.end()) {
    for (const program::ReferenceTable::Source& s : it->second) {
      if (s.from.space == nullptr) continue;
      set.add(s.from);
    }
  }
  if (a.space == nullptr || a.space->name != "EXTERNAL") {
    if (auto it = gcc_->direct_refs.find(a); it != gcc_->direct_refs.end()) {
      JavaHashOrder direct;
      for (const Address f : it->second) direct.add(f);
      for (const Address f : direct.keys()) set.add(f);
    }
  }
  const std::vector<Address> refs = set.keys();
  if (refs.size() == 1) return refs[0];
  return std::nullopt;
}

std::optional<Address> Recovery::gcc_find_single_mangled_string(const std::string& s) {
  // findSingleMangledString: FlatProgramAPI.findBytes(null, s, 1) over loaded, initialized memory.
  const std::string needle = s;
  program::ByteMatcher matcher = [needle](std::span<const std::uint8_t> data, std::size_t from) -> std::optional<std::pair<std::size_t, std::size_t>> {
    if (needle.empty() || data.size() < needle.size()) return std::nullopt;
    for (std::size_t i = from; i + needle.size() <= data.size(); ++i) {
      if (std::memcmp(data.data() + i, needle.data(), needle.size()) == 0) return std::make_pair(i, needle.size());
    }
    return std::nullopt;
  };
  program::SearchScope scope;
  scope.set = m_.program().loaded_and_initialized();
  const std::vector<program::MemoryMatch> found = program::search_memory(m_.program(), matcher, scope, 1);
  if (found.size() != 1) return std::nullopt;
  return found[0].address;
}

std::optional<Address> Recovery::pointer_at(Address a) {
  // ExtendedFlatProgramAPI.getPointer: an int (sign-extended) or a long, none where it's 0.
  const std::vector<std::uint8_t> b = m_.model().bytes(a, static_cast<std::size_t>(pointer_size_));
  if (static_cast<int>(b.size()) != pointer_size_ || (pointer_size_ != 4 && pointer_size_ != 8)) return std::nullopt;
  std::uint64_t v = 0;
  if (m_.program().big_endian()) {
    for (const std::uint8_t x : b) v = (v << 8) | x;
  } else {
    for (auto it = b.rbegin(); it != b.rend(); ++it) v = (v << 8) | *it;
  }
  // getInt's sign extension is taken back by getNewAddress (makeValidOffset), so the value as read.
  if (v == 0) return std::nullopt;
  if (v > a.space->max_offset()) return std::nullopt;  // AddressOutOfBoundsException, caught
  return Address{a.space, v};
}

std::int64_t Recovery::long_value_at(Address a) {
  // ExtendedFlatProgramAPI.getLongValueAt: a signed value of the pointer's size.
  const std::vector<std::uint8_t> b = m_.model().bytes(a, static_cast<std::size_t>(pointer_size_));
  std::uint64_t v = 0;
  if (m_.program().big_endian()) {
    for (const std::uint8_t x : b) v = (v << 8) | x;
  } else {
    for (auto it = b.rbegin(); it != b.rend(); ++it) v = (v << 8) | *it;
  }
  if (pointer_size_ == 4) return static_cast<std::int32_t>(static_cast<std::uint32_t>(v));
  return static_cast<std::int64_t>(v);
}

bool Recovery::is_possible_function_pointer(Address a, bool by_reference) {
  // ExtendedFlatProgramAPI.isPossibleFunctionPointer (114-170), and RTTIGccClassRecoverer's own
  // copy (4523-4581), which reads the pointer as the single reference from the address
  // (by_reference). Either makes the function, disassembling where nothing is yet.
  const std::optional<Address> referenced = by_reference ? single_referenced_address(a) : pointer_at(a);
  if (!referenced) return false;
  const Address normal = PseudoDisassembler::normalized(m_.program(), *referenced);
  if (normal.space == nullptr) return false;
  if (function_at(normal)) return true;
  const program::MemoryBlock* b = m_.program().block_at(normal);
  if (b == nullptr || !code_block(*b)) return false;
  if (m_.model().is_instruction(normal)) {
    (void)create_function(normal);
    return true;
  }
  // FlatProgramAPI.disassemble: DisassembleCommand says true for a start in executable memory
  // that's aligned, whether or not an instruction could be made there (data in the way).
  program::AddressSet start;
  start.add(normal);
  if (!analysis::disassemble(m_, start)) return false;
  const int alignment = std::max(1, m_.model().sleigh().instruction_alignment());
  if (alignment > 1 && normal.offset % static_cast<std::uint64_t>(alignment) != 0) return false;
  if (!(*referenced == normal)) {
    // Thumb: data in the way at the odd address is cleared and that address disassembled again
    // (Java passes the pointer's own address there, a slip kept), its bookmark removed.
    if (defined_data_at(*referenced) != nullptr) {
      clear_listing(*referenced, *referenced);
      program::AddressSet again;
      again.add(a);
      (void)analysis::disassemble(m_, again);
      remove_bookmark(normal, "Error", "Bad Instruction", "conflicting data");
    }
  }
  (void)create_function(normal);
  return true;
}

// --- the special typeinfos (279-520) ---------------------------------------------------------

bool Recovery::gcc_is_gcc() {
  // isGcc (537-576): the compiler spec "gcc", a compiler naming gcc, or "GCC:" in .comment.
  {
    std::string spec = m_.program().compiler_spec_id();
    std::ranges::transform(spec, spec.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (spec == "gcc") return true;
  }
  if (const std::optional<std::string> compiler = m_.program().option("Program Information", "Compiler"); compiler && compiler->find("gcc") != std::string::npos) return true;
  for (const program::MemoryBlock& b : m_.program().blocks()) {
    if (b.name != ".comment") continue;
    if (!b.initialized()) return false;
    const std::vector<std::uint8_t> bytes = m_.model().bytes(b.start, static_cast<std::size_t>(b.length));
    const char gcc[] = "GCC:";
    for (std::size_t i = 0; i + 4 <= bytes.size(); ++i) {
      if (std::memcmp(bytes.data() + i, gcc, 4) == 0) return true;
    }
    return false;
  }
  return false;
}

bool Recovery::gcc_has_special_typeinfos() {
  // hasSpecialTypeinfos (586-621): a symbol naming one, or its mangled name in memory.
  const char* names[] = {kMangledClassTypeinfoNamespace, kMangledSiClassTypeinfoNamespace, kMangledVmiClassTypeinfoNamespace};
  for (const char* n : names) {
    for (const program::Symbol& s : m_.model().symbols().all()) {
      if (symbol_name(s).find(n) != std::string::npos) return true;
    }
    if (gcc_find_single_mangled_string(n)) return true;
  }
  return false;
}

std::optional<std::int64_t> Recovery::gcc_get_or_create_namespace(const std::string& name, std::int64_t parent) {
  for (const program::Symbol* s : symbols_in(parent)) {
    const int t = s->type;
    const program::SymbolTable& table = m_.model().symbols();
    if ((t == table.namespace_type || t == table.class_type || t == table.library_type) && symbol_name(*s) == name) return s->id;
  }
  std::int64_t made = 0;
  auto r = write("Create Namespace", [&]() -> Result<void> {
    auto id = m_.editor().create_namespace(parent, name, m_.editor().analysis_source());
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  });
  if (!r) return std::nullopt;
  return made;
}

const program::Symbol* Recovery::gcc_create_label(Address a, const std::string& name, std::int64_t ns) {
  // symbolTable.createLabel(address, name, namespace, ANALYSIS): the label that's there already
  // with that name and namespace, else a new one.
  for (const program::Symbol* s : symbols_at(a)) {
    if (symbol_name(*s) == name && parent_namespace(*s) == ns) return s;
  }
  std::int64_t made = 0;
  auto r = write("Add Label", [&]() -> Result<void> {
    auto id = m_.editor().create_label(a, name, ns, m_.editor().analysis_source());
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  });
  if (!r) throw JavaException("ghidra.util.exception.InvalidInputException", r.error().message);
  return m_.model().symbols().find(made);
}

const program::Symbol* Recovery::gcc_find_and_return_demangled_symbol(const std::string& mangled, const std::string& special_ns, const std::string& class_ns,
                                                                      const std::string& label) {
  // findAndReturnDemangledSymbol (428-468): `_` or `__` and the mangled name; getSymbols gives at
  // most the first (470-482, its `if` where a loop was meant).
  std::vector<const program::Symbol*> found = symbols_named("_" + mangled);
  if (found.size() > 1) found.resize(1);
  if (found.empty()) {
    found = symbols_named("__" + mangled);
    if (found.size() > 1) found.resize(1);
  }
  for (const program::Symbol* s : found) {
    const Address at = m_.model().symbols().record_address(*s);
    const std::optional<std::int64_t> special = gcc_get_or_create_namespace(special_ns, 0);
    if (!special) return nullptr;
    const std::optional<std::int64_t> cls = gcc_get_or_create_namespace(class_ns, *special);
    if (!cls) return nullptr;
    const program::Symbol* made = nullptr;
    try {
      made = gcc_create_label(at, label, *cls);
    } catch (const JavaException&) {
      return nullptr;
    }
    if (made == nullptr) return nullptr;
    const std::int64_t id = made->id;
    (void)write("Set Primary Label", [&]() -> Result<void> {
      auto r = m_.editor().set_primary(id);
      if (!r) return std::unexpected(r.error());
      return {};
    });
    return m_.model().symbols().find(id);
  }
  return nullptr;
}

const program::Symbol* Recovery::gcc_find_typeinfo_using_mangled_string(const std::string& mangled_ns) {
  // findTypeinfoUsingMangledString (3967-4019).
  const std::optional<Address> string_at = gcc_find_single_mangled_string(mangled_ns);
  if (!string_at) return nullptr;
  const std::optional<Address> name_ref = gcc_single_reference_to(*string_at);
  if (!name_ref) return nullptr;
  const Address typeinfo{name_ref->space, name_ref->offset - static_cast<std::uint64_t>(pointer_size_)};
  const std::string name = std::string("_") + kMangledStringPrefix + mangled_ns;
  try {
    (void)gcc_create_label(*string_at, name, 0);
  } catch (const JavaException&) {
    return nullptr;
  }
  (void)analysis::demangle_at(m_, *string_at, name);
  const program::Symbol* name_symbol = primary_symbol_at(*string_at);
  if (name_symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the typeinfo name");
  const std::int64_t ns = parent_namespace(*name_symbol);
  const program::Symbol* made = nullptr;
  try {
    made = gcc_create_label(typeinfo, kTypeinfoLabel, ns);
    set_plate_comment(typeinfo, std::string("typeinfo for ") + namespace_to_string(ns));
  } catch (const JavaException&) {
    return nullptr;
  }
  return made;
}

const program::Symbol* Recovery::gcc_find_typeinfo_using_not_in_program_memory_vtable_symbol(const std::string& ns_name, const std::string& mangled_ns) {
  // findTypeinfoUsingNotInProgramMemoryVtableSymbol (345-391).
  const program::Symbol* vtable = symbol_in_namespaces(kSpecialClassNamespace, ns_name, kVtableLabel);
  if (vtable == nullptr) {
    vtable = gcc_find_and_return_demangled_symbol(std::string(kMangledVtablePrefix) + mangled_ns, kSpecialClassNamespace, ns_name, kVtableLabel);
    if (vtable == nullptr) return nullptr;
  }
  Address at = m_.model().symbols().record_address(*vtable);
  if (gcc_is_loaded_and_initialized_memory(at)) return nullptr;
  if (at.space != nullptr && at.space->name == "EXTERNAL") {
    const std::optional<Address> single = gcc_single_reference_to(at);
    if (!single) return nullptr;
    at = *single;
  }
  try {
    return gcc_create_label(at, kTypeinfoLabel, parent_namespace(*vtable));
  } catch (const JavaException&) {
    return nullptr;
  }
}

GccTypeinfo* Recovery::gcc_create_typeinfo(const program::Symbol& s, bool special) {
  // createGccTypeinfo (497-506).
  const Address at = m_.model().symbols().record_address(s);
  const bool external = (at.space != nullptr && at.space->name == "EXTERNAL") || gcc_in_external_block(at);
  auto t = std::make_unique<GccTypeinfo>();
  t->address = at;
  t->ns = parent_namespace(s);
  t->special = special;
  t->in_program_memory = !external;
  gcc_->typeinfos.push_back(std::move(t));
  return gcc_->typeinfos.back().get();
}

GccTypeinfo* Recovery::gcc_find_special_typeinfo_symbol(const std::string& ns_name, const std::string& mangled_ns) {
  // findSpecialTypeinfoSymbol (314-343).
  const program::Symbol* s = symbol_in_namespaces(kSpecialClassNamespace, ns_name, kTypeinfoLabel);
  if (s == nullptr) {
    s = gcc_find_and_return_demangled_symbol(std::string(kMangledTypeinfoPrefix) + mangled_ns, kSpecialClassNamespace, ns_name, kTypeinfoLabel);
    if (s == nullptr) {
      s = gcc_find_typeinfo_using_not_in_program_memory_vtable_symbol(ns_name, mangled_ns);
      if (s == nullptr) s = gcc_find_typeinfo_using_mangled_string(mangled_ns);
    }
  }
  if (s == nullptr) return nullptr;
  return gcc_create_typeinfo(*s, true);
}

std::vector<GccTypeinfo*> Recovery::gcc_create_special_typeinfos() {
  // createSpecialTypeinfos (279-312).
  std::vector<GccTypeinfo*> out;
  const std::pair<const char*, const char*> kinds[] = {{kClassTypeinfoNamespace, kMangledClassTypeinfoNamespace},
                                                       {kSiClassTypeinfoNamespace, kMangledSiClassTypeinfoNamespace},
                                                       {kVmiClassTypeinfoNamespace, kMangledVmiClassTypeinfoNamespace}};
  for (int i = 0; i < 3; ++i) {
    GccTypeinfo* t = gcc_find_special_typeinfo_symbol(kinds[i].first, kinds[i].second);
    if (t == nullptr) continue;
    t->mangled_namespace = kinds[i].second;
    gcc_->special_typeinfo[i] = t->address;
    out.push_back(t);
  }
  return out;
}

void Recovery::gcc_set_component_offset() {
  // setComponentOffset (508-532): by processor; 0 for the others.
  const std::string processor = m_.program().language().processor;
  GccState& g = *gcc_;
  if (processor == "x86" || processor == "MIPS" || processor == "PowerPC" || processor == "RISCV") {
    if (pointer_size_ == 4) g.component_offset = 8;
    if (pointer_size_ == 8) g.component_offset = 16;
    return;
  }
  if (processor == "AARCH64") g.component_offset = 16;
  if (processor == "ARM") g.component_offset = 8;
}

// --- the special vtables (2222-2290, 3822-3965) ----------------------------------------------

std::optional<Address> Recovery::gcc_external_reference(Address a) {
  // getExternalReference: the one external reference from the address.
  std::vector<Address> out;
  const auto& from = m_.model().references().from();
  if (auto it = from.find(a); it != from.end()) {
    for (const program::Reference& r : it->second) {
      if (r.to.space != nullptr && r.to.space->name == "EXTERNAL") out.push_back(r.to);
    }
  }
  if (out.size() == 1) return out[0];
  return std::nullopt;
}

std::optional<Address> Recovery::gcc_find_special_vtable_using_special_typeinfo(Address typeinfo, const std::vector<GccTypeinfo*>& specials) {
  // findSpecialVtableUsingSpecialTypeinfo (3912-3965).
  const std::vector<Address> refs = gcc_all_references_to(typeinfo);
  if (refs.empty()) return std::nullopt;
  program::AddressSet special_set;
  for (const GccTypeinfo* t : specials) {
    const Address start = t->address;
    const std::uint64_t length = t->in_program_memory ? 3U * static_cast<std::uint64_t>(pointer_size_) : static_cast<std::uint64_t>(pointer_size_);
    special_set.add(start, Address{start.space, start.offset + length - 1});  // Java's goes one past
  }
  std::vector<Address> possible;
  for (const Address r : refs) {
    check_canceled();
    if (special_set.contains(r)) continue;
    const Address vtable{r.space, r.offset - static_cast<std::uint64_t>(pointer_size_)};
    if (!has_num_zeros(vtable, pointer_size_)) continue;
    possible.push_back(r);
  }
  if (possible.size() != 1) return std::nullopt;
  return Address{possible[0].space, possible[0].offset - static_cast<std::uint64_t>(pointer_size_)};
}

std::optional<Address> Recovery::gcc_find_special_vtable_address(const std::string& ns_name, const std::string& mangled_ns, const std::vector<GccTypeinfo*>& specials) {
  // findSpecialVtableAddress (3850-3892). Java passes getSymbolInNamespaces its arguments the
  // wrong way round (the special namespace as the parent's name), so that never finds one; kept.
  if (const program::Symbol* s = symbol_in_namespaces(ns_name, mangled_ns, kVtableLabel)) return m_.model().symbols().record_address(*s);
  if (const program::Symbol* s = gcc_find_and_return_demangled_symbol(std::string(kMangledVtablePrefix) + mangled_ns, kSpecialClassNamespace, ns_name, kVtableLabel)) {
    return m_.model().symbols().record_address(*s);
  }
  GccTypeinfo* special = nullptr;
  for (GccTypeinfo* t : specials) {
    if (namespace_name(t->ns, false) == ns_name) {
      special = t;
      break;
    }
  }
  if (special == nullptr) return std::nullopt;
  const std::optional<Address> vtable = gcc_find_special_vtable_using_special_typeinfo(special->address, specials);
  if (!vtable) return std::nullopt;
  try {
    const program::Symbol* s = gcc_create_label(*vtable, kVtableLabel, special->ns);
    set_plate_comment(*vtable, std::string("vtable for ") + namespace_to_string(special->ns));
    return m_.model().symbols().record_address(*s);
  } catch (const JavaException&) {
    return std::nullopt;
  }
}

std::vector<GccVtable*> Recovery::gcc_find_special_vtables(const std::vector<GccTypeinfo*>& specials) {
  // findSpecialVtables (3822-3848): the three names in their HashMap's order, which is theirs.
  std::vector<GccVtable*> out;
  const std::pair<const char*, const char*> kinds[] = {{kClassTypeinfoNamespace, kMangledClassTypeinfoNamespace},
                                                       {kSiClassTypeinfoNamespace, kMangledSiClassTypeinfoNamespace},
                                                       {kVmiClassTypeinfoNamespace, kMangledVmiClassTypeinfoNamespace}};
  for (const auto& [ns_name, mangled] : kinds) {
    GccTypeinfo* special = nullptr;
    for (GccTypeinfo* t : specials) {
      if (namespace_name(t->ns, false) == ns_name) {
        special = t;
        break;
      }
    }
    const std::optional<Address> vtable = gcc_find_special_vtable_address(ns_name, mangled, specials);
    if (!vtable) continue;
    out.push_back(gcc_create_special_vtable(*vtable, special));
  }
  return out;
}

GccVtable* Recovery::gcc_create_special_vtable(Address vtable_address, GccTypeinfo* special) {
  // createSpecialVtable (2222-2272).
  bool external = false;
  const program::MemoryBlock* block = m_.program().block_at(vtable_address);
  if (block == nullptr) throw JavaException("java.lang.NullPointerException", "no memory block at the vtable");
  if (block->name == "EXTERNAL") external = true;
  if (gcc_external_reference(vtable_address)) external = true;
  GccTypeinfoRef ref;
  if (!external) ref.address = Address{vtable_address.space, vtable_address.offset + static_cast<std::uint64_t>(pointer_size_)};
  ref.typeinfo = special;
  ref.in_vtable = true;
  const program::Symbol* symbol = primary_symbol_at(vtable_address);
  if (symbol == nullptr) throw JavaException("java.lang.NullPointerException", "no symbol at the special vtable");
  const std::int64_t symbol_ns = parent_namespace(*symbol);
  clear_listing(vtable_address, vtable_address);
  auto v = std::make_unique<GccVtable>();
  v->address = vtable_address;
  v->ref = ref;
  v->typeinfo_ref_address = ref.address;
  v->typeinfo = special;
  if (special != nullptr) v->typeinfo_ns = special->ns;
  v->special = true;
  v->external = external;
  v->special_vtable = true;
  special_vtable_setup(*v);
  // The subclass's constructor sets its namespace after super()'s setup has run.
  v->class_ns = symbol_ns;
  if (special != nullptr) special->vtable_address = vtable_address;
  GccVtable* out = v.get();
  gcc_->vtables.push_back(std::move(v));
  if (!out->external) {
    apply_vtable_data(*out);
    if (out->length) gcc_->vtable_to_size[vtable_address] = *out->length;
    create_vtable_label(*out);
    create_vtable_comment(*out);
    create_vfunction_symbol(*out);
  }
  return out;
}

bool Recovery::has_special_copy_unhandled_relocation(Address a) {
  // SpecialVtable.hasSpecialCopyUnhandledRelocation (106-134): an UNSUPPORTED relocation there
  // for a class_type_info symbol that is the symbol at that address (a COPY relocation).
  const auto relocations = m_.program().relocations();
  if (!relocations) return false;
  for (const program::Relocation& r : *relocations) {
    if (!(r.address == a)) continue;
    if (program::relocation_status_name(r.status) != "UNSUPPORTED") continue;
    if (!r.symbol || r.symbol->find("class_type_info") == std::string::npos) continue;
    for (const program::Symbol* s : symbols_at(a)) {
      if (parent_namespace(*s) == 0 && symbol_name(*s) == *r.symbol) return true;
    }
  }
  return false;
}

void Recovery::special_vtable_setup(GccVtable& v) {
  // SpecialVtable.setup (41-100).
  if (v.external) {
    v.ref_from_typeinfos = v.address;
    v.construction = false;
    v.primary = true;
    v.typeinfo_address = v.address;
    v.length = pointer_size_;
    v.has_vfunctions = false;
    return;
  }
  v.typeinfo_ref_address = Address{v.address.space, v.address.offset + static_cast<std::uint64_t>(pointer_size_)};
  if (has_special_copy_unhandled_relocation(v.address)) {
    v.construction = false;
    v.primary = true;
    v.typeinfo_address.reset();
    v.length = 3 * pointer_size_;
    v.has_vfunctions = true;
    v.num_vfunctions = 0;
    v.vfunction_top = Address{v.address.space, v.address.offset + 2U * static_cast<std::uint64_t>(pointer_size_)};
    return;
  }
  // setTypeinfoAddress: the special typeinfo's (a null one throws, as Java's would).
  if (v.typeinfo == nullptr) throw JavaException("java.lang.NullPointerException", "no special typeinfo for the vtable");
  v.typeinfo_address = v.typeinfo->address;
  v.typeinfo_ns = v.typeinfo->ns;
  if (!v.valid) return;
  vtable_set_top_offset_value(v);
  if (!v.valid) return;
  v.primary = true;
  vtable_set_has_vfunctions(v);
  if (!v.valid) return;
  v.construction = false;
  if (!v.class_ns) v.class_ns = v.typeinfo_ns;
  vtable_set_length(v);
}

// --- Vtable.java ------------------------------------------------------------------------------

std::unique_ptr<GccVtable> Recovery::make_vtable(Address address, GccTypeinfoRef ref, bool special, bool external, GccVtable* primary,
                                                 std::optional<bool> construction) {
  // new Vtable(…): its fields, then setup().
  auto v = std::make_unique<GccVtable>();
  v->address = address;
  v->ref = ref;
  v->typeinfo_ref_address = ref.address;
  v->typeinfo = ref.typeinfo;
  if (v->typeinfo != nullptr) v->typeinfo_ns = v->typeinfo->ns;
  v->special = special;
  v->external = external;
  v->primary_vtable = primary;
  v->construction = construction;
  vtable_setup(*v);
  return v;
}

void Recovery::vtable_setup(GccVtable& v) {
  // Vtable.setup (99-148).
  vtable_check_valid_top(v);
  if (!v.valid) return;
  vtable_set_top_offset_value(v);
  if (!v.valid) return;
  vtable_set_is_internal(v);
  if (!v.valid) return;
  vtable_figure_out_namespace(v);
  vtable_set_has_vfunctions(v);
  if (!v.valid) return;
  vtable_set_length(v);
  if (!v.valid) return;
  try {
    apply_vtable_data(v);
  } catch (const JavaException&) {
    v.valid = false;
  }
  vtable_find_internal_vtables(v);
}

void Recovery::vtable_check_valid_top(GccVtable& v) {
  // checkValidTop (153-187).
  const program::Symbol* s = primary_symbol_at(v.address);
  if (s != nullptr && s->source != m_.model().symbols().default_source) {
    v.valid = symbol_name(*s).find(kVtableLabel) != std::string::npos;
    return;
  }
  if (referenced_address(v.address)) {
    v.valid = false;
    return;
  }
  v.valid = true;
}

void Recovery::vtable_set_top_offset_value(GccVtable& v) {
  // setTopOffsetValue (220-236).
  if (!v.typeinfo_ref_address) throw JavaException("java.lang.NullPointerException", "no typeinfo reference");
  const Address top{v.typeinfo_ref_address->space, v.typeinfo_ref_address->offset - static_cast<std::uint64_t>(pointer_size_)};
  if (top.offset < v.address.offset) {
    v.valid = false;
    return;
  }
  v.top_offset = long_value_at(top);
}

void Recovery::vtable_set_is_internal(GccVtable& v) {
  // setIsInternalVtable (238-261).
  if (!v.top_offset) {
    v.valid = false;
    return;
  }
  const program::Symbol* s = primary_symbol_at(v.address);
  if (s != nullptr && symbol_name(*s) == "vtable") {
    v.primary = true;
    return;
  }
  v.primary = *v.top_offset == 0;
}

void Recovery::vtable_figure_out_namespace(GccVtable& v) {
  // figureOutNamespace (374-399).
  if (!v.construction || *v.construction) {
    v.set_namespace(0);
    return;
  }
  if (v.is_primary()) {
    v.set_namespace(v.typeinfo_ns);
    return;
  }
  if (v.primary_vtable != nullptr && v.primary_vtable->class_ns && *v.primary_vtable->class_ns != 0 && v.primary_vtable->class_ns == v.typeinfo_ns) {
    v.set_namespace(v.typeinfo_ns);
  }
}

void Recovery::vtable_set_has_vfunctions(GccVtable& v) {
  // setHasVfunctions (282-303).
  if (!v.primary) {
    v.valid = false;
    return;
  }
  const Address top{v.typeinfo_ref_address->space, v.typeinfo_ref_address->offset + static_cast<std::uint64_t>(pointer_size_)};
  v.num_vfunctions = vtable_num_function_pointers(top, true, false);
  if (*v.num_vfunctions == 0) {
    v.has_vfunctions = false;
  } else {
    v.has_vfunctions = true;
    v.vfunction_top = top;
  }
}

int Recovery::vtable_num_function_pointers(Address top, bool allow_null, bool allow_default_refs_in_middle) {
  // getNumFunctionPointers (305-345).
  int n = 0;
  Address a = top;
  const program::Symbol* first = primary_symbol_at(top);
  if (first != nullptr && first->source != m_.model().symbols().default_source) {
    std::string lower = symbol_name(*first);
    std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.find("vftable") == std::string::npos) return n;
  }
  const program::MemoryBlock* block = m_.program().block_at(top);
  if (block == nullptr) throw JavaException("java.lang.NullPointerException", "no memory block at the vftable");
  const auto in_block = [&](Address x) { return x.space == block->start.space && x.offset >= block->start.offset && x.offset <= block->end().offset; };
  bool still = true;
  while (in_block(a) && still && (is_possible_function_pointer(a) || (allow_null && has_num_zeros(a, pointer_size_)))) {
    ++n;
    a = Address{a.space, a.offset + static_cast<std::uint64_t>(pointer_size_)};
    // getPrimarySymbol: a stored symbol, or the dynamic (DEFAULT) one of a referenced address.
    const program::Symbol* s = primary_symbol_at(a);
    if (s == nullptr) {
      const auto& to = m_.model().references().to();
      if (to.find(a) == to.end()) continue;
    } else if (s->source != m_.model().symbols().default_source) {
      still = false;
    }
    if (!allow_default_refs_in_middle) still = false;
  }
  const Address last{top.space, top.offset + static_cast<std::uint64_t>((n - 1) * pointer_size_)};
  if (has_num_zeros(last, pointer_size_) && vtable_is_typeinfo_ref(Address{last.space, last.offset + static_cast<std::uint64_t>(pointer_size_)})) --n;
  return n;
}

bool Recovery::vtable_is_typeinfo_ref(Address a) {
  // isTypeinfoRef (347-360).
  const std::optional<Address> referenced = referenced_address(a);
  if (!referenced) return false;
  const program::DefinedData* d = defined_data_at(*referenced);
  if (d == nullptr) return false;
  return base_data_type_name(*d).find("ClassTypeInfoStructure") != std::string::npos;
}

void Recovery::vtable_set_length(GccVtable& v) {
  // setLength (412-431).
  if (!v.has_vfunctions) {
    v.valid = false;
    return;
  }
  if (!*v.has_vfunctions) {
    v.length = static_cast<int>(v.typeinfo_ref_address->offset + static_cast<std::uint64_t>(pointer_size_) - v.address.offset);
    return;
  }
  if (!v.num_vfunctions || !v.vfunction_top) {
    v.valid = false;
    return;
  }
  const std::uint64_t end = v.vfunction_top->offset + static_cast<std::uint64_t>(*v.num_vfunctions * pointer_size_);
  v.length = static_cast<int>(end - v.address.offset);
}

void Recovery::vtable_find_internal_vtables(GccVtable& v) {
  // findInternalVtables (451-504): the next reference to the typeinfo within the primary's
  // length (limit) that makes a valid, non-primary vtable of the same class.
  if (!v.is_primary()) return;
  const int limit = *v.length;
  while (true) {
    check_canceled();
    const Address next{v.address.space, v.address.offset + static_cast<std::uint64_t>(*v.length)};
    const Address typeinfo = v.typeinfo->address;
    const int alignment = next.space->bits / 8;
    std::optional<Address> ref;
    for (int offset = alignment; offset < limit; offset += alignment) {
      const Address x{next.space, next.offset + static_cast<std::uint64_t>(offset)};
      const std::optional<Address> r = referenced_address(x);
      if (r && *r == typeinfo) {
        ref = x;
        break;
      }
    }
    if (!ref) return;
    GccTypeinfoRef internal_ref;
    internal_ref.address = *ref;
    internal_ref.typeinfo = v.typeinfo;
    internal_ref.in_vtable = true;
    std::unique_ptr<GccVtable> possible = make_vtable(next, internal_ref, v.special, v.external, &v, v.construction);
    if (!possible->valid) return;
    if (possible->is_primary()) return;
    if (possible->class_ns && v.class_ns && *possible->class_ns == *v.class_ns) {
      v.length = *v.length + *possible->length;
      v.internal.push_back(std::move(possible));
    } else {
      return;
    }
  }
}

void Recovery::apply_vtable_data(GccVtable& v) {
  // applyVtableData (582-619): the top cleared where an array or other than `long` is there, a
  // pointer at the typeinfo slot, longs above it, the vfunctions as a pointer array.
  if (const program::DefinedData* d = defined_data_at(v.address)) {
    const bool array = is_array_data(*d);
    if (array) clear_listing(v.address, v.address);
    if (const program::DefinedData* again = defined_data_at(v.address); again != nullptr && data_type_name(*again) != "long") clear_listing(v.address, v.address);
  }
  const Address ref = *v.typeinfo_ref_address;
  if (defined_data_at(ref) == nullptr) listing_create_data(ref, default_pointer_spec());
  // createLongs: long (4) or longlong (8) from the top down to the typeinfo slot.
  const std::string long_name = pointer_size_ == 8 ? "longlong" : "long";
  for (Address a = v.address; !(a == ref); a = Address{a.space, a.offset + static_cast<std::uint64_t>(pointer_size_)}) {
    clear_listing(a, Address{a.space, a.offset + static_cast<std::uint64_t>(pointer_size_ - 1)});
    listing_create_data(a, builtin_spec(long_name));
  }
  const int n = v.num_vfunctions.value_or(0);
  if (!v.num_vfunctions) v.valid = false;
  if (n != 0) create_vftable_array_data(*v.vfunction_top, n);
}

void Recovery::create_vftable_array_data(Address vftable, int n) {
  // Vtable.createVftableArray (621-638): cleared, then pointer[n]; a failure leaves it.
  clear_listing(vftable, Address{vftable.space, vftable.offset + static_cast<std::uint64_t>(n * pointer_size_ - 1)});
  try {
    listing_create_data(vftable, edit::TypeSpec::array(default_pointer_spec(), n));
  } catch (const JavaException&) {
  }
}

// --- labels and comments (1092-1115, 1562-1657) ----------------------------------------------

void Recovery::create_vtable_comment(GccVtable& v) {
  if (!v.is_primary()) return;
  if (!v.class_ns) return;
  const std::optional<std::string> plate = comment_at(v.address, kPlate);
  if (plate && plate->find(kVtableLabel) != std::string::npos && plate->find(namespace_name(*v.class_ns, false)) != std::string::npos) return;
  const std::string construction = v.construction.value_or(false) ? "construction-" : "";
  set_plate_comment(v.address, construction + kVtableLabel + " for " + namespace_name(*v.class_ns, true));
}

void Recovery::create_vtable_label(GccVtable& v) {
  if (!v.class_ns) return;
  const program::Symbol* s = primary_symbol_at(v.address);
  if (s != nullptr && symbol_name(*s).find(kVtableLabel) != std::string::npos && parent_namespace(*s) == *v.class_ns) return;
  const std::string construction = v.construction.value_or(false) ? "construction-" : "";
  const std::string internal = v.is_primary() ? "" : "internal_";
  (void)gcc_create_label(v.address, internal + construction + kVtableLabel, *v.class_ns);
}

void Recovery::create_vfunction_symbol(GccVtable& v) {
  if (!v.has_functions()) return;
  if (!v.class_ns) return;
  const std::string construction = v.construction.value_or(false) ? "construction-" : "";
  const std::string internal = v.is_primary() ? "" : "internal_";
  if (const program::Symbol* s = primary_symbol_at(*v.vfunction_top); s != nullptr && symbol_name(*s).starts_with("vfTable_")) {
    const std::int64_t id = s->id;
    (void)write("Delete Label", [&]() -> Result<void> {
      auto r = m_.editor().remove_symbol(id);
      if (!r) return std::unexpected(r.error());
      return {};
    });
  }
  (void)gcc_create_label(*v.vfunction_top, internal + construction + kVftableLabel, *v.class_ns);
}

void Recovery::apply_vtable_markup(GccVtable& v) {
  // applyVtableMarkup (1092-1115).
  bool known_construction_symbol = false;
  if (v.construction.value_or(false)) {
    const program::Symbol* s = primary_symbol_at(v.address);
    if (s != nullptr && parent_namespace(*s) != 0) {
      known_construction_symbol = true;
      v.set_namespace(parent_namespace(*s));
    }
  }
  create_vtable_label(v);
  create_vtable_comment(v);
  create_vfunction_symbol(v);
  for (auto& internal : v.internal) {
    if (known_construction_symbol) internal->set_namespace(v.class_ns);
    create_vtable_label(*internal);
    create_vtable_comment(*internal);
    create_vfunction_symbol(*internal);
  }
}

}  // namespace geryon::analysis::classes
