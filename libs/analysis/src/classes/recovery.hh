#pragma once

// C++ class recovery: RecoverClassesFromRTTIScript and its classrecovery package
// (Ghidra 12.2's Decompiler ghidra_scripts), ported in its order, writing through the editor as
// Java writes, so that what a later step decompiles sees what an earlier one committed, as Java's
// does. Its reference is tools/oracle/recover-classes-script.py's copy, whose maps keyed by objects
// that hash by identity keep insertion order; a map keyed by an address or an integer keeps stock
// HashMap's order, which program::java_hash_order gives.
//
// Names follow Java's: RecoveredClass, and Recovery for RecoveredClassHelper, RTTIClassRecoverer
// and RTTIWindowsClassRecoverer together, their methods by their Java names in snake case. A Java
// Function is its entry here, a Namespace its symbol id.

#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "geryon/analysis/classes.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "gcc.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::decomp {
struct HighTree;
class DecompilerPool;
class Ids;
struct DecodedFunction;
}
namespace geryon::edit {
class TypeMaker;
struct DataType;
struct TypeSpec;
}
namespace geryon::program {
class AddressSet;
struct MemoryBlock;
struct Function;
struct Symbol;
struct DefinedData;
}  // namespace geryon::program

namespace geryon::analysis::classes {

using program::Address;

/// An insertion-ordered map: Java's LinkedHashMap, which the reference uses for the maps keyed by
/// identity-hashed objects (a class, a function).
template <class K, class V>
class LinkedMap {
 public:
  /// put: a key already here keeps its place.
  void put(const K& k, V v) {
    if (auto it = index_.find(k); it != index_.end()) {
      entries_[it->second].second = std::move(v);
      return;
    }
    index_.emplace(k, entries_.size());
    entries_.emplace_back(k, std::move(v));
  }
  [[nodiscard]] const V* get(const K& k) const {
    auto it = index_.find(k);
    return it == index_.end() ? nullptr : &entries_[it->second].second;
  }
  [[nodiscard]] V* get(const K& k) {
    auto it = index_.find(k);
    return it == index_.end() ? nullptr : &entries_[it->second].second;
  }
  [[nodiscard]] bool contains(const K& k) const { return index_.contains(k); }
  void remove(const K& k) {
    auto it = index_.find(k);
    if (it == index_.end()) return;
    entries_.erase(entries_.begin() + static_cast<std::ptrdiff_t>(it->second));
    index_.clear();
    for (std::size_t i = 0; i < entries_.size(); ++i) index_.emplace(entries_[i].first, i);
  }
  [[nodiscard]] const std::vector<std::pair<K, V>>& entries() const { return entries_; }
  [[nodiscard]] std::size_t size() const { return entries_.size(); }
  [[nodiscard]] bool empty() const { return entries_.empty(); }

 private:
  std::vector<std::pair<K, V>> entries_;
  std::map<K, std::size_t> index_;
};

/// java.util.HashMap's iteration order over addresses, as keys are put and removed: a table of
/// 16 buckets doubling past three quarters full (and when a bucket of a table under 64 reaches 9),
/// each bucket in the order its keys came; Address.hashCode spread as HashMap spreads it. Bins
/// that Java would turn into trees (9 or more in one bucket of a table of 64 or more) keep their
/// list order here.
class JavaHashOrder {
 public:
  void add(Address k);
  void remove(Address k);
  [[nodiscard]] std::vector<Address> keys() const;
  /// Address.hashCode.
  [[nodiscard]] static std::int32_t hash(Address a);

 private:
  /// HashMap.Node, and TreeNode where its bin is a tree: a bin of more than 8 in a table of 64 or
  /// more is a red-black tree, iterated in its own list's order (its root first).
  struct Node {
    std::int32_t hash = 0;  ///< HashMap.hash: spread
    Address key;
    int next = -1, prev = -1, parent = -1, left = -1, right = -1;
    bool red = false, tree = false;
  };
  [[nodiscard]] int make(std::int32_t hash, Address key);
  void resize();
  void treeify_bin(std::size_t index);
  void treeify(int head);
  void untreeify(int head);
  void split(std::size_t index, std::size_t bit);
  void put_tree_val(std::size_t index, std::int32_t hash, Address key);
  void remove_tree_node(int node);
  void move_root_to_front(int root);
  int rotate_left(int root, int p);
  int rotate_right(int root, int p);
  int balance_insertion(int root, int x);
  int balance_deletion(int root, int x);
  [[nodiscard]] int root_of(int node) const;
  std::vector<Node> nodes_;
  std::vector<int> table_;  ///< each bin's first node, -1 for none
  std::size_t size_ = 0;
};

/// A map keyed by addresses, iterated as java.util.HashMap iterates it.
template <class V>
class AddressHashMap {
 public:
  void put(Address k, V v) {
    if (auto it = values_.find(k); it != values_.end()) {
      it->second = std::move(v);
      return;
    }
    order_.add(k);
    values_.emplace(k, std::move(v));
  }
  void remove(Address k) {
    if (values_.erase(k) != 0) order_.remove(k);
  }
  [[nodiscard]] const V* get(Address k) const {
    auto it = values_.find(k);
    return it == values_.end() ? nullptr : &it->second;
  }
  [[nodiscard]] bool contains(Address k) const { return values_.contains(k); }
  /// keySet()'s order.
  [[nodiscard]] std::vector<Address> keys() const { return order_.keys(); }
  [[nodiscard]] std::size_t size() const { return values_.size(); }
  [[nodiscard]] bool empty() const { return values_.empty(); }

 private:
  JavaHashOrder order_;
  std::map<Address, V> values_;
};

/// java.util.HashMap<Integer, V>'s order: an Integer hashes to its value.
[[nodiscard]] std::vector<int> java_int_order(const std::vector<int>& added);

/// Java's exceptions as the script throws them, by class.
class JavaException : public std::runtime_error {
 public:
  JavaException(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

struct RecoveredClass;
using ClassRef = RecoveredClass*;

/// RecoveredClass.
struct RecoveredClass {
  std::string name;
  std::vector<std::string> class_path;  ///< the category path's elements
  std::int64_t ns = 0;                  ///< the class namespace's symbol id

  std::vector<Address> vftable_addresses;
  std::vector<std::optional<Address>> all_virtual_functions;  ///< none for a null slot

  bool has_parent_class = false;
  bool has_child_class = false;
  bool has_vftable = true;
  bool single_inheritance = false;
  bool multiple_inheritance = false;
  bool multiple_virtual_inheritance = false;

  std::vector<Address> constructor_and_destructor_list;
  std::vector<Address> constructor_list;
  std::vector<Address> inlined_constructor_list;
  std::vector<Address> destructor_list;
  std::vector<Address> inlined_destructor_list;
  std::vector<Address> deleting_destructors;
  std::vector<Address> non_this_destructors;
  std::vector<Address> clone_functions;
  std::vector<Address> indeterminate_list;
  std::vector<Address> indeterminate_inline_list;

  std::map<Address, std::vector<std::optional<Address>>> vftable_to_vfunctions;  ///< only got
  std::vector<ClassRef> class_hierarchy;
  /// The parents' own class hierarchy lists, as Java's map holds them: what a parent's gets later
  /// shows here too.
  LinkedMap<ClassRef, const std::vector<ClassRef>*> class_hierarchy_map;
  AddressHashMap<ClassRef> vftable_to_base_class;
  std::vector<std::pair<int, Address>> order_to_vftable;         ///< HashMap<Integer, Address>, as added
  std::vector<std::pair<int, Address>> class_offset_to_vftable;  ///< HashMap<Integer, Address>, as added
  std::vector<ClassRef> parent_list;
  LinkedMap<ClassRef, bool> parent_to_base_type;
  std::vector<ClassRef> child_classes;

  std::optional<Address> vbtable_address;
  int vbtable_offset = -1;
  bool inherits_virtual_ancestor = false;
  bool public_class = false;
  bool diamond_shaped = false;
  std::optional<Address> vbase_destructor;
  std::shared_ptr<edit::DataType> vbtable_structure;  ///< <Class>_vbtable, made but not resolved
  std::shared_ptr<edit::DataType> computed_structure;  ///< computedClassStructure: the members the decompiler shows
  std::string shortened_template_name;
  /// retrieveExistingClassStructures: the PDB's structure for the class, used in place.
  std::optional<std::int64_t> existing_structure;
  /// Which step gave a function a role, for the Classes view: the role ("constructor",
  /// "destructor", ...), the function, and the step ("06-processRegularConstructorsAndDestructors-
  /// UsingCallOrder", or "00-discovery" for the vftable's references, "00-pdb" for a PDB's names).
  struct RoleEvidence {
    std::string role;
    Address function;
    std::string step;
  };
  std::vector<RoleEvidence> evidence;

  [[nodiscard]] const std::vector<std::optional<Address>>* virtual_functions(Address vftable) const {
    auto it = vftable_to_vfunctions.find(vftable);
    return it == vftable_to_vfunctions.end() ? nullptr : &it->second;
  }
  void add_parent(ClassRef c);
  void add_vftable_address(Address a) {
    vftable_addresses.push_back(a);
    has_vftable = true;
  }
  void add_vftable_vfunctions_mapping(Address vftable, std::vector<std::optional<Address>> vfunctions);
  /// addClassOffsetToVftableMapping: a Java Exception where a vftable already has another offset.
  void add_class_offset_to_vftable_mapping(int offset, Address vftable);
  [[nodiscard]] std::optional<Address> class_offset_vftable(int offset) const;
  void add_parent_to_base_type_mapping(ClassRef c, bool virtual_base) {
    if (!parent_to_base_type.contains(c)) parent_to_base_type.put(c, virtual_base);
  }
  void add_child_class(ClassRef c);
  void add_class_hierarchy_mapping(ClassRef c, const std::vector<ClassRef>* hierarchy);
  static void add_unique(std::vector<Address>& list, Address f);
  static void remove(std::vector<Address>& list, Address f);
  void add_constructor_destructor_list(const std::vector<Address>& list);
  void add_indeterminate_constructor_or_destructor_list(const std::vector<Address>& list);
};

/// What the recovery does, the script's flags (options here, not constants).
struct Options {
  bool fixup_program = true;            ///< FIXUP_PROGRAM
  bool bookmark_found_functions = true; ///< BOOKMARK_FOUND_FUNCTIONS
  bool make_vfunctions_thiscalls = true;///< MAKE_VFUNCTIONS_THISCALLS
  bool short_template_names = true;     ///< USE_SHORT_TEMPLATE_NAMES_IN_STRUCTURE_FIELDS
  bool data_members = true;             ///< the members the decompiler shows (figureOutClassDataMembers)
  bool commit_signatures = true;        ///< decompiler signatures committed (commitFunction)
  bool records = true;                  ///< the classes' and roles' records (property maps)
  bool virtual_inheritance = true;      ///< beyond Ghidra: Itanium virtual inheritance laid out
  bool library_bases = true;            ///< beyond Ghidra: classes with a library's base kept
  ClassScope scope = ClassScope::All;
  std::int64_t hierarchy_of = 0;        ///< ClassScope::Hierarchy's class namespace
  /// Where the class model is written as JSON lines when the run ends (the oracle's trace).
  std::string trace_file;
};

/// The run: RecoveredClassHelper's state and the recoverer's.
class Recovery {
 public:
  Recovery(Manager& manager, Options options);
  ~Recovery();
  Recovery(const Recovery&) = delete;
  Recovery& operator=(const Recovery&) = delete;

  /// RecoverClassesFromRTTIScript.run, for a Windows program: the classes it ends with.
  Result<std::vector<ClassRef>> run();
  /// The class model as JSON lines, as the reference's GERYON_CLASS_TRACE writes it.
  [[nodiscard]] std::string trace(const std::vector<ClassRef>& classes) const;
  /// What run() ended with, as the public API gives it.
  [[nodiscard]] const std::vector<ClassInfo>& last_summary() const { return last_summary_; }
  /// The fixup's functions.
  [[nodiscard]] const std::vector<Address>& made_functions() const { return made_functions_; }
  [[nodiscard]] const std::vector<std::string>& warnings() const { return warnings_; }

 private:
  // Program access (FlatProgramAPI and ExtendedFlatProgramAPI).
  [[nodiscard]] listing::ListingModel& model();
  void check_canceled();
  /// Manager::step, counted: what's decompiled stays good until something's written.
  [[nodiscard]] Result<void> write(const std::string& name, const std::function<Result<void>()>& body);
  [[nodiscard]] std::string symbol_name(const program::Symbol& s) const;
  [[nodiscard]] std::int64_t parent_namespace(const program::Symbol& s) const;
  [[nodiscard]] std::string namespace_name(std::int64_t ns, bool full) const;
  [[nodiscard]] std::vector<std::string> namespace_path_list(std::int64_t ns) const;
  [[nodiscard]] int symbol_type(std::int64_t id) const;
  /// SymbolTable.getSymbols(namespace): the namespace's symbols by id.
  [[nodiscard]] std::vector<const program::Symbol*> symbols_in(std::int64_t ns) const;
  /// getListOfSymbolsByNameInNamespace.
  [[nodiscard]] std::vector<const program::Symbol*> symbols_named_in(const std::string& name, std::int64_t ns, bool exact) const;
  /// getListOfSymbolsInAddressSet over initialized memory: labels by address, then id.
  [[nodiscard]] std::vector<const program::Symbol*> labels_in_initialized_memory(const std::string& name, bool exact) const;
  /// getReferencesFrom's memory references' to addresses.
  [[nodiscard]] std::vector<Address> reference_from_addresses(Address a);
  [[nodiscard]] std::optional<Address> single_referenced_address(Address a);
  /// getReferencesTo's from addresses.
  [[nodiscard]] std::vector<Address> references_to(Address a);
  [[nodiscard]] std::optional<Address> function_containing(Address a);
  [[nodiscard]] std::optional<Address> function_at(Address a);
  [[nodiscard]] const program::DefinedData* defined_data_at(Address a);
  [[nodiscard]] std::optional<std::int32_t> read_int(Address a);
  /// FlatProgramAPI.createData: the data, or the exception Java throws.
  void create_data(Address a, const std::string& builtin_or_path);
  void clear_listing(Address first, Address last);
  /// FlatProgramAPI.createData of a type: data there already is kept when it's that type, else
  /// "Data conflict".
  void create_data_of(Address a, const edit::TypeSpec& type);
  /// FlatProgramAPI.createFunction(address, null).
  std::optional<Address> create_function(Address a);
  [[nodiscard]] bool has_num_zeros(Address a, int n);
  bool is_null_pointer(Address a);
  /// Memory.getExecuteSet's block, less .rodata: an older non-PIE ELF maps .rodata with its
  /// code's permissions, where Java takes typeinfos for code and data pointers for function ones.
  [[nodiscard]] static bool code_block(const program::MemoryBlock& b);
  std::optional<Address> referenced_function(Address a);
  bool is_function_pointer(Address a, bool allow_null);
  /// getReferencedAddress(address, false).
  [[nodiscard]] std::optional<Address> referenced_address(Address a);

  // RecoveredClassHelper: classes and their vftables.
  [[nodiscard]] std::vector<std::string> data_type_category_path(std::int64_t ns) const;
  [[nodiscard]] bool data_type_category_exists(std::int64_t ns) const;
  [[nodiscard]] ClassRef class_of(std::int64_t ns) const;
  ClassRef create_new_class(std::int64_t ns, bool has_vftable);
  [[nodiscard]] std::vector<const program::Symbol*> list_of_vftable_symbols() const;
  [[nodiscard]] std::vector<const program::Symbol*> class_vftable_symbols(std::int64_t ns) const;
  std::optional<std::vector<std::optional<Address>>> functions_from_vftable(Address vftable, bool allow_null, bool allow_default_refs_in_middle);
  std::optional<int> create_vftable(Address vftable, bool allow_null, bool allow_default_refs_in_middle);
  bool create_vftable_array(Address vftable, int count);
  std::vector<ClassRef> recover_classes_from_vftables(const std::vector<const program::Symbol*>& vftables, bool allow_null, bool allow_default_refs_in_middle);
  void update_class_with_parent(ClassRef parent, ClassRef child);
  std::int64_t promote_to_class_namespace(std::int64_t ns);

  // RTTIGccClassRecoverer (gcc.cc): the Itanium ABI's discovery.
  std::unique_ptr<GccState> gcc_ = std::make_unique<GccState>();
  [[nodiscard]] const program::Symbol* primary_symbol_at(Address a) const;
  [[nodiscard]] bool is_offset_reference(Address from, Address to, int op) const;
  [[nodiscard]] std::string namespace_to_string(std::int64_t ns) const;
  void remove_bookmark(Address a, const std::string& type, const std::string& category, const std::string& comment);
  [[nodiscard]] std::string data_type_name(const program::DefinedData& d) const;
  [[nodiscard]] std::string base_data_type_name(const program::DefinedData& d) const;
  [[nodiscard]] bool is_array_data(const program::DefinedData& d) const;
  [[nodiscard]] edit::TypeSpec default_pointer_spec() const;
  [[nodiscard]] edit::TypeSpec builtin_spec(const std::string& name) const;
  void listing_create_data(Address a, const edit::TypeSpec& type);
  [[nodiscard]] std::vector<const program::Symbol*> symbols_named(const std::string& name) const;
  [[nodiscard]] const program::Symbol* symbol_in_namespaces(const std::string& parent_name, const std::string& ns_name, const std::string& name) const;
  [[nodiscard]] const program::MemoryBlock* gcc_external_block() const;
  [[nodiscard]] bool gcc_in_external_block(Address a) const;
  [[nodiscard]] bool gcc_is_loaded_and_initialized_memory(Address a) const;
  void gcc_load_direct_references();
  [[nodiscard]] std::vector<Address> gcc_all_references_to(Address a);
  [[nodiscard]] std::optional<Address> gcc_single_reference_to(Address a);
  [[nodiscard]] std::optional<Address> gcc_find_single_mangled_string(const std::string& s);
  [[nodiscard]] std::optional<Address> pointer_at(Address a);
  [[nodiscard]] std::int64_t long_value_at(Address a);
  bool is_possible_function_pointer(Address a, bool by_reference = false);
  [[nodiscard]] bool gcc_is_gcc();
  [[nodiscard]] bool gcc_has_special_typeinfos();
  std::optional<std::int64_t> gcc_get_or_create_namespace(const std::string& name, std::int64_t parent);
  const program::Symbol* gcc_create_label(Address a, const std::string& name, std::int64_t ns);
  const program::Symbol* gcc_find_and_return_demangled_symbol(const std::string& mangled, const std::string& special_ns, const std::string& class_ns,
                                                              const std::string& label);
  const program::Symbol* gcc_find_typeinfo_using_mangled_string(const std::string& mangled_ns);
  const program::Symbol* gcc_find_typeinfo_using_not_in_program_memory_vtable_symbol(const std::string& ns_name, const std::string& mangled_ns);
  GccTypeinfo* gcc_create_typeinfo(const program::Symbol& s, bool special);
  /// Beyond Ghidra: the library typeinfo at `a` (a base outside the program, labeled typeinfo
  /// in its class's namespace), made the first time; none where it isn't one.
  GccTypeinfo* gcc_library_typeinfo(Address a);
  /// A library class's stand-in structure: a vftable pointer where a child has one there,
  /// then undefined bytes to its children's first own member.
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_create_library_stand_in(RecoveredClass& c);
  [[nodiscard]] bool gcc_library_class(const RecoveredClass& c) const;
  GccTypeinfo* gcc_find_special_typeinfo_symbol(const std::string& ns_name, const std::string& mangled_ns);
  std::vector<GccTypeinfo*> gcc_create_special_typeinfos();
  void gcc_set_component_offset();
  std::optional<Address> gcc_external_reference(Address a);
  std::optional<Address> gcc_find_special_vtable_using_special_typeinfo(Address typeinfo, const std::vector<GccTypeinfo*>& specials);
  std::optional<Address> gcc_find_special_vtable_address(const std::string& ns_name, const std::string& mangled_ns, const std::vector<GccTypeinfo*>& specials);
  std::vector<GccVtable*> gcc_find_special_vtables(const std::vector<GccTypeinfo*>& specials);
  GccVtable* gcc_create_special_vtable(Address vtable_address, GccTypeinfo* special);
  bool has_special_copy_unhandled_relocation(Address a);
  void special_vtable_setup(GccVtable& v);
  std::unique_ptr<GccVtable> make_vtable(Address address, GccTypeinfoRef ref, bool special, bool external, GccVtable* primary, std::optional<bool> construction);
  void vtable_setup(GccVtable& v);
  void vtable_check_valid_top(GccVtable& v);
  void vtable_set_top_offset_value(GccVtable& v);
  void vtable_set_is_internal(GccVtable& v);
  void vtable_figure_out_namespace(GccVtable& v);
  void vtable_set_has_vfunctions(GccVtable& v);
  int vtable_num_function_pointers(Address top, bool allow_null, bool allow_default_refs_in_middle);
  bool vtable_is_typeinfo_ref(Address a);
  void vtable_set_length(GccVtable& v);
  void vtable_find_internal_vtables(GccVtable& v);
  void apply_vtable_data(GccVtable& v);
  void create_vftable_array_data(Address vftable, int n);
  void create_vtable_comment(GccVtable& v);
  void create_vtable_label(GccVtable& v);
  void create_vfunction_symbol(GccVtable& v);
  void apply_vtable_markup(GccVtable& v);
  // gcc_typeinfo.cc: the typeinfo objects.
  [[nodiscard]] bool gcc_has_external_relocations();
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_pointer_typedef(const std::shared_ptr<edit::DataType>& target);
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_class_typeinfo_structure();
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_si_class_typeinfo_structure();
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_base_class_typeinfo_structure();
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_vmi_class_typeinfo_structure(int bases);
  [[nodiscard]] std::optional<std::shared_ptr<edit::DataType>> gcc_get_or_create_vmi_typeinfo_structure(Address typeinfo);
  bool gcc_apply_typeinfo_structure(const std::shared_ptr<edit::DataType>& structure, Address a);
  [[nodiscard]] bool gcc_is_typeinfo_struct(const program::DefinedData* d) const;
  [[nodiscard]] std::optional<std::string> gcc_typeinfo_structure_name(Address a);
  [[nodiscard]] bool gcc_has_existing_typeinfo_structure(Address a);
  [[nodiscard]] bool gcc_can_contain_pointer(Address a);
  [[nodiscard]] std::optional<std::string> gcc_defined_string_at(Address a);
  [[nodiscard]] std::optional<std::string> gcc_string_from_memory(Address a);
  [[nodiscard]] bool gcc_has_string_at_typeinfo_name_location(Address typeinfo);
  [[nodiscard]] std::optional<Address> gcc_typeinfo_name_address(Address typeinfo);
  [[nodiscard]] bool gcc_is_typeinfo_name_string(const std::string& mangled);
  bool gcc_create_string(Address a, int length);
  const program::Symbol* gcc_create_demangled_typeinfo_symbol(Address typeinfo);
  [[nodiscard]] program::AddressSet gcc_special_typeinfos_address_set();
  std::vector<GccTypeinfo*> gcc_create_typeinfo_structs(const std::vector<GccTypeinfo*>& specials, const std::vector<GccVtable*>& special_vtables);
  void gcc_update_typeinfos_with_bases(std::vector<GccTypeinfo*>& typeinfos, const std::map<Address, GccTypeinfo*>& by_address);
  bool gcc_update_si_typeinfo(GccTypeinfo& t, const std::map<Address, GccTypeinfo*>& by_address);
  bool gcc_update_vmi_typeinfo(GccTypeinfo& t, const std::map<Address, GccTypeinfo*>& by_address);
  // gcc_vtables.cc: each typeinfo's vtables, the VTTs.
  bool gcc_has_symbol_with_name(Address a, const std::string& name);
  bool gcc_has_imported_symbol(Address a);
  std::optional<Address> gcc_pointer_to_defined_memory(Address a);
  std::optional<Address> gcc_primary_vtable_address(Address typeinfo_ref, const GccTypeinfo& typeinfo);
  std::vector<Address> gcc_typeinfo_refs_possibly_in_vtables(const GccTypeinfo& typeinfo);
  std::vector<std::pair<Address, GccTypeinfoRef>> gcc_vtables_using_typeinfo(GccTypeinfo& typeinfo);
  std::optional<Address> gcc_main_vtable_using_symbols(const std::vector<Address>& vtables, std::vector<Address>& construction);
  bool gcc_has_all_function_refs(const std::vector<Address>* refs);
  bool gcc_has_any_function_refs(const std::vector<Address>* refs);
  bool gcc_is_virtual_function_table(Address a);
  std::optional<Address> gcc_find_main_vtable(GccTypeinfo& typeinfo, std::vector<std::pair<Address, GccTypeinfoRef>>& map, std::vector<Address>& construction,
                                              int base_refs);
  int gcc_number_of_refs_by_base_typeinfos(const GccTypeinfo& typeinfo, const std::vector<GccTypeinfo*>& typeinfos);
  GccVtable* gcc_process_vtable(Address vtable_address, const GccTypeinfoRef& ref, std::optional<bool> construction);
  std::vector<GccVtable*> gcc_process_vtables(const std::vector<GccTypeinfo*>& typeinfos);
  bool gcc_is_self_referencing(Address a);
  std::vector<Address> gcc_vtable_and_vftable_tops(const std::vector<GccVtable*>& vtables);
  GccVtable* gcc_vtable_containing(const std::vector<GccVtable*>& vtables, Address a);
  std::vector<Vtt> gcc_find_vtts(const std::vector<GccVtable*>& vtables);
  std::vector<Address> gcc_find_vtt_starts(const std::vector<GccVtable*>& vtables);
  bool gcc_is_possible_vtt_start(Address a, const std::vector<GccVtable*>& vtables, const std::vector<Address>& known);
  std::optional<std::int64_t> gcc_create_construction_namespace(std::int64_t ns, std::int64_t vtt_ns);
  void gcc_update_construction_vtables_with_namespace(const std::vector<Vtt>& vtts, std::vector<GccVtable*>& vtables);
  // gcc_classes.cc: the classes and the run.
  void update_class_with_vftable(const program::Symbol& vftable_symbol, bool allow_null, bool allow_default_refs_in_middle);
  void gcc_create_classes_from_typeinfos(const std::vector<GccTypeinfo*>& typeinfos, std::vector<ClassRef>& classes);
  void gcc_update_classes_with_parents_and_flags(const std::vector<GccTypeinfo*>& typeinfos, std::vector<ClassRef>& classes);
  void gcc_update_class_with_vfunctions(const std::vector<GccVtable*>& vtables);
  /// Beyond Ghidra: a class's vftables by the subobject each one is the vptr of, where
  /// Java's pairing of direct bases with vftables doesn't hold (virtual bases, a base without one).
  void gcc_map_vftables_by_subobject(GccVtable& v, ClassRef c);
  std::vector<ClassRef> gcc_multi_class_hierarchy(ClassRef c);
  void gcc_create_class_hierarchy_list_and_map(const std::vector<ClassRef>& classes);
  void gcc_update_multi_vftable_labels(const std::vector<ClassRef>& classes);
  [[nodiscard]] bool gcc_mode() const;
  Result<std::vector<ClassRef>> run_gcc();
  void gcc_process_constructor_and_destructors(const std::vector<ClassRef>& classes);
  void gcc_assign_constructors_and_destructors_using_existing_name(const std::vector<ClassRef>& classes);
  void gcc_find_vftable_destructors(const std::vector<ClassRef>& classes);
  [[nodiscard]] bool gcc_has_only_return_instruction(Address function);
  std::optional<Address> gcc_deleting_destructor(const std::vector<Address>& functions);
  std::optional<Address> gcc_calling_address(Address function, Address expected);
  std::optional<Address> gcc_calling_address(Address function, const std::string& name);
  void gcc_remove_from_indeterminate_lists(const std::vector<ClassRef>& classes, Address function);
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_create_simple_class_structure(RecoveredClass& c, const std::map<Address, std::shared_ptr<edit::DataType>>* vf_pointers);
  void gcc_process_data_types(ClassRef c);
  /// Beyond Ghidra: the complete object of a class mapped by subobject (virtual bases, a
  /// base without a vptr): each polymorphic base's non-virtual members where it is, a virtual base
  /// once, the class's vftable pointer at each vptr, its own members between.
  [[nodiscard]] std::shared_ptr<edit::DataType> gcc_create_complete_object_structure(RecoveredClass& c, const std::map<Address, std::shared_ptr<edit::DataType>>& vf_pointers);
  void gcc_create_and_apply_class_structures(const std::vector<ClassRef>& classes);

  // RTTIWindowsClassRecoverer.
  std::vector<ClassRef> recover_classes_from_class_hierarchy_descriptors();
  void determine_vftable_offsets_from_rtti(const std::vector<ClassRef>& classes);
  void assign_class_inheritance_and_hierarchies(std::vector<ClassRef>& classes);
  [[nodiscard]] int class_inheritance_flag(std::int64_t ns);
  void set_class_inheritance_type(ClassRef c, int flag);
  void class_hierarchy_from_rtti(const std::vector<ClassRef>& classes);
  std::vector<ClassRef> class_hierarchy_from_rtti(ClassRef c);
  void assign_single_inheritance_ancestors(const std::vector<ClassRef>& hierarchy);

  // Roles (roles.cc): processConstructorAndDestructors and what it calls.
  struct Instruction {
    Address address;
    bool call = false;      ///< getFlowType().isCall()
    bool terminal = false;  ///< getFlowType().isTerminal()
    int flow_override = 0;  ///< NONE, BRANCH, CALL, CALL_RETURN, RETURN
  };
  /// Listing.getInstructions(body, true).
  [[nodiscard]] std::vector<Instruction> instructions_in(Address function);
  [[nodiscard]] const program::Function* function_record(Address entry);
  [[nodiscard]] bool is_thunk(Address function);
  /// getThunkedFunction(true).
  [[nodiscard]] Address thunked_function(Address function);
  /// ExtendedFlatProgramAPI.getReferencedFunction(address, getThunkedFunction).
  [[nodiscard]] std::optional<Address> referenced_function(Address a, bool thunked);
  /// getFunctionCallMap: call site -> function called, in HashMap order.
  const AddressHashMap<Address>& function_call_map(Address function, bool follow_thunks);
  [[nodiscard]] bool has_n_calls(Address function, int n);
  [[nodiscard]] std::optional<Address> called_function_by_call_order(Address function, int index, bool thunked);
  /// Function.getCalledFunctions and getCallingFunctions (as sets: their order is Java's identity hash).
  [[nodiscard]] std::set<Address> called_functions(Address function);
  [[nodiscard]] std::vector<Address> calling_functions(Address function);
  [[nodiscard]] bool does_function_a_call_function_b(Address a, Address b);
  /// Function.getFunctionThunkAddresses(true).
  [[nodiscard]] std::vector<Address> function_thunk_addresses(Address function);
  [[nodiscard]] std::vector<Address> vfunctions(Address vftable);
  [[nodiscard]] std::vector<Address> all_vfunctions(const std::vector<Address>& vftables);
  [[nodiscard]] std::vector<Address> functions_that_reference_address(Address a);
  [[nodiscard]] std::vector<Address> all_possible_constructor_destructors(const std::vector<Address>& vftables);
  [[nodiscard]] std::vector<Address> all_class_functions_with_vtable_ref(const std::vector<Address>& vftables);
  [[nodiscard]] std::vector<Address> all_vftables() const { return vftable_to_class_.keys(); }
  [[nodiscard]] const std::vector<Address>* vftable_references(Address function) const { return function_to_vftable_refs_.get(function); }
  [[nodiscard]] std::optional<Address> vftable_address(Address reference) const;
  [[nodiscard]] ClassRef vftable_class(Address vftable) const;
  [[nodiscard]] std::vector<ClassRef> classes_of(Address function) const;
  void bookmark_address(Address a, const std::string& comment, const std::string& category);
  void bookmark_address_cache();
  void add_destructor_to_class(ClassRef c, Address f);
  void add_constructor_to_class(ClassRef c, Address f);
  void add_inlined_destructor_to_class(ClassRef c, Address f);
  void add_inlined_constructor_to_class(ClassRef c, Address f);
  void create_vftable_order_mapping(ClassRef c);

  void process_constructors_and_destructors(const std::vector<ClassRef>& classes);
  void trace_step(const std::vector<ClassRef>& classes, const char* step) const;
  /// Each class's role lists against what's recorded: a function new to a role was given it by
  /// this step.
  void record_evidence(const std::vector<ClassRef>& classes, std::string_view step);
  void trim_constructor_destructor_lists(const std::vector<ClassRef>& classes, const std::vector<Address>& vftables);
  [[nodiscard]] std::vector<Address> functions_using_symbol_name(const std::string& name);
  [[nodiscard]] std::vector<Address> thunks_to(Address function);
  [[nodiscard]] std::vector<Address> all_thunk_functions(Address function);
  void determine_operator_delete_and_new_functions(const std::vector<Address>& vftables);
  void find_deleting_destructors(const std::vector<ClassRef>& classes, const std::vector<Address>& vftables);
  bool process_deleting_destructor(ClassRef c, Address vfunction, const std::vector<Address>& with_vftable_refs);
  void process_found_destructor(Address destructor, Address called_from);
  void find_destructors_using_atexit_called_functions(const std::vector<ClassRef>& classes);
  /// DecompilerScriptUtils' decompile of a function: none where it fails.
  /// The cache keeps the last ones (kDecompileCache), shared: one a caller holds stays.
  std::shared_ptr<const decomp::DecodedFunction> decompile(Address function);
  /// getDecompilerReturnType's getDisplayName.
  [[nodiscard]] std::optional<std::string> decompiler_return_type(Address function);
  [[nodiscard]] bool is_fid_function(Address function);
  [[nodiscard]] std::vector<Address> called_functions_in_order(Address function);  ///< getCalledFunctions (a set)
  [[nodiscard]] bool calls_own_constructor_or_destructor(ClassRef c, Address function);
  [[nodiscard]] bool are_vftables_in_same_class(const std::vector<Address>& references) const;
  void separate_inlined_constructor_destructors(const std::vector<ClassRef>& classes);
  [[nodiscard]] static std::vector<Address> all_class_constructors(const RecoveredClass& c);
  [[nodiscard]] static std::vector<Address> all_class_destructors(const RecoveredClass& c);
  /// getPossibleParentConstructors and getPossibleParentDestructors: they sort the function's
  /// vftable references in place, as Java does, which later readers see.
  std::vector<Address> possible_parent_constructors(Address function);
  std::vector<Address> possible_parent_destructors(Address function);
  bool process_constructors_and_destructors_using_parent(ClassRef c, ClassRef parent);
  void process_regular_constructors_and_destructors_using_call_order(const std::vector<ClassRef>& classes);
  [[nodiscard]] std::vector<Address>* vftable_references_mut(Address function) { return function_to_vftable_refs_.get(function); }
  /// RecoveredClassHelper.ReferencedClassObject.
  struct ReferencedClassObject {
    Address location;
    ClassRef containing = nullptr;
    std::optional<Address> function;  ///< a Function's entry
    std::optional<Address> address;   ///< an Address referenced, or the function's entry
  };
  AddressHashMap<ReferencedClassObject> reference_to_referenced_objects_map(ClassRef c, Address function);
  [[nodiscard]] int num_instructions_apart(Address a, Address b);
  ClassRef ancestor_class_with_given_function(ClassRef c, Address function);
  void process_inline_constructor(ClassRef c, Address function, const AddressHashMap<ReferencedClassObject>& map);
  void process_inline_destructor(ClassRef c, Address function, const AddressHashMap<ReferencedClassObject>& map);
  void create_listed_constructor_functions(const AddressHashMap<ReferencedClassObject>& map, const std::vector<Address>& references);
  void create_listed_destructor_functions(const AddressHashMap<ReferencedClassObject>& map, const std::vector<Address>& references);
  /// The LOADs and STOREs FillOutStructureHelper.processStructure(…, true, false, null) records in
  /// the function itself (removePcodeOpsNotInFunction), by offset, for the variable that stores
  /// the first vftable's address: runFillOutStructureHelper. None where it finds none.
  struct LoadsStores {
    std::vector<std::int64_t> loads, stores;  ///< the accesses' offsets, in Java's order
  };
  std::optional<LoadsStores> run_fill_out_structure_helper(Address function, Address first_vftable_reference);
  /// removePcodeOpsNotInFunction for one access of a structure trace: in the function itself and in its body.
  [[nodiscard]] bool op_in_body(const decomp::HighTree& tree, const program::Function& f, bool root, std::uint32_t op) const;
  std::optional<Address> first_vftable_reference_in_function(Address function);
  void process_inlined_constructors_and_destructors(const std::vector<ClassRef>& classes);
  [[nodiscard]] static std::vector<Address> all_ancestor_constructors(const RecoveredClass& c);
  [[nodiscard]] static std::vector<Address> ancestor_destructors(const RecoveredClass& c);
  [[nodiscard]] static std::vector<Address> all_descendant_constructors(const RecoveredClass& c);
  [[nodiscard]] static std::vector<Address> all_descendant_destructors(const RecoveredClass& c);
  void find_constructors_and_destructors_using_ancestor_class_functions(const std::vector<ClassRef>& classes);
  void find_inline_constructors_and_destructors_using_related_class_functions(const std::vector<ClassRef>& classes);
  void process_remaining_indeterminate_constructors_and_destructors(const std::vector<ClassRef>& classes);
  void find_basic_clone_functions(const std::vector<ClassRef>& classes);
  [[nodiscard]] std::optional<Address> end_of_first_block_address(Address function);
  [[nodiscard]] bool does_function_call_any_non_constructors_before_vtable_reference(ClassRef c, Address constructor, Address reference);
  void find_more_inlined_constructors(const std::vector<ClassRef>& classes);
  void find_destructors_with_no_params_or_return(const std::vector<ClassRef>& classes);
  void identify_pure_virtual_function(const std::vector<ClassRef>& classes);
  void find_real_vbase_functions(const std::vector<ClassRef>& classes);
  /// A variable's type as a TypeSpec of the program's: none for an undefined one (sized from its
  /// storage) or a placeholder.
  [[nodiscard]] std::optional<edit::TypeSpec> spec_of_var(const program::VarType& t) const;
  /// makeFunctionThiscall: the function's own return and parameters again, as __thiscall.
  void make_function_thiscall(Address function);
  void make_constructors_and_destructors_thiscalls(const std::vector<ClassRef>& classes);

  // After the roles (parents.cc): createVftableOrderMap, determineParentClassInfoFromBaseClassArray,
  // assignParentClassToVftables.
  [[nodiscard]] edit::TypeMaker& maker();
  void create_vftable_order_map(const std::vector<ClassRef>& classes);
  /// FillOutStructureHelper.processStructure(variable, function, true, false, null)'s stores in the
  /// function itself, as their offsets and the addresses of their ops.
  std::vector<std::pair<std::int64_t, Address>> root_stores(Address function, const decomp::DecodedFunction& high, int variable);
  std::optional<Address> vbtable_address_from_decompiled_function(const decomp::DecodedFunction& high, Address function, int offset);
  [[nodiscard]] bool is_invalid_vbtable(Address a);
  std::optional<Address> vbase_table_address(ClassRef c, int offset);
  void determine_parent_class_info_from_base_class_array(const std::vector<ClassRef>& classes);
  [[nodiscard]] static std::vector<ClassRef> parents_with_virtual_functions(const RecoveredClass& c);
  [[nodiscard]] static std::vector<ClassRef> ancestors_without_vfunctions(const RecoveredClass& c);
  std::vector<ClassRef> replace_parents_with_common_ancestor(ClassRef c);
  [[nodiscard]] static ClassRef virtually_inherited_parent_with_vfunctions(const RecoveredClass& c);
  std::vector<std::pair<int, ClassRef>> parent_order_map(ClassRef c, const std::vector<ClassRef>& allowed, bool use_constructors);
  void map_vftables_to_parents(ClassRef c, const std::vector<ClassRef>& allowed);
  void assign_parent_class_to_vftables(const std::vector<ClassRef>& classes);

  // Members (members.cc): figureOutClassDataMembers.
  [[nodiscard]] std::shared_ptr<edit::DataType> data_type_of(const edit::TypeSpec& t);
  [[nodiscard]] bool is_inline_destructor_or_indeterminate_in_any_class(Address function) const;
  void temporarily_replace_empty_structures(Address function);
  void get_structure_from_decompiler_pcode(ClassRef c, Address function, Address first_vftable_reference);
  void update_class_member_structure(RecoveredClass& c, const edit::DataType& structure);
  void update_class_member_structure_undefineds(RecoveredClass& c, const std::vector<std::pair<std::int64_t, std::shared_ptr<edit::DataType>>>& component_map);
  void gather_class_member_data_info_for_function(ClassRef c, Address function);
  void figure_out_class_data_members(const std::vector<ClassRef>& classes);
  [[nodiscard]] std::string path_name(const edit::DataType& t) const;

  // Stored types (structures.cc): createAndApplyClassStructures.
  using TypePtr = std::shared_ptr<edit::DataType>;
  [[nodiscard]] int add_alignment(int length) const;
  /// DataTypeManager.addDataType(type, DEFAULT_HANDLER), in a step: the program's type.
  TypePtr resolve_type(const TypePtr& type);
  [[nodiscard]] TypePtr class_structure_from_data_type_manager(const RecoveredClass& c);
  [[nodiscard]] std::optional<Address> base_class_array(const RecoveredClass& c);
  [[nodiscard]] std::vector<Address> base_class_descriptors(Address array);
  [[nodiscard]] ClassRef class_from_base_class_descriptor(Address descriptor);
  [[nodiscard]] std::optional<std::vector<std::pair<ClassRef, int>>> base_class_offset_map(const RecoveredClass& c);
  [[nodiscard]] std::optional<int> single_virtual_parent_offset(const RecoveredClass& c);
  bool add_data_type_to_structure(edit::DataType& s, int offset, const TypePtr& type, const std::string& name);
  [[nodiscard]] bool can_add(edit::DataType& s, int offset, int length, bool growth_allowed);
  bool add_individual_components_to_structure(edit::DataType& s, const edit::DataType& add, int offset, int length);
  void add_vbtable_to_class_structure(RecoveredClass& c, edit::DataType& s, bool overwrite);
  [[nodiscard]] int data_offset(const RecoveredClass& c, edit::DataType& s);
  TypePtr create_class_member_data_structure(RecoveredClass& c, int length, int offset);
  void add_class_vftables(edit::DataType& s, RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers);
  [[nodiscard]] std::string parent_string(const RecoveredClass& c) const;
  std::map<Address, TypePtr> create_empty_vftable_structs(RecoveredClass& c);
  TypePtr create_class_structure_using_rtti(RecoveredClass& c, const std::map<Address, TypePtr>* vf_pointers);
  void create_class_structure_when_no_parent_or_vftable(RecoveredClass& c);
  // A PDB's classes (existing.cc).
  void retrieve_existing_class_structures(const std::vector<ClassRef>& classes);
  void assign_constructors_and_destructors_using_existing_name(const std::vector<ClassRef>& classes);
  /// The PDB's structure kept as the class's, its vftable pointers typed where it has stand-ins.
  TypePtr use_existing_class_structure(RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers);
  [[nodiscard]] TypePtr must_stored(std::int64_t id);
  void process_data_types(ClassRef c);
  void create_and_apply_class_structures(const std::vector<ClassRef>& classes);

  // Names, comments and labels (naming.cc): what processDataTypes does once a class's structure
  // is made.
  /// isPDBLoadedInProgram: the script's hasDebugSymbols; nameVfunctions is its negation.
  [[nodiscard]] bool has_debug_symbols();
  /// DecompilerScriptUtils.commitFunction: commitParamsToDatabase(high, true, COMMIT, ANALYSIS).
  void commit_function(Address function);
  /// SymbolTable.getSymbol(name, address, namespace).
  [[nodiscard]] const program::Symbol* symbol_named_at(Address a, const std::string& name, std::int64_t ns) const;
  /// SymbolTable.getSymbols(address): the primary first.
  [[nodiscard]] std::vector<const program::Symbol*> symbols_at(Address a) const;
  /// getSymbolsByNameAtAddress: the global namespace's symbols of that name there (any
  /// deleting_destructor for that name).
  [[nodiscard]] std::vector<const program::Symbol*> symbols_by_name_at_address(Address a, const std::string& name) const;
  /// createNewSymbolAtFunction. removeBadFIDSymbols isn't done (no Function ID cleanup).
  void create_new_symbol_at_function(Address function, const std::string& name, std::int64_t ns, bool set_primary);
  void create_new_symbol_at_address(Address a, const std::string& name, std::int64_t ns);
  void set_plate_comment(Address a, const std::string& text);
  [[nodiscard]] std::optional<std::string> comment_at(Address a, int kind) const;
  void set_comment(Address a, int kind, const std::string& text);
  void add_constructors_to_class_namespace(RecoveredClass& c, const TypePtr& class_struct);
  void add_destructors_to_class_namespace(RecoveredClass& c);
  void add_non_this_destructors_to_class_namespace(RecoveredClass& c);
  void add_vbase_destructors_to_class_namespace(RecoveredClass& c);
  void add_vbtable_to_class_namespace(RecoveredClass& c);
  std::vector<Address> sorted_list_of_ancestor_refs_in_function(Address function, ClassRef c);
  /// getFirstClassVftableReference: sorts the function's stored references in place, as Java does.
  std::optional<Address> first_class_vftable_reference(ClassRef c, Address function);
  void create_inlined_constructor_comments(ClassRef c);
  void create_inlined_destructor_comments(ClassRef c);
  void create_indeterminate_inline_comments(ClassRef c);
  void create_indeterminate_labels(RecoveredClass& c);
  void apply_vbtable_structure(RecoveredClass& c);
  void update_class_functions_not_using_new_class_structure(RecoveredClass& c, const TypePtr& class_struct);
  /// ExtendedFlatProgramAPI.createShortenedTemplateNamesForClasses: name<...>, or as much of the
  /// template's arguments as tells a class from the others of that name in its namespace.
  void create_shortened_template_names_for_classes(const std::vector<ClassRef>& classes);
  /// updateMultiVftableLabels: a class's vftables, where it has more than one, vftable_for_<Base>.
  void update_multi_vftable_labels(const std::vector<ClassRef>& classes);
  /// fixUpDeletingDestructors: scalar and vector deleting destructors named, a split one made two
  /// functions.
  void fix_up_deleting_destructors(const std::vector<ClassRef>& classes);
  void fixup_contiguous_deleting_destructor_symbols(Address function);
  std::optional<Address> create_split_deleting_destructor_function(const std::vector<std::pair<Address, Address>>& body);
  void fixup_split_deleting_destructor_symbols(Address vector, Address scalar);
  // The script's FIXUP_PROGRAM (fixup.cc).
  void fix_up_program();
  [[nodiscard]] std::optional<Address> instruction_containing(Address a);
  /// ExtendedFlatProgramAPI.createFunction(program, address).
  bool create_function_at_subroutine(Address a);
  std::vector<Address> find_vftable_references_not_in_function(const std::vector<const program::Symbol*>& vftables);
  [[nodiscard]] std::optional<std::uint8_t> determine_filler_byte();
  std::optional<Address> create_function_before(Address a, std::uint8_t filler);
  void create_undefined_functions(const std::vector<Address>& addresses);
  void find_functions_using_atexit();
  /// The script's bookmarkFunctions (BOOKMARK_FOUND_FUNCTIONS).
  void bookmark_functions(const std::vector<ClassRef>& classes);

  // Vftables (vftables.cc): fillInAndApplyVftableStructAndNameVfunctions and fixupPurecallFunctionDefs.
  /// A variable's type as a type of the program's (Variable.getDataType's).
  [[nodiscard]] TypePtr var_data_type(const program::VarType& t);
  /// new FunctionDefinitionDataType(function, false): named for the function, in the root
  /// category, its auto-parameters among the parameters, each its getDataType; its comment the
  /// function's plate comment.
  [[nodiscard]] TypePtr function_definition(Address function);
  [[nodiscard]] static std::string for_class_suffix(const std::string& vftable_structure_name);
  [[nodiscard]] bool has_deleting_destructor_in_namespace(Address a, std::int64_t ns) const;
  [[nodiscard]] bool is_parent_namespace(std::int64_t ns, std::int64_t child_ns) const;
  void name_vfunctions(RecoveredClass& c, Address vftable, const std::string& vftable_structure_name);
  [[nodiscard]] std::vector<std::string> category_path_for_function_signature(const std::string& function_def_name, const RecoveredClass& c, Address vftable);
  [[nodiscard]] std::optional<Address> child_virtual_function(const RecoveredClass& c, int number);
  void fill_in_and_apply_vftable_struct_and_name_vfunctions(RecoveredClass& c, const std::map<Address, TypePtr>& vf_pointers);
  void fixup_purecall_function_defs();

  [[nodiscard]] std::string class_name(const RecoveredClass& c) const { return namespace_name(c.ns, true); }

  Manager& m_;
  Options options_;
  int pointer_size_ = 4;
  std::deque<RecoveredClass> classes_;
  LinkedMap<std::int64_t, ClassRef> namespace_to_class_;  ///< namespaceToClassMap (GhidraClassDB: identity)
  AddressHashMap<ClassRef> vftable_to_class_;              ///< vftableToClassMap
  AddressHashMap<Address> vftable_ref_to_vftable_;         ///< vftableRefToVftableMap
  LinkedMap<Address, std::vector<Address>> function_to_vftable_refs_;  ///< functionToVftableRefsMap
  LinkedMap<Address, std::vector<ClassRef>> function_to_classes_;      ///< functionToClassesMap
  std::vector<std::string> warnings_;
  std::vector<Address> made_functions_;
  std::vector<ClassInfo> last_summary_;
  std::set<Address> recorded_classes_;  ///< the descriptors with a class record, as the run began

  // records.cc: the run's scope, its summary and the program's records of it.
  [[nodiscard]] std::optional<Address> class_descriptor(std::int64_t ns) const;
  /// Recovered already: the script's folder in /ClassDataTypes, or a record of a run of Geryon's.
  [[nodiscard]] bool class_recorded(std::int64_t ns) const;
  [[nodiscard]] Result<void> limit_scope(std::vector<ClassRef>& classes);
  [[nodiscard]] std::vector<ClassInfo> summary(const std::vector<ClassRef>& classes);
  void write_records(const std::vector<ClassInfo>& infos);
  void read_records();
  // Roles.
  LinkedMap<Address, AddressHashMap<Address>> call_map_follow_, call_map_dont_follow_;
  std::map<Address, std::vector<Address>> all_vfunctions_;  ///< allVfunctions: vftable -> its functions, as a set
  std::optional<std::vector<Address>> operator_deletes_, operator_news_;
  std::vector<Address> all_constructors_, all_destructors_, all_inlined_constructors_, all_inlined_destructors_;
  std::vector<Address> atexit_called_functions_;
  std::optional<Address> atexit_;    ///< the _atexit function, if found
  std::optional<Address> purecall_;  ///< purecall
  std::vector<Address> non_class_inlines_;
  std::optional<std::map<std::pair<Address, std::string>, std::string>> analysis_bookmarks_;
  LinkedMap<Address, std::vector<std::int64_t>> function_to_store_ops_, function_to_load_ops_;  ///< functionToStorePcodeOps, functionToLoadPcodeOps
  std::unique_ptr<decomp::DecompilerPool> pool_;
  std::unique_ptr<decomp::Ids> ids_;  ///< what the decompiles are read with
  /// While set, the stored types var_data_type has viewed, kept across writes that only add types.
  std::map<std::int64_t, TypePtr>* stored_views_ = nullptr;
  std::unique_ptr<edit::TypeMaker> maker_;
  /// The last decompiles, until the program changes: the most recently used kept, at most
  /// kDecompileCache (all of them would run to gigabytes on a big program).
  std::map<Address, std::pair<std::shared_ptr<const decomp::DecodedFunction>, std::list<Address>::iterator>> decompiled_;
  std::list<Address> decompiled_order_;  ///< most recent first
  std::uint64_t decompiled_at_ = 0;  ///< the write count the decompiles are of
  std::uint64_t writes_ = 0;
  std::optional<bool> has_debug_symbols_;
};

}  // namespace geryon::analysis::classes
