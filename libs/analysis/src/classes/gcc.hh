#pragma once

// The Itanium C++ ABI's side of class recovery: RTTIGccClassRecoverer's model, as
// classrecovery's GccTypeinfo, BaseTypeinfo, GccTypeinfoRef, Vtable, SpecialVtable and Vtt hold
// it. A Java Namespace is its symbol id here (0 the global namespace); a Java null where a
// namespace or a Boolean can be one is an empty optional.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/demangle/gnu.hh"
#include "geryon/program/address.hh"

namespace geryon::edit {
struct DataType;
}

namespace geryon::analysis::classes {

using program::Address;

inline constexpr const char* kSpecialClassNamespace = "__cxxabiv1";
inline constexpr const char* kClassTypeinfoNamespace = "__class_type_info";
inline constexpr const char* kSiClassTypeinfoNamespace = "__si_class_type_info";
inline constexpr const char* kVmiClassTypeinfoNamespace = "__vmi_class_type_info";
inline constexpr const char* kMangledClassTypeinfoNamespace = "N10__cxxabiv117__class_type_infoE";
inline constexpr const char* kMangledSiClassTypeinfoNamespace = "N10__cxxabiv120__si_class_type_infoE";
inline constexpr const char* kMangledVmiClassTypeinfoNamespace = "N10__cxxabiv121__vmi_class_type_infoE";
inline constexpr const char* kMangledTypeinfoPrefix = "ZTI";
inline constexpr const char* kMangledVtablePrefix = "ZTV";
inline constexpr const char* kMangledStringPrefix = "ZTS";
inline constexpr const char* kTypeinfoLabel = "typeinfo";
inline constexpr const char* kVtableLabel = "vtable";
inline constexpr const char* kVftableLabel = "vftable";

struct GccTypeinfo;
struct RecoveredClass;

/// BaseTypeinfo: one of a VMI typeinfo's __base_class_type_info entries.
struct BaseTypeinfo {
  GccTypeinfo* base = nullptr;
  int order = 0;
  bool is_public = false;
  bool is_virtual = false;
  std::int64_t offset = 0;
};

/// GccTypeinfo (and Typeinfo).
struct GccTypeinfo {
  Address address;
  std::int64_t ns = 0;  ///< the class's namespace
  bool special = false;
  bool in_program_memory = false;
  std::optional<std::int64_t> inherited_special_ns;  ///< the special typeinfo's namespace it inherits
  std::string inherited_special_name;                 ///< that namespace's name
  std::optional<Address> vtable_address;
  std::string mangled_namespace;
  std::int64_t inheritance_flag = 0;
  std::vector<BaseTypeinfo> bases;
  /// Beyond Ghidra: a library's typeinfo outside the program (a base of one of its
  /// classes, such as std::runtime_error from libstdc++), kept so the derived class is.
  bool library = false;

  [[nodiscard]] bool is_class() const { return inherited_special_name == kClassTypeinfoNamespace; }
  [[nodiscard]] bool is_si_class() const { return inherited_special_name == kSiClassTypeinfoNamespace; }
  [[nodiscard]] bool is_vmi_class() const { return inherited_special_name == kVmiClassTypeinfoNamespace; }
  [[nodiscard]] int num_direct_virtual_bases() const;
  /// getAllBaseTypeinfos: the bases and their bases, two levels as Java's loop goes (a set).
  [[nodiscard]] std::vector<const BaseTypeinfo*> all_base_typeinfos() const;
  [[nodiscard]] int num_all_virtual_bases() const;
};

/// GccTypeinfoRef: where a pointer to a typeinfo is (in a vtable, its typeinfo slot).
struct GccTypeinfoRef {
  std::optional<Address> address;
  GccTypeinfo* typeinfo = nullptr;
  std::optional<bool> in_vtable;
};

/// Vtable, and SpecialVtable where `special_kind` is set: the fields Java's constructor fills in
/// as its setup() runs (Recovery::vtable_setup), which writes the vtable's data as it goes.
struct GccVtable {
  Address address;
  GccTypeinfoRef ref;
  std::optional<Address> typeinfo_ref_address;
  GccTypeinfo* typeinfo = nullptr;
  bool special = false;
  bool external = false;  ///< inExternalMemory
  GccVtable* primary_vtable = nullptr;
  std::optional<bool> construction;
  std::optional<bool> has_vfunctions;
  std::optional<int> num_vfunctions;
  std::optional<std::int64_t> top_offset;
  std::optional<Address> vfunction_top;
  std::optional<Address> typeinfo_address;
  std::optional<bool> primary;
  std::vector<std::unique_ptr<GccVtable>> internal;
  bool valid = true;
  std::optional<std::int64_t> typeinfo_ns;
  std::optional<std::int64_t> class_ns;
  std::optional<int> length;
  // SpecialVtable's.
  bool special_vtable = false;
  std::optional<Address> ref_from_typeinfos;

  /// isPrimary(): Java sets isValid false where it's asked of a vtable that never worked it out.
  [[nodiscard]] bool is_primary() {
    if (!primary) {
      valid = false;
      return false;  // Java's null unboxed would throw; every caller checks validity first
    }
    return *primary;
  }
  [[nodiscard]] bool has_functions() const { return has_vfunctions.value_or(false); }
  void set_namespace(std::optional<std::int64_t> ns) {
    class_ns = ns;
    for (auto& v : internal) v->set_namespace(ns);
  }
};

/// Vtt.
struct Vtt {
  Address address;
  std::int64_t ns = 0;
  std::vector<Address> pointers;
  [[nodiscard]] bool contains(Address a) const {
    for (const Address p : pointers) {
      if (p == a) return true;
    }
    return false;
  }
};

/// What RTTIGccClassRecoverer keeps across its steps.
struct GccState {
  std::vector<std::unique_ptr<GccTypeinfo>> typeinfos;  ///< every one made, special ones too
  std::vector<std::unique_ptr<GccVtable>> vtables;      ///< the special vtables and those kept
  /// directRefMap: each target's direct references, in the order the scan found them.
  std::map<Address, std::vector<Address>> direct_refs;
  int component_offset = 0;
  std::optional<Address> special_typeinfo[3];  ///< class_type_info, si_…, vmi_…
  std::map<Address, int> vtable_to_size;       ///< vtableToSizeMap
  std::vector<Vtt> vtts;
  /// The typeinfo structures, as Java makes them once a run (StructureDataTypes, not resolved).
  std::shared_ptr<edit::DataType> class_typeinfo_structure, si_class_typeinfo_structure, base_class_typeinfo_structure;
  /// The GNU demangler the typeinfo-name check asks (DemanglerUtil.demangle).
  std::unique_ptr<demangle::GnuProcess> demangler;
  bool active = false;  ///< this run is the GCC recoverer's
  /// typeinfoToStructuretypeMap: "ClassTypeInfoStructure", "SiClassTypeInfoStructure" or
  /// "VmiClassTypeInfoStructure", by typeinfo.
  std::map<Address, std::string> typeinfo_structure_type;
  std::map<RecoveredClass*, Address> class_to_typeinfo;  ///< classToTypeinfoMap
  std::vector<RecoveredClass*> non_inherited, single_inherited, multi_or_virtual;
  /// classToParentOrderMap and classToParentOffsetMap, each in the order its parents were put.
  std::map<RecoveredClass*, std::vector<std::pair<int, RecoveredClass*>>> parent_order;
  std::map<RecoveredClass*, std::vector<std::pair<RecoveredClass*, std::int64_t>>> parent_offset;
  /// Beyond Ghidra: a base subobject of a class whose vftables are mapped by subobject.
  struct Subobject {
    RecoveredClass* base = nullptr;  ///< none for a base that isn't a recovered class
    const GccTypeinfo* type = nullptr;
    std::int64_t offset = 0;         ///< in the class's complete object
    bool is_virtual = false;
    bool direct = false;
  };
  std::map<RecoveredClass*, std::vector<Subobject>> subobjects;
  /// The library typeinfos made for bases, by address and in the order they were met.
  std::map<Address, GccTypeinfo*> library_typeinfos;
  std::vector<GccTypeinfo*> library_order;
};

}  // namespace geryon::analysis::classes
